#!/usr/bin/env python3
"""
net_guard.py — Linux auditd 异常连接监测（systemd 托管版）
Emits one JSON object per line to alerts.log; human-readable output to journal.
"""
import argparse
import json
import os
import re
import shlex
import subprocess
import sys
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
# --- inotify support (zero external deps, ctypes only) ---
import ctypes
import ctypes.util
import select

# ====================== inotify support ======================
# Values from <sys/inotify.h>
IN_MODIFY      = 0x00000002   # file content modified
IN_CLOSE_WRITE = 0x00000008   # file closed after write
IN_MOVED_TO    = 0x00000080   # a file was moved into the watched directory
IN_CREATE      = 0x00000100   # a file was created in the watched directory
IN_NONBLOCK    = 0x00000800
IN_CLOEXEC     = 0x00080000

_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_libc.inotify_init1.argtypes = [ctypes.c_int]
_libc.inotify_init1.restype  = ctypes.c_int
_libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
_libc.inotify_add_watch.restype  = ctypes.c_int

# ====================== 可调参数 ======================
WEB_USERS = {"www-data", "nginx", "apache", "httpd", "php-fpm", "lighttpd", "caddy"}
WEB_COMMS = {"nginx", "apache2", "httpd", "php-fpm", "caddy", "lighttpd", "php-fpm7.4", "php-fpm8.1"}
SHELL_COMMS = {
    "bash", "sh", "dash", "zsh", "ksh", "csh", "tcsh", "fish",
    "nc", "ncat", "netcat", "socat", "python", "python3", "perl", "ruby",
}
# restricted
#WEB_LEGIT_OUTBOUND_PORTS = {80, 443}
WEB_LEGIT_OUTBOUND_PORTS = {80, 443, 8080, 8443, 8000, 3000, 5000, 9000}
SUSPICIOUS_DEST_PORTS = {4444, 4445, 5555, 6666, 7777, 8888, 31337, 1337, 9001}

BASE_DIR = Path("/etc/net-guard")
LOG_DIR = Path("/var/log/net-guard")
AUDIT_LOG = Path("/var/log/audit/audit.log")

# ====================== inotify support ======================
def setup_inotify_for_audit() -> Optional[Tuple[int, int]]:
    """
    Watch the audit.log FILE for IN_MODIFY (content appends).
    Returns (inotify_fd, watch_descriptor) or None on failure.
    """
    try:
        fd = _libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if fd < 0:
            return None
        if not AUDIT_LOG.exists():
            os.close(fd)
            return None
        # Watch the FILE, not the directory — IN_MODIFY only fires for the
        # watched object itself. Watching the directory would only catch
        # IN_CREATE (file creation), not content appends.
        wd = _libc.inotify_add_watch(
            fd, str(AUDIT_LOG).encode(), IN_MODIFY | IN_CLOSE_WRITE)
        if wd < 0:
            os.close(fd)
            return None
        return (fd, wd)
    except Exception:
        return None


def refresh_file_watch(fd: int, old_wd: int) -> int:
    """
    After rotation, re-point the watch at the new audit.log inode.
    Returns the new watch descriptor, or -1 on failure.
    """
    if old_wd >= 0:
        try:
            _libc.inotify_rm_watch(fd, old_wd)
        except Exception:
            pass
    try:
        if AUDIT_LOG.exists():
            wd = _libc.inotify_add_watch(
                fd, str(AUDIT_LOG).encode(), IN_MODIFY | IN_CLOSE_WRITE)
            return wd if wd >= 0 else -1
    except Exception:
        pass
    return -1

def wait_for_audit_change(fd: int, timeout: float) -> bool:
    """
    Block until audit.log likely has new content, or until timeout expires.

    Returns True if an event was received (caller should read), False on timeout.
    """
    try:
        r, _, _ = select.select([fd], [], [], timeout)
        if not r:
            return False
        # Drain pending inotify events so select() doesn't busy-loop
        try:
            os.read(fd, 4096)
        except BlockingIOError:
            pass
        return True
    except (OSError, ValueError):
        return False

# ====================== 安全辅助 ======================
def safe_path(p: str, base: Path) -> Path:
    resolved = Path(p).resolve()
    base_resolved = base.resolve()
    if resolved != base_resolved and base_resolved not in resolved.parents:
        raise ValueError(f"路径越界: {p}")
    return resolved


def run_cmd(argv: List[str]) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, check=False)


def sanitize(s: str, max_len: int = 512) -> str:
    cleaned = re.sub(r"[^\x20-\x7E\u4e00-\u9fff]", "", s or "")
    return cleaned[:max_len]


# ====================== 审计规则 ======================
AUDIT_RULES = [
    "-a exit,always -F arch=b64 -S connect -k net_guard_connect",
    "-a exit,always -F arch=b32 -S connect -k net_guard_connect",
    "-a exit,always -F arch=b64 -S execve -k net_guard_exec",
    "-a exit,always -F arch=b32 -S execve -k net_guard_exec",
]


def setup_audit():
    if run_cmd(["systemctl", "is-active", "--quiet", "auditd"]).returncode != 0:
        print("[!] auditd 未运行，请执行: systemctl start auditd", file=sys.stderr)
        sys.exit(1)
    for rule in AUDIT_RULES:
        run_cmd(["auditctl"] + shlex.split(rule))
    rules_file = Path("/etc/audit/rules.d/90-net-guard.rules")
    if not rules_file.exists():
        rules_file.write_text("\n".join(AUDIT_RULES) + "\n")
    print("[+] auditd 规则已加载并持久化。")


# ====================== audit 日志解析 ======================
EVENT_RE = re.compile(r"msg=audit\((\d+\.\d+):(\d+)\)")
KV_RE = re.compile(r'(\w+)=("(?:[^"\\]|\\.)*"|\S+)')


_audit_inode: Optional[int] = None


def _find_rotated_file(old_inode: int) -> Optional[Path]:
    """Locate a file in the audit log directory with the given inode."""
    try:
        for p in AUDIT_LOG.parent.iterdir():
            try:
                if p.stat().st_ino == old_inode:
                    return p
            except OSError:
                continue
    except OSError:
        pass
    return None


def tail_audit(offset: int) -> Tuple[List[str], int]:
    """
    Incrementally read audit.log; never consume a half-written line.

    Rotation handling:
      - If the inode changes (rename/recreate), drain the tail of the old file
        (from `offset` to EOF) before switching to the new file at offset 0.
      - If the file shrunk but the inode is the same, reset to 0.
    """
    global _audit_inode

    if not AUDIT_LOG.exists():
        return [], offset

    try:
        st = AUDIT_LOG.stat()
    except OSError:
        return [], offset

    all_lines: List[str] = []
    new_offset = offset

    # --- rotation: inode changed since last read ---
    if _audit_inode is not None and st.st_ino != _audit_inode:
        # Try to salvage unread bytes from the rotated file (usually audit.log.1)
        rotated = _find_rotated_file(_audit_inode)
        if rotated is not None:
            try:
                with rotated.open("r", errors="replace") as f:
                    f.seek(offset)
                    all_lines.extend(f.readlines())
            except OSError:
                pass
        # Switch to the new audit.log from the beginning
        offset = 0
        new_offset = 0

    _audit_inode = st.st_ino

    # --- defensive: same inode, but file truncated ---
    if st.st_size < offset:
        offset = 0
        new_offset = 0

    # --- read new content from current audit.log ---
    try:
        with AUDIT_LOG.open("r", errors="replace") as f:
            f.seek(offset)
            more = f.readlines()
            new_offset = f.tell()
            all_lines.extend(more)
    except OSError:
        return all_lines, new_offset

    # Don't consume a half-written line (no trailing newline)
    if all_lines and not all_lines[-1].endswith("\n"):
        new_offset -= len(all_lines[-1])
        all_lines = all_lines[:-1]

    return all_lines, new_offset

def group_events(lines: List[str]) -> Dict[str, Dict]:
    """Group audit log lines by event ID; keep only events with our key."""
    all_events: Dict[str, Dict] = {}
    for raw in lines:
        m = EVENT_RE.search(raw)
        if not m:
            continue
        eid = f"{m.group(1)}:{m.group(2)}"
        fields = {}
        for k, v in KV_RE.findall(raw):
            fields[k] = v.strip('"')
        ev = all_events.setdefault(eid, {"eid": eid, "types": [], "fields": {}})
        ev["types"].append(fields.get("type", ""))
        ev["fields"].update(fields)
    return {
        eid: ev for eid, ev in all_events.items()
        if ev["fields"].get("key") in ("net_guard_connect", "net_guard_exec")
    }


def parse_saddr(saddr_hex: str) -> Tuple[Optional[str], Optional[int]]:
    if not saddr_hex:
        return None, None
    try:
        raw = bytes.fromhex(saddr_hex)
    except ValueError:
        return None, None
    if len(raw) < 8:
        return None, None
    family = int.from_bytes(raw[0:2], "little")
    port = int.from_bytes(raw[2:4], "big")
    if family == 2:
        ip = ".".join(str(b) for b in raw[4:8])
        return ip, port
    if family == 10 and len(raw) >= 28:
        addr_bytes = raw[8:24]
        parts = [f"{addr_bytes[i]:02x}{addr_bytes[i+1]:02x}" for i in range(0, 16, 2)]
        return ":".join(parts), port
    return None, None


def extract_connect(ev: Dict) -> Optional[Dict]:
    f = ev["fields"]
    saddr = f.get("saddr", "")
    ip, port = parse_saddr(saddr)
    if port is None:
        return None
    return {
        "eid": ev["eid"],
        "pid": int(f.get("pid", 0) or 0),
        "ppid": int(f.get("ppid", 0) or 0),
        "comm": sanitize(f.get("comm", "")),
        "exe": sanitize(f.get("exe", "")),
        "uid": int(f.get("uid", -1) or -1),
        "remote_ip": ip or "?",
        "remote_port": port,
        "success": f.get("success", "?"),
    }


def extract_exec(ev: Dict) -> Optional[Dict]:
    f = ev["fields"]
    comm = sanitize(f.get("comm", ""))
    if not comm:
        return None
    return {
        "eid": ev["eid"],
        "pid": int(f.get("pid", 0) or 0),
        "ppid": int(f.get("ppid", 0) or 0),
        "comm": comm,
        "exe": sanitize(f.get("exe", "")),
        "uid": int(f.get("uid", -1) or -1),
    }


# ====================== 基线管理 ======================
def current_listen_ports() -> List[Dict]:
    out = []
    for path in ["/proc/net/tcp", "/proc/net/tcp6"]:
        try:
            lines = Path(path).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or parts[3] != "0A":
                continue
            _, port_hex = parts[1].split(":")
            port = int(port_hex, 16)
            out.append({"proto": "tcp6" if "6" in path else "tcp", "port": port})
    return out


def learn_mode(duration: int):
    learned: Dict[str, Dict] = {}
    offset = 0
    end = time.time() + duration

    if not AUDIT_LOG.exists():
        print(f"[!] audit log missing: {AUDIT_LOG}",
              file=sys.stderr, flush=True)
        return

    inotify_fd = setup_inotify_for_audit()
    use_inotify = inotify_fd is not None
    mode_desc = "inotify" if use_inotify else "poll"
    print(f"[*] 学习模式启动，持续 {duration} 秒。（事件通知: {mode_desc}）",
          flush=True)

    while time.time() < end:
        try:
            lines, offset = tail_audit(offset)
            events = group_events(lines)
            for ev in events.values():
                conn = extract_connect(ev)
                if not conn:
                    continue
                comm = conn["comm"].lower()
                port = conn["remote_port"]
                if comm in SHELL_COMMS or port in SUSPICIOUS_DEST_PORTS:
                    continue
                if conn["remote_ip"] in ("127.0.0.1", "::1") \
                        or conn["remote_ip"].startswith("127."):
                    continue
                key = f'{conn["exe"]}|{conn["comm"]}|{port}'
                if key not in learned:
                    learned[key] = {
                        "exe": conn["exe"],
                        "comm": conn["comm"],
                        "remote_port": port,
                        "count": 0,
                        "first_seen": datetime.now().isoformat(),
                    }
                learned[key]["count"] += 1
        except Exception as e:
            print(f"[!] learn loop error: {e}",
                  file=sys.stderr, flush=True)

        remaining = end - time.time()
        if remaining <= 0:
            break
        if use_inotify:
            wait_for_audit_change(inotify_fd, min(2.0, remaining))
        else:
            time.sleep(min(2.0, remaining))

    baseline_file = BASE_DIR / "learned_baseline.json"
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    existing = json.loads(baseline_file.read_text()) if baseline_file.exists() else {}
    existing.update(learned)
    baseline_file.write_text(json.dumps(existing, indent=2, ensure_ascii=False))
    print(f"[+] 学习完成，候选条目 {len(learned)} 条，已写入 {baseline_file}",
          flush=True)

def load_baseline() -> Dict[str, Dict]:
    f = BASE_DIR / "baseline.json"
    if not f.exists():
        return {}
    try:
        return json.loads(f.read_text())
    except Exception:
        return {}


# ====================== 检测引擎 ======================
def check_connect(conn: Dict, baseline: Dict[str, Dict]) -> Optional[Tuple[str, str, Dict]]:
    """Returns (severity, alert_type, data) or None."""
    comm = conn["comm"].lower()
    port = conn["remote_port"]
    exe = conn["exe"]

    base = {
        "pid": conn["pid"],
        "comm": conn["comm"],
        "exe": exe,
        "remote_ip": conn["remote_ip"],
        "remote_port": port,
    }

    if comm in SHELL_COMMS:
        return ("CRITICAL", "shell_outbound", base)
    if port in SUSPICIOUS_DEST_PORTS:
        return ("CRITICAL", "suspicious_port", base)
    is_web = any(w in comm for w in WEB_COMMS) or comm in WEB_USERS
    if is_web and port not in WEB_LEGIT_OUTBOUND_PORTS:
        return ("HIGH", "web_outbound", base)
    key = f"{exe}|{conn['comm']}|{port}"
    if baseline and key not in baseline:
        return ("MEDIUM", "new_connection", base)
    return None


def check_exec(exe_ev: Dict) -> Optional[Tuple[str, str, Dict]]:
    if exe_ev["comm"].lower() in SHELL_COMMS:
        return ("HIGH", "shell_exec", {
            "pid": exe_ev["pid"], "ppid": exe_ev["ppid"],
            "comm": exe_ev["comm"], "exe": exe_ev["exe"],
        })
    return None


# ====================== 告警输出 ======================
def _format_human(alert_type: str, data: dict) -> str:
    if alert_type == "shell_outbound":
        return f"Shell/网络工具外连: {data['comm']} (pid={data['pid']}, exe={data['exe']}) → {data['remote_ip']}:{data['remote_port']}"
    if alert_type == "suspicious_port":
        return f"外连命中高危端口 {data['remote_port']}: {data['comm']} (pid={data['pid']}, exe={data['exe']}) → {data['remote_ip']}:{data['remote_port']}"
    if alert_type == "web_outbound":
        return f"Web 进程异常外连: {data['comm']} (pid={data['pid']}, exe={data['exe']}) → {data['remote_ip']}:{data['remote_port']}"
    if alert_type == "new_connection":
        return f"未在基线中的外连: {data['comm']} (pid={data['pid']}, exe={data['exe']}) → {data['remote_ip']}:{data['remote_port']}（若为合法业务，请运行 --learn 补充基线）"
    if alert_type == "shell_exec":
        return f"Shell 解释器启动: {data['comm']} (pid={data['pid']}, ppid={data['ppid']}, exe={data['exe']})"
    return f"{alert_type}: {data}"


def emit(severity: str, alert_type: str, data: dict, log_file: Path):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    record = {"ts": ts, "severity": severity, "type": alert_type, **data}
    line_json = json.dumps(record, ensure_ascii=False)
    summary = _format_human(alert_type, data)
    print(f"[{ts}] [{severity}] {summary}", flush=True)
    try:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        with log_file.open("a") as f:
            f.write(line_json + "\n")
    except OSError as e:
        print(f"[!] failed to write alert file: {e}", file=sys.stderr, flush=True)


# ====================== 监控主循环 ======================
def monitor(baseline_file: Path, log_file: Path, interval: float = 2.0):
    baseline = load_baseline()
    print(f"[*] 监控启动，基线条目 {len(baseline)} 条。",
          file=sys.stderr, flush=True)

    offset = 0
    seen_exec: Dict[str, float] = {}

    setup = setup_inotify_for_audit()
    if setup is not None:
        inotify_fd, file_wd = setup
        use_inotify = True
    else:
        inotify_fd = None
        file_wd = -1
        use_inotify = False

    mode_desc = ("inotify (file watch, low-latency)"
                 if use_inotify else f"poll ({interval}s)")
    print(f"[*] 事件通知模式: {mode_desc}", file=sys.stderr, flush=True)

    # Track inode to detect rotation
    last_inode = None
    try:
        if AUDIT_LOG.exists():
            last_inode = AUDIT_LOG.stat().st_ino
    except OSError:
        pass

    while True:
        lines, offset = tail_audit(offset)
        events = group_events(lines)

        for ev in events.values():
            conn = extract_connect(ev)
            if conn:
                result = check_connect(conn, baseline)
                if result:
                    severity, atype, data = result
                    emit(severity, atype, data, log_file)
            exe_ev = extract_exec(ev)
            if exe_ev:
                dedup_key = f"{exe_ev['pid']}:{exe_ev['comm']}"
                now = time.time()
                if now - seen_exec.get(dedup_key, 0) > 60:
                    seen_exec[dedup_key] = now
                    result = check_exec(exe_ev)
                    if result:
                        severity, atype, data = result
                        emit(severity, atype, data, log_file)

        # --- Refresh file watch if rotation happened ---
        if use_inotify:
            try:
                cur_inode = AUDIT_LOG.stat().st_ino if AUDIT_LOG.exists() else None
            except OSError:
                cur_inode = None
            if cur_inode != last_inode:
                file_wd = refresh_file_watch(inotify_fd, file_wd)
                last_inode = cur_inode

        # --- Wait for next event or timeout ---
        if use_inotify:
            wait_for_audit_change(inotify_fd, interval)
        else:
            time.sleep(interval)

# ====================== 自检 ======================
def self_check() -> bool:
    ok = True
    if run_cmd(["systemctl", "is-active", "--quiet", "auditd"]).returncode != 0:
        print("[!] auditd 未运行", file=sys.stderr)
        ok = False
    if not AUDIT_LOG.exists():
        print(f"[!] 审计日志不存在: {AUDIT_LOG}", file=sys.stderr)
        ok = False
    rules = run_cmd(["auditctl", "-l"]).stdout
    if "net_guard_connect" not in rules:
        print("[!] audit 规则未加载，请先运行 --setup-audit", file=sys.stderr)
        ok = False
    return ok


# ====================== 入口 ======================
def main():
    ap = argparse.ArgumentParser(description="Net Guard — auditd 异常连接监测")
    ap.add_argument("--setup-audit", action="store_true")
    ap.add_argument("--learn", action="store_true")
    ap.add_argument("--duration", type=int, default=3600)
    ap.add_argument("--monitor", action="store_true")
    ap.add_argument("--self-check", action="store_true")
    ap.add_argument("--baseline", default=str(BASE_DIR / "baseline.json"))
    ap.add_argument("--log", default=str(LOG_DIR / "alerts.log"))
    args = ap.parse_args()

    if args.self_check:
        sys.exit(0 if self_check() else 1)

    if args.setup_audit:
        setup_audit()
    elif args.learn:
        learn_mode(args.duration)
    elif args.monitor:
        baseline_file = safe_path(args.baseline, BASE_DIR)
        log_file = safe_path(args.log, LOG_DIR)
        monitor(baseline_file, log_file)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
