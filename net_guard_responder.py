#!/usr/bin/env python3
"""
net_guard_responder.py — 基于 alerts.log 的主动封禁器（fail2ban 风格）

每次同一 IP 再次触发 CRITICAL 时，会重新封禁并延长计时（delete → add），
而不是静默失败。状态文件记录延长时间与次数。
"""
import argparse
import ipaddress
import json
import os
import signal
import re
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path
# --- inotify support (zero external deps, ctypes only) ---
import ctypes
import ctypes.util
import select

ALERT_LOG = Path("/var/log/net-guard/alerts.log")
POLICY_FILE = Path("/etc/net-guard/responder.json")
STATE_FILE = Path("/var/lib/net-guard/responder_state.json")
BAN_LOG = Path("/var/log/net-guard/bans.log")

DEFAULT_POLICY = {
    "enabled": False,
    "backend": "nftables",
    "ban_seconds": 3600,
    "whitelist": [],
    "nft_table": "inet filter",
    "nft_set": "netguard_blocklist",
    "ipset_name": "netguard_block",
    "firewalld_zone": "",
    "only_shell_outbound": False,
    "kill_pid_on_critical": False,
}

# Linux inotify constants
IN_MODIFY       = 0x00000002
IN_CLOSE_WRITE  = 0x00000008
IN_NONBLOCK     = 0x00000800
IN_CLOEXEC      = 0x00080000

_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
_libc.inotify_init1.argtypes = [ctypes.c_int]
_libc.inotify_init1.restype = ctypes.c_int
_libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
_libc.inotify_add_watch.restype = ctypes.c_int


def setup_inotify(path: Path):
    fd = _libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"inotify_init1 failed: {os.strerror(err)}")

    # 1. Watch the file itself for writes
    wd_file = _libc.inotify_add_watch(
        fd, str(path).encode(),
        IN_MODIFY | IN_CLOSE_WRITE,
    )
    if wd_file < 0:
        err = ctypes.get_errno()
        os.close(fd)
        raise OSError(err, f"inotify_add_watch(file) failed: {os.strerror(err)}")

    # 2. Watch the directory for rotation (new file appears)
    IN_CREATE = 0x00000100
    IN_MOVED_TO = 0x00000080
    wd_dir = _libc.inotify_add_watch(
        fd, str(path.parent).encode(),
        IN_CREATE | IN_MOVED_TO,
    )
    if wd_dir < 0:
        # Directory watch is optional — the file watch is the important one
        pass
    return fd

def wait_for_change(fd: int, timeout: float) -> bool:
    """Return True if the file changed, False if timeout."""
    try:
        r, _, _ = select.select([fd], [], [], timeout)
        if not r:
            return False
        try:
            os.read(fd, 4096)
        except BlockingIOError:
            pass
        return True
    except (OSError, ValueError):
        return False


# ==================== Kill safety ====================
_PROTECTED_PIDS = {1}


def _is_safe_to_kill(pid: int) -> bool:
    """Return True only if it is safe to SIGKILL this PID."""
    if pid <= 1:
        return False
    if pid == os.getpid():
        return False
    if pid == os.getppid():
        return False
    if pid in _PROTECTED_PIDS:
        return False
    try:
        if os.getpgrp() == pid:
            return False
    except OSError:
        pass
    # Walk ancestors. If we cannot verify ancestry (e.g. /proc read error),
    # refuse to kill — a false negative is far cheaper than killing init.
    try:
        cur = os.getpid()
        seen = set()
        for _ in range(64):
            if cur in seen or cur <= 1:
                break
            seen.add(cur)
            try:
                with open(f"/proc/{cur}/stat") as f:
                    ppid = int(f.read().rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                return False
            if pid == ppid:
                return False
            cur = ppid
    except OSError:
        return False
    return True


def _try_kill_pid(pid: int, ip: str) -> None:
    """SIGKILL `pid`, with safety checks and full logging. Never raises."""
    if not _is_safe_to_kill(pid):
        log(f"拒绝终止 pid={pid}（受保护：init/self/parent/无法验证）ip={ip}")
        return
    try:
        os.kill(pid, signal.SIGKILL)
        log(f"已 SIGKILL 违规进程 pid={pid} (ip={ip})")
    except ProcessLookupError:
        log(f"进程 pid={pid} 已不存在（ip={ip}）")
    except PermissionError:
        log(f"无权限终止 pid={pid}（ip={ip}）")
    except Exception as e:
        log(f"终止 pid={pid} 失败: {e}")


def log(msg: str) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    # Strip CR/LF to prevent log injection via attacker-controlled fields
    msg = msg.replace("\r", " ").replace("\n", " ")
    line = f"[{ts}] {msg}"
    try:
        print(line, flush=True)
    except (BrokenPipeError, OSError):
        pass
    try:
        BAN_LOG.parent.mkdir(parents=True, exist_ok=True)
        with BAN_LOG.open("a") as f:
            f.write(line + "\n")
    except OSError:
        pass


def run(argv, timeout=15):
    try:
        return subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, shell=False
        )
    except subprocess.TimeoutExpired:
        return None
    except FileNotFoundError:
        return None


def now_iso() -> str:
    return datetime.now().isoformat()


def load_policy() -> dict:
    if POLICY_FILE.exists():
        try:
            user = json.loads(POLICY_FILE.read_text())
            merged = dict(DEFAULT_POLICY)
            merged.update(user)
            return merged
        except Exception:
            pass
    return dict(DEFAULT_POLICY)


def is_whitelisted(ip: str, policy: dict) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    for entry in policy.get("whitelist", []):
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


# ==================== "Do not ban" policy ====================
_DO_NOT_BAN_CIDRS = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "0.0.0.0/8",
    "::1/128",
    "fe80::/10",
    "fc00::/7",
    "ff00::/8",
)


def is_do_not_ban_ip(addr) -> bool:
    for cidr in _DO_NOT_BAN_CIDRS:
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


# ==================== 状态文件 ====================
def _load_state() -> dict:
    if STATE_FILE.exists():
        try:
            data = json.loads(STATE_FILE.read_text())
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def _save_state(state: dict) -> None:
    try:
        STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
        tmp = STATE_FILE.parent / ".responder_state.json.tmp"
        tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False))
        tmp.replace(STATE_FILE)
    except Exception:
        pass


def _is_banned_now(entry: dict) -> bool:
    if not entry or not isinstance(entry, dict):
        return False
    seconds = int(entry.get("seconds", 0) or 0)
    if seconds <= 0:
        return True
    try:
        banned_at = datetime.fromisoformat(entry["banned_at"])
        return (datetime.now() - banned_at).total_seconds() < seconds
    except Exception:
        return False


def cleanup_expired() -> None:
    state = _load_state()
    kept = {ip: e for ip, e in state.items() if _is_banned_now(e)}
    if len(kept) != len(state):
        _save_state(kept)


# ==================== 动态探测 nftables 表族 ====================
_DETECTED_TABLE = None


def detect_nft_table(policy: dict) -> str:
    explicit = policy.get("nft_table", "").strip()
    if explicit:
        parts = explicit.split()
        if len(parts) == 2:
            r = run(["nft", "list", "table", *parts])
            if r and r.returncode == 0:
                return explicit
    for candidate in ("inet filter", "ip filter"):
        parts = candidate.split()
        r = run(["nft", "list", "table", *parts])
        if r and r.returncode == 0:
            log(f"nftables 探测成功: 使用表 '{candidate}'")
            return candidate
    log("nftables 探测失败: 未找到 inet filter 或 ip filter 表。")
    return ""


# ==================== 后端 1：nftables ====================
def _nft_rule_exists(chain: str, match_clause: list, table_parts: list) -> bool:
    r = run(["nft", "list", "chain", *table_parts, chain])
    if not r or r.returncode != 0:
        return False
    needle = " ".join(match_clause)
    return needle in r.stdout


def nft_ensure_set(policy: dict) -> bool:
    global _DETECTED_TABLE
    if _DETECTED_TABLE is None:
        _DETECTED_TABLE = detect_nft_table(policy)
    if not _DETECTED_TABLE:
        log("无法确定 nftables 表，封禁中止。")
        return False

    table_parts = _DETECTED_TABLE.split()
    set_name = policy["nft_set"]

    r = run(["nft", "list", "set", *table_parts, set_name])
    if r and r.returncode == 0:
        _ensure_nft_drop_rules(policy, table_parts, set_name)
        return True

    r = run([
        "nft", "add", "set", *table_parts, set_name,
        "{", "type", "ipv4_addr", ";", "flags", "timeout", ";",
        "timeout", "1h", ";", "}",
    ])
    if r and r.returncode == 0:
        _ensure_nft_drop_rules(policy, table_parts, set_name)
        log(f"nftables set {set_name} 已创建于表 '{_DETECTED_TABLE}'")
        return True

    log(f"nftables set 创建失败: {r.stderr if r else 'nft not found'}")
    return False


def _ensure_nft_drop_rules(policy: dict, table_parts: list, set_name: str) -> None:
    in_clause = ["ip", "saddr", "@" + set_name, "drop"]
    if not _nft_rule_exists("input", in_clause, table_parts):
        run(["nft", "insert", "rule", *table_parts, "input"] + in_clause)
        log(f"已插入 INPUT 链 drop 规则（ip saddr @{set_name}）")
    else:
        log("INPUT 链已存在 drop 规则，跳过")

    out_clause = ["ip", "daddr", "@" + set_name, "drop"]
    if not _nft_rule_exists("output", out_clause, table_parts):
        run(["nft", "insert", "rule", *table_parts, "output"] + out_clause)
        log(f"已插入 OUTPUT 链 drop 规则（ip daddr @{set_name}）")
    else:
        log("OUTPUT 链已存在 drop 规则，跳过")


def kill_existing_connections(ip: str) -> None:
    for direction, flag in (("目的", "-d"), ("源", "-s")):
        r = run(["conntrack", "-D", flag, ip], timeout=5)
        if r and r.returncode == 0:
            lines = (r.stdout or "").strip().splitlines()
            log(f"conntrack: 删除{direction}为 {ip} 的 {len(lines)} 条连接跟踪条目")
        elif r and "0 flow entries have been deleted" in (r.stdout or ""):
            pass
        elif r is None:
            log("conntrack 命令不可用（未安装 conntrack-tools？）")
            return


def nft_ban(ip: str, seconds: int, policy: dict) -> bool:
    if not nft_ensure_set(policy):
        return False
    table_parts = _DETECTED_TABLE.split()
    set_name = policy["nft_set"]

    run(["nft", "delete", "element", *table_parts, set_name, "{", ip, "}"])

    if seconds > 0:
        argv = ["nft", "add", "element", *table_parts, set_name,
                "{", ip, "timeout", f"{seconds}s", "}"]
    else:
        argv = ["nft", "add", "element", *table_parts, set_name, "{", ip, "}"]
    r = run(argv)
    if not (r and r.returncode == 0):
        log(f"nft 封禁 {ip} 失败: {r.stderr if r else 'no output'}")
        return False

    kill_existing_connections(ip)
    return True


def nft_unban(ip: str, policy: dict) -> bool:
    if not _DETECTED_TABLE:
        return False
    table_parts = _DETECTED_TABLE.split()
    set_name = policy["nft_set"]
    r = run(["nft", "delete", "element", *table_parts, set_name, "{", ip, "}"])
    return bool(r and r.returncode == 0)


# ==================== 后端 2：iptables + ipset ====================
def ipset_ensure(policy: dict) -> bool:
    name = policy["ipset_name"]
    r = run(["ipset", "list", "-n", name])
    if r and r.returncode == 0 and name in r.stdout.splitlines():
        _ensure_iptables_rules(policy, name)
        return True
    r = run(["ipset", "create", name, "hash:ip", "timeout", "3600"])
    if r and r.returncode == 0:
        _ensure_iptables_rules(policy, name)
        log(f"ipset {name} 已创建")
        return True
    log(f"ipset 创建失败: {r.stderr if r else 'ipset not found'}")
    return False


def _ensure_iptables_rules(policy: dict, name: str) -> None:
    def rule_exists(chain: str, direction_flag: str) -> bool:
        r = run(["iptables", "-S", chain])
        if not r or r.returncode != 0:
            return False
        needle = f"--match-set {name} {direction_flag} -j DROP"
        return needle in r.stdout

    if not rule_exists("INPUT", "src"):
        run(["iptables", "-I", "INPUT", "1",
             "-m", "set", "--match-set", name, "src", "-j", "DROP"])
        log(f"已插入 iptables INPUT 链 drop 规则（src @{name}）")

    if not rule_exists("OUTPUT", "dst"):
        run(["iptables", "-I", "OUTPUT", "1",
             "-m", "set", "--match-set", name, "dst", "-j", "DROP"])
        log(f"已插入 iptables OUTPUT 链 drop 规则（dst @{name}）")


def iptables_ban(ip: str, seconds: int, policy: dict) -> bool:
    if not ipset_ensure(policy):
        return False
    name = policy["ipset_name"]
    run(["ipset", "del", name, ip])
    if seconds > 0:
        argv = ["ipset", "add", name, ip, "timeout", str(seconds)]
    else:
        argv = ["ipset", "add", name, ip]
    r = run(argv)
    if not (r and r.returncode == 0):
        log(f"ipset 封禁 {ip} 失败: {r.stderr if r else 'no output'}")
        return False
    kill_existing_connections(ip)
    return True


def iptables_unban(ip: str, policy: dict) -> bool:
    name = policy["ipset_name"]
    r = run(["ipset", "del", name, ip])
    return bool(r and r.returncode == 0)


# ==================== 后端 3：firewalld ====================
def firewalld_ban(ip: str, seconds: int, policy: dict) -> bool:
    zone = policy.get("firewalld_zone") or ""
    rich = f'rule family="ipv4" source address="{ip}" drop'
    del_argv = ["firewall-cmd"]
    if zone:
        del_argv += [f"--zone={zone}"]
    del_argv += [f"--remove-rich-rule={rich}"]
    run(del_argv)
    add_argv = ["firewall-cmd"]
    if zone:
        add_argv += [f"--zone={zone}"]
    add_argv += [f"--add-rich-rule={rich}"]
    if seconds > 0:
        add_argv += [f"--timeout={seconds}"]
    r = run(add_argv)
    if r and r.returncode == 0:
        return True
    log(f"firewalld 封禁 {ip} 失败: {r.stderr if r else 'firewall-cmd not found'}")
    return False


def firewalld_unban(ip: str, policy: dict) -> bool:
    zone = policy.get("firewalld_zone") or ""
    rich = f'rule family="ipv4" source address="{ip}" drop'
    argv = ["firewall-cmd"]
    if zone:
        argv += [f"--zone={zone}"]
    argv += [f"--remove-rich-rule={rich}"]
    r = run(argv)
    return bool(r and r.returncode == 0)


def dispatch_ban(ip: str, seconds: int, policy: dict) -> bool:
    backend = policy.get("backend", "nftables")
    if backend == "nftables":
        return nft_ban(ip, seconds, policy)
    if backend == "iptables":
        return iptables_ban(ip, seconds, policy)
    if backend == "firewalld":
        return firewalld_ban(ip, seconds, policy)
    log(f"未知 backend: {backend}")
    return False


# ==================== 告警解析 ====================
def extract_ips_from_alert(obj: dict) -> list:
    atype = obj.get("type", "")
    if obj.get("severity") != "CRITICAL":
        return []
    data = obj.get("data", obj)

    if atype == "forward_suspicious_port":
        dst_ip = data.get("remote_ip", "")
        if not dst_ip or dst_ip == "?":
            return []
        try:
            addr = ipaddress.ip_address(dst_ip)
        except ValueError:
            return []
        if is_do_not_ban_ip(addr):
            return []
        return [dst_ip]

    if atype not in ("shell_outbound", "suspicious_port"):
        return []
    rip = data.get("remote_ip", "")
    if not rip or rip == "?":
        return []
    try:
        addr = ipaddress.ip_address(rip)
    except ValueError:
        return []
    if is_do_not_ban_ip(addr):
        return []
    return [rip]


def read_new_alerts(offset):
    try:
        if not ALERT_LOG.exists():
            return [], offset
        size = ALERT_LOG.stat().st_size
    except OSError:
        return [], offset
    if size < offset:
        offset = 0
    try:
        with ALERT_LOG.open("r", errors="replace") as f:
            f.seek(offset)
            lines = f.readlines()
            new_offset = f.tell()
    except OSError:
        return [], offset
    if lines and not lines[-1].endswith("\n"):
        new_offset -= len(lines[-1])
        lines = lines[:-1]
    out = []
    for ln in lines:
        ln = ln.strip()
        if not ln.startswith("{"):
            continue
        try:
            obj = json.loads(ln)
            if isinstance(obj, dict):
                out.append(obj)
        except Exception:
            continue
    return out, new_offset


# ==================== 封禁 / 延长 ====================
def handle_ban(ip: str, seconds: int, policy: dict,
               reason: str, extra: dict = None) -> None:
    state = _load_state()
    was_banned = _is_banned_now(state.get(ip))
    ok = dispatch_ban(ip, seconds, policy)
    if not ok:
        log(f"封禁 {ip} 失败（backend={policy['backend']}）")
        return

    now = now_iso()
    extra_str = ""
    if extra:
        parts = [f"{k}={v}" for k, v in extra.items() if v]
        if parts:
            extra_str = " (" + ", ".join(parts) + ")"

    if was_banned:
        entry = state.get(ip, {})
        entry["extension_count"] = int(entry.get("extension_count", 0)) + 1
        entry["last_extended_at"] = now
        entry["banned_at"] = now
        entry["seconds"] = seconds
        entry["backend"] = policy["backend"]
        entry["reason"] = reason
        state[ip] = entry
        log(f"延长封禁 {ip} (+{seconds}s, "
            f"第 {entry['extension_count']} 次延长, "
            f"backend={policy['backend']}) 原因={reason}{extra_str}")
    else:
        state[ip] = {
            "banned_at": now,
            "seconds": seconds,
            "backend": policy["backend"],
            "reason": reason,
            "extension_count": 0,
        }
        log(f"封禁 {ip} ({seconds}s, backend={policy['backend']}) "
            f"原因={reason}{extra_str}")
    _save_state(state)


# ==================== 主循环 ====================
def main():
    ap = argparse.ArgumentParser(description="Net Guard Responder")
    ap.add_argument("--interval", type=float, default=2.0,
                    help="Fallback poll interval (s) when no inotify event")
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()

    policy = load_policy()
    offset = ALERT_LOG.stat().st_size if ALERT_LOG.exists() else 0

    try:
        inotify_fd = setup_inotify(ALERT_LOG)
        use_inotify = True
    except Exception as e:
        log(f"inotify unavailable ({e}); falling back to polling "
            f"every {args.interval}s")
        inotify_fd = None
        use_inotify = False

    log(f"Responder 启动: enabled={policy['enabled']} "
        f"backend={policy['backend']} kill={policy['kill_pid_on_critical']} ban={policy['ban_seconds']}s "
        f"mode={'inotify' if use_inotify else 'poll'}")

    iterations = 0
    while True:
        try:
            policy = load_policy()
            iterations += 1
            if iterations % 300 == 0:
                cleanup_expired()

            # Clamp ban_seconds once per policy load. A hand-edited
            # responder.json with a string or huge number must not crash
            # the alert loop.
            raw_secs = policy.get("ban_seconds", 3600)
            try:
                ban_secs = max(0, min(86400 * 30, int(raw_secs)))
            except (TypeError, ValueError):
                ban_secs = 3600

            if not policy.get("enabled"):
                if args.once:
                    break
                if use_inotify:
                    wait_for_change(inotify_fd, args.interval)
                else:
                    time.sleep(args.interval)
                continue

            alerts, offset = read_new_alerts(offset)
            for obj in alerts:
                data = obj.get("data", obj)
                try:
                    alert_pid = int(data.get("pid", 0) or 0)
                except (TypeError, ValueError):
                    alert_pid = 0

                ips = extract_ips_from_alert(obj)

                for ip in ips:
                    if is_whitelisted(ip, policy):
                        log(f"跳过白名单 IP: {ip}")
                        continue

                    extra = {}
                    if obj.get("mode") == "gateway":
                        extra["mode"] = "gateway"
                        extra["src_ip"] = data.get("src_ip", "")
                    handle_ban(ip, ban_secs, policy,
                               obj.get("type", "?"), extra=extra)

                    if (policy.get("kill_pid_on_critical", False)
                            and alert_pid > 1):
                        _try_kill_pid(alert_pid, ip)

        except Exception as e:
            import traceback
            log(f"[!] 主循环异常（已恢复）: {type(e).__name__}: {e}")
            log(traceback.format_exc().splitlines()[-1])
            time.sleep(1)

        if args.once:
            break

        if use_inotify:
            try:
                wait_for_change(inotify_fd, max(5.0, args.interval))
            except Exception:
                time.sleep(args.interval)
        else:
            time.sleep(args.interval)


if __name__ == "__main__":
    main()
