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
    "kill_pid_on_critical": False,   # 默认关闭，启用后对 CRITICAL 直接 SIGKILL 违规进程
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
    """Create inotify fd watching the directory of the alert log."""
    fd = _libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
    if fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"inotify_init1 failed: {os.strerror(err)}")
    # Watch the DIRECTORY, not the file — survives log rotation / rename
    watch_dir = str(path.parent).encode()
    wd = _libc.inotify_add_watch(
        fd, watch_dir,
        IN_MODIFY | IN_CLOSE_WRITE,
    )
    if wd < 0:
        err = ctypes.get_errno()
        os.close(fd)
        raise OSError(err, f"inotify_add_watch failed: {os.strerror(err)}")
    return fd


def wait_for_change(fd: int, timeout: float) -> bool:
    """Return True if the file changed, False if timeout."""
    try:
        r, _, _ = select.select([fd], [], [], timeout)
        if not r:
            return False
        # Drain all pending events
        try:
            os.read(fd, 4096)
        except BlockingIOError:
            pass
        return True
    except (OSError, ValueError):
        return False

# ==================== Kill safety ====================
# PIDs that must NEVER be killed under any circumstance.
_PROTECTED_PIDS = {1}  # PID 1 = init / systemd


def _is_safe_to_kill(pid: int) -> bool:
    """Return True only if it is safe to SIGKILL this PID."""
    if pid <= 1:
        return False             # PID 0 or 1 — never kill
    if pid == os.getpid():
        return False             # never kill self
    if pid == os.getppid():
        return False             # never kill parent
    if pid in _PROTECTED_PIDS:
        return False
    try:
        if os.getpgrp() == pid:
            return False         # never kill our process group leader
    except OSError:
        pass
    # Walk ancestors: refuse if pid is any of our ancestors
    try:
        cur = os.getpid()
        seen = set()
        for _ in range(32):
            if cur in seen or cur <= 1:
                break
            seen.add(cur)
            try:
                with open(f"/proc/{cur}/stat") as f:
                    ppid = int(f.read().rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                break
            if pid == ppid:
                return False
            cur = ppid
    except OSError:
        pass
    return True


def _try_kill_pid(pid: int, ip: str) -> None:
    """
    Attempt to SIGKILL `pid`, with safety checks and full logging.
    Never raises — failures are logged and swallowed.
    """
    if not _is_safe_to_kill(pid):
        log(f"拒绝终止 pid={pid}（受保护：init/self/parent）ip={ip}")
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
# Ranges we should NEVER auto-ban:
#   - Loopback (banning self = broken responder)
#   - RFC 1918 private (banning internal services)
#   - Link-local (banning garbage)
#   - CGN (carrier-grade NAT, user is behind it)
#   - Multicast / reserved
#
# Deliberately EXCLUDED from this list:
#   - TEST-NET-1/2/3 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24)
#     These are documentation addresses; safe test targets. A real attacker
#     won't have services there, but a test harness might. Ban is safe.
_DO_NOT_BAN_CIDRS = (
    # IPv4 loopback
    "127.0.0.0/8",
    # IPv4 RFC 1918 private
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    # IPv4 link-local (APIPA)
    "169.254.0.0/16",
    # IPv4 CGN (carrier-grade NAT — mobile / ISP)
    "100.64.0.0/10",
    # IPv4 multicast and reserved
    "224.0.0.0/4",
    "240.0.0.0/4",
    "0.0.0.0/8",
    # IPv6 equivalents
    "::1/128",
    "fe80::/10",
    "fc00::/7",
    "ff00::/8",
)


def is_do_not_ban_ip(addr) -> bool:
    """
    Return True if this address belongs to a range we should NEVER ban.

    Accepts an ipaddress.ip_address object.
    """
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
        return True  # permanent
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
    """
    探测当前 nftables 中存在的 filter 表，返回 '族 表名' 字符串。
    优先使用 policy 中显式配置的；否则依次探测 inet filter、ip filter。
    """
    explicit = policy.get("nft_table", "").strip()
    if explicit:
        parts = explicit.split()
        if len(parts) == 2:
            r = run(["nft", "list", "table", *parts])
            if r and r.returncode == 0:
                return explicit

    # 自动探测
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
    """检查链中是否已有同样的 drop 规则，避免重复插入。"""
    r = run(["nft", "list", "chain", *table_parts, chain])
    if not r or r.returncode != 0:
        return False
    # 简化的存在性检测：检查 match_clause 的关键 token 是否在输出中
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
        # set 已存在；仍需确保链上有 drop 规则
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
    """
    在 input 和 output 链的最前面插入 drop 规则。
    - INPUT:  ip saddr @set drop  → 阻止 C2 → 受害机
    - OUTPUT: ip daddr @set drop  → 阻止受害机 → C2（这是杀死反向 shell 的关键）
    用 `nft insert rule`（默认位置 0）确保先于任何 established accept 规则执行。
    """
    # INPUT
    in_clause = ["ip", "saddr", "@" + set_name, "drop"]
    if not _nft_rule_exists("input", in_clause, table_parts):
        run(["nft", "insert", "rule", *table_parts, "input"] + in_clause)
        log(f"已插入 INPUT 链 drop 规则（ip saddr @{set_name}）")
    else:
        log(f"INPUT 链已存在 drop 规则，跳过")

    # OUTPUT
    out_clause = ["ip", "daddr", "@" + set_name, "drop"]
    if not _nft_rule_exists("output", out_clause, table_parts):
        run(["nft", "insert", "rule", *table_parts, "output"] + out_clause)
        log(f"已插入 OUTPUT 链 drop 规则（ip daddr @{set_name}）")
    else:
        log(f"OUTPUT 链已存在 drop 规则，跳过")


def kill_existing_connections(ip: str) -> None:
    """
    用 conntrack 强制删除该 IP 的所有连接跟踪条目。
    这样即使新包侥幸绕过了 drop 规则，内核也会因为找不到状态而丢弃
    或发 RST，已建立的连接会被立即切断。
    """
    for direction, flag in (("目的", "-d"), ("源", "-s")):
        r = run(["conntrack", "-D", flag, ip], timeout=5)
        if r and r.returncode == 0:
            # conntrack -D 成功时输出若干行
            lines = (r.stdout or "").strip().splitlines()
            log(f"conntrack: 删除{direction}为 {ip} 的 {len(lines)} 条连接跟踪条目")
        elif r and "0 flow entries have been deleted" in (r.stdout or ""):
            pass  # nothing to delete, not an error
        elif r is None:
            log("conntrack 命令不可用（未安装 conntrack-tools？）")
            return


def nft_ban(ip: str, seconds: int, policy: dict) -> bool:
    if not nft_ensure_set(policy):
        return False
    table_parts = _DETECTED_TABLE.split()
    set_name = policy["nft_set"]

    # 先 delete 再 add，保证每次触发都刷新 timeout（延长封禁）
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

    # ★ 关键：立即切断已建立的连接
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
    """在 INPUT 和 OUTPUT 链的第 1 位置插入规则（而非追加到末尾）。"""
    # 检查是否已有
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
    run(["ipset", "del", name, ip])  # 忽略失败
    if seconds > 0:
        argv = ["ipset", "add", name, ip, "timeout", str(seconds)]
    else:
        argv = ["ipset", "add", name, ip]
    r = run(argv)
    if not (r and r.returncode == 0):
        log(f"ipset 封禁 {ip} 失败: {r.stderr if r else 'no output'}")
        return False
    # ★ 立即切断已建立连接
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
    # Remove first (ignore failure)
    del_argv = ["firewall-cmd"]
    if zone:
        del_argv += [f"--zone={zone}"]
    del_argv += [f"--remove-rich-rule={rich}"]
    run(del_argv)
    # Add with fresh timeout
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
    """
    Return list of IPs that should be banned for this alert.

    Design:
      - Gateway mode (forward_suspicious_port): ban the DESTINATION (C2).
      - Local audit mode (shell_outbound, suspicious_port): ban the REMOTE IP.

    Security:
      - Only IPs validated via ipaddress.ip_address before return.
      - Loopback / private / link-local / CGN / multicast / reserved ranges
        are excluded (banning them would be harmful or useless).
      - TEST-NET ranges are bannable — they're safe test targets.
      - Malformed data returns [] (skip).

    Returns [] silently when the alert isn't actionable. Callers should
    distinguish "not actionable" from "banned" via logs elsewhere.
    """
    atype = obj.get("type", "")
    if obj.get("severity") != "CRITICAL":
        return []

    data = obj.get("data", obj)

    # Gateway mode: ban the destination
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

    # Standalone mode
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
    """
    Ban `ip` for `seconds`, save state, and log with optional context.

    `extra` is a dict of additional context fields (e.g. mode, src_ip) that
    will be appended to the log line. Default None.
    """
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

    # Try to set up inotify. If it fails (e.g. unusual filesystem),
    # fall back to pure polling with the given interval.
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

            if not policy.get("enabled"):
                if args.once:
                    break
                if use_inotify:
                    wait_for_audit_change(inotify_fd, args.interval)
                else:
                    time.sleep(args.interval)
                continue

            alerts, offset = read_new_alerts(offset)
            for obj in alerts:
                # --- extract PID once per alert ---
                data = obj.get("data", obj)
                try:
                    alert_pid = int(data.get("pid", 0) or 0)
                except (TypeError, ValueError):
                    alert_pid = 0

                # --- extract IPs (may be empty if nothing to ban) ---
                ips = extract_ips_from_alert(obj)

                for ip in ips:
                    if is_whitelisted(ip, policy):
                        log(f"跳过白名单 IP: {ip}")
                        continue

                    secs = int(policy.get("ban_seconds", 3600))
                    extra = {}
                    if obj.get("mode") == "gateway":
                        extra["mode"] = "gateway"
                        extra["src_ip"] = data.get("src_ip", "")
                    handle_ban(ip, secs, policy,
                               obj.get("type", "?"), extra=extra)

                    # --- kill the offending process (optional) ---
                    if (policy.get("kill_pid_on_critical", False)
                            and alert_pid > 0):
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
                wait_for_audit_change(inotify_fd, max(5.0, args.interval))
            except Exception:
                time.sleep(args.interval)
        else:
            time.sleep(args.interval)

if __name__ == "__main__":
    main()
