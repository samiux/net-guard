#!/usr/bin/env python3
"""
net_guard_api.py — Net Guard Web API (hardened)
Binds 127.0.0.1 only. All /api/* except /api/ping requires Bearer token.
"""
import ipaddress
import argparse
import http.server
import json
import os
import re
import secrets
import socketserver
import subprocess
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import urlparse, parse_qs
import logging

STATIC_DIR = Path("/usr/bin/net-guard/api")
ALERT_LOG = Path("/var/log/net-guard/alerts.log")
ACTION_LOG = Path("/var/log/net-guard/api_actions.log")
BASELINE_FILE = Path("/etc/net-guard/baseline.json")
LEARNED_FILE = Path("/etc/net-guard/learned_baseline.json")
TOKEN_FILE = Path("/run/net-guard/api_token")

RESPONDER_POLICY = Path("/etc/net-guard/responder.json")
RESPONDER_STATE = Path("/var/lib/net-guard/responder_state.json")

ALLOWED_UNITS = {"net-guard.service", "auditd.service", "net-guard-learn.service"}
ALLOWED_ACTIONS = {"start", "stop", "restart"}
MAX_LEARN_DURATION = 3600
MAX_BODY_SIZE = 16 * 1024
MAX_AUTH_HEADER_LEN = 256
MAX_HOST_LEN = 255
HANDLER_TIMEOUT = 30
MAX_CONNECTIONS = 50
STATUS_CACHE_TTL = 1.0
LEARN_STATUS_CACHE_TTL = 5.0
RATE_WINDOW = 60
RATE_MAX = 10
GET_RATE_WINDOW = 60
GET_RATE_MAX = 120
MAX_ALERTS_RETURN = 2000
ALERTS_READ_WINDOW = 4 * 1024 * 1024  # bytes

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("net_guard_api")

API_TOKEN = secrets.token_urlsafe(32)

_rate_lock = threading.Lock()
_action_times = defaultdict(list)

_status_cache = {"ts": 0.0, "value": None}
_status_lock = threading.Lock()

_learn_status_cache = {"ts": 0.0, "value": None}
_learn_status_lock = threading.Lock()


def sanitize_log(s, max_len: int = 512) -> str:
    if not isinstance(s, str):
        s = str(s)
    return re.sub(r"[^\x20-\x7E]", " ", s)[:max_len]


def rate_check(key: str, max_hits: int = RATE_MAX, window: int = RATE_WINDOW) -> bool:
    now = time.time()
    with _rate_lock:
        times = _action_times[key]
        times[:] = [t for t in times if now - t < window]
        if len(times) >= max_hits:
            return False
        times.append(now)
        return True


def atomic_write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / (f".{path.name}.tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False))
    os.replace(tmp, path)


def publish_token(token: str) -> None:
    try:
        parent = TOKEN_FILE.parent
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # Only chmod if it is a real directory (do not follow symlinks)
        try:
            if parent.is_dir() and not parent.is_symlink():
                os.chmod(parent, 0o700)
        except OSError:
            pass
        tmp = parent / ".api_token.tmp"
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, token.encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, TOKEN_FILE)
    except OSError as e:
        log.warning("cannot publish token file: %s", e)


def audit_sensitive_file_permissions() -> None:
    for path in (BASELINE_FILE, LEARNED_FILE, ALERT_LOG, ACTION_LOG):
        try:
            if path.exists():
                st = path.stat()
                if st.st_mode & 0o022:
                    log.warning("insecure permissions on %s: mode=%o", path, st.st_mode & 0o777)
        except OSError:
            pass


def log_action(action: str, unit: str, result: dict, client: str) -> None:
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ok = "ok" if result.get("returncode") == 0 and not result.get("error") else "fail"
    line = (
        f"[{ts}] client={sanitize_log(client, 64)} "
        f"action={sanitize_log(action, 32)} unit={sanitize_log(unit, 64)} "
        f"result={ok} err={sanitize_log(result.get('error', ''), 256)}\n"
    )
    try:
        ACTION_LOG.parent.mkdir(parents=True, exist_ok=True)
        with ACTION_LOG.open("a") as f:
            f.write(line)
    except OSError:
        pass


def systemctl(action: str, unit: str, timeout: int = 10) -> dict:
    if action not in ALLOWED_ACTIONS:
        return {"error": "invalid action"}
    if unit not in ALLOWED_UNITS:
        return {"error": "invalid unit"}
    try:
        r = subprocess.run(
            ["/usr/bin/systemctl", action, unit],
            capture_output=True, text=True, timeout=timeout, shell=False,
        )
        return {
            "returncode": r.returncode,
            "stdout": sanitize_log(r.stdout, 4096),
            "stderr": sanitize_log(r.stderr, 4096),
        }
    except subprocess.TimeoutExpired:
        return {"error": "timeout"}
    except Exception as e:
        return {"error": sanitize_log(str(e), 256)}


def service_active(unit: str) -> bool:
    try:
        r = subprocess.run(
            ["/usr/bin/systemctl", "is-active", "--quiet", unit],
            capture_output=True, shell=False, timeout=5,
        )
        return r.returncode == 0
    except Exception:
        return False


# ---------- alert parsing ----------
ALERT_RE = re.compile(r"^\[(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\] \[(\w+)\] (.+)$")

LEGACY_PATTERNS = [
    (re.compile(r"^Shell/网络工具外连: (.+?) \(pid=(\d+), exe=(.+?)\) → (.+?):(\d+)$"), "shell_outbound"),
    (re.compile(r"^外连命中高危端口 (\d+): (.+?) \(pid=(\d+), exe=(.+?)\) → (.+?):(\d+)$"), "suspicious_port"),
    (re.compile(r"^Web 进程异常外连: (.+?) \(pid=(\d+), exe=(.+?)\) → (.+?):(\d+)$"), "web_outbound"),
    (re.compile(r"^未在基线中的外连: (.+?) \(pid=(\d+), exe=(.+?)\) → (.+?):(\d+)"), "new_connection"),
    (re.compile(r"^Shell 解释器启动: (.+?) \(pid=(\d+), ppid=(\d+), exe=(.+?)\)$"), "shell_exec"),
]


def parse_legacy_message(msg: str) -> dict:
    for pattern, atype in LEGACY_PATTERNS:
        m = pattern.match(msg)
        if not m:
            continue
        if atype == "shell_exec":
            return {"type": "shell_exec", "data": {
                "comm": m.group(1), "pid": int(m.group(2)),
                "ppid": int(m.group(3)), "exe": m.group(4),
            }}
        if atype == "suspicious_port":
            return {"type": "suspicious_port", "data": {
                "comm": m.group(2), "pid": int(m.group(3)),
                "exe": m.group(4), "remote_ip": m.group(5),
                "remote_port": int(m.group(6)),
            }}
        return {"type": atype, "data": {
            "comm": m.group(1), "pid": int(m.group(2)),
            "exe": m.group(3), "remote_ip": m.group(4),
            "remote_port": int(m.group(5)),
        }}
    return {"type": "legacy", "data": {"message": msg}}


def parse_alerts(lines) -> list:
    out = []
    for ln in lines:
        ln = ln.strip()
        if not ln:
            continue
        if ln.startswith("{"):
            try:
                obj = json.loads(ln)
                if not isinstance(obj, dict):
                    continue
                ts = obj.get("ts", "")
                severity = obj.get("severity", "?")
                atype = obj.get("type", "unknown")
                data = {k: v for k, v in obj.items() if k not in ("ts", "severity", "type")}
                out.append({"ts": ts, "severity": severity, "type": atype, "data": data})
                continue
            except Exception:
                pass
        m = ALERT_RE.match(ln)
        if m:
            parsed = parse_legacy_message(m.group(3))
            out.append({
                "ts": m.group(1),
                "severity": m.group(2),
                "type": parsed["type"],
                "data": parsed["data"],
            })
    return out


def tail_alert_log(max_lines: int = 200) -> list:
    if not ALERT_LOG.exists():
        return []
    try:
        with ALERT_LOG.open("r", errors="replace") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            read_size = min(size, ALERTS_READ_WINDOW)
            f.seek(size - read_size)
            lines = f.readlines()
        if read_size < size:
            lines = lines[1:]
        return [ln.rstrip("\n") for ln in lines[-max_lines:]]
    except OSError:
        return []


def count_recent(alerts, hours=1):
    cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    c = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0}
    for a in alerts:
        if a.get("ts", "") >= cutoff and a.get("severity") in c:
            c[a["severity"]] += 1
    return c


def learn_is_active() -> bool:
    try:
        r = subprocess.run(
            ["/usr/bin/pgrep", "-f", "net_guard.py --learn"],
            capture_output=True, timeout=3,
        )
        return r.returncode == 0
    except Exception:
        return False


def get_status() -> dict:
    alerts = parse_alerts(tail_alert_log())
    counts = count_recent(alerts)
    baseline_n = 0
    learned_n = 0
    try:
        baseline_n = len(json.loads(BASELINE_FILE.read_text())) if BASELINE_FILE.exists() else 0
    except Exception:
        pass
    try:
        learned_n = len(json.loads(LEARNED_FILE.read_text())) if LEARNED_FILE.exists() else 0
    except Exception:
        pass
    return {
        "services": {
            "net_guard": service_active("net-guard.service"),
            "net_guard_api": service_active("net-guard-api.service"),
            "net_guard_responder": service_active("net-guard-responder.service"),
            "auditd": service_active("auditd.service"),
            "learn": learn_is_active(),
        },
        "alerts": {"counts": counts, "recent": alerts[-50:]},
        "baseline": {"entries": baseline_n, "learned": learned_n},
    }


def get_status_cached() -> dict:
    now = time.time()
    with _status_lock:
        if now - _status_cache["ts"] < STATUS_CACHE_TTL and _status_cache["value"] is not None:
            return _status_cache["value"]
    val = get_status()
    with _status_lock:
        _status_cache["ts"] = now
        _status_cache["value"] = val
    return val


def invalidate_status_cache() -> None:
    with _status_lock:
        _status_cache["ts"] = 0.0
        _status_cache["value"] = None


def get_learn_status() -> dict:
    info = {"active": service_active("net-guard-learn.service")}
    try:
        r = subprocess.run(
            ["/usr/bin/systemctl", "is-active", "net-guard-learn.service"],
            capture_output=True, text=True, timeout=5, shell=False,
        )
        info["state"] = (r.stdout or "").strip() or "unknown"
    except Exception:
        info["state"] = "unknown"
    # NOTE: the journal log is deliberately NOT returned here.
    # It can contain command lines, paths or env vars that should not
    # be exposed to a web session. Use `journalctl -u net-guard-learn`
    # on the host if you need to triage a learn failure.
    return info


def get_learn_status_cached() -> dict:
    now = time.time()
    with _learn_status_lock:
        if (now - _learn_status_cache["ts"] < LEARN_STATUS_CACHE_TTL
                and _learn_status_cache["value"] is not None):
            return _learn_status_cache["value"]
    val = get_learn_status()
    with _learn_status_lock:
        _learn_status_cache["ts"] = now
        _learn_status_cache["value"] = val
    return val


def invalidate_learn_status_cache() -> None:
    with _learn_status_lock:
        _learn_status_cache["ts"] = 0.0
        _learn_status_cache["value"] = None


def validate_duration(v) -> int:
    try:
        n = int(v)
    except (TypeError, ValueError):
        raise ValueError("duration must be integer")
    if not (60 <= n <= MAX_LEARN_DURATION):
        raise ValueError(f"duration must be 60..{MAX_LEARN_DURATION}")
    return n


def validate_unit(v: str) -> str:
    if v not in ALLOWED_UNITS:
        raise ValueError("unit not in whitelist")
    return v


def host_is_local(host: str) -> bool:
    if not host:
        return False
    if host.startswith("["):
        hostname = host.split("]")[0] + "]"
    else:
        hostname = host.split(":")[0]
    return hostname in {"127.0.0.1", "localhost", "[::1]", "::1"}


def origin_is_local(origin: str) -> bool:
    """Return True if the Origin header points at loopback."""
    if not origin or origin == "null":
        return False
    try:
        u = urlparse(origin)
    except Exception:
        return False
    if u.scheme not in ("http", "https"):
        return False
    host = u.hostname or ""
    return host in {"127.0.0.1", "localhost", "::1"}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "net-guard"
    sys_version = ""
    timeout = HANDLER_TIMEOUT

    def log_message(self, fmt, *args):
        log.info("%s %s", self.client_address[0], fmt % args)

    def _common_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-XSS-Protection", "0")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")

    def send_json(self, data: dict, status: int = 200) -> None:
        body = json.dumps(data, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._common_headers()
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def send_static(self, filename: str, ctype: str) -> None:
        target = (STATIC_DIR / filename).resolve()
        if STATIC_DIR.resolve() not in target.parents:
            self.send_error(403); return
        if not target.is_file():
            self.send_error(404); return
        try:
            data = target.read_bytes()
        except OSError:
            self.send_error(500); return
        try:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self._common_headers()
            if ctype.startswith("text/html"):
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'self'; style-src 'self'; "
                    "img-src 'self' data:; connect-src 'self'; "
                    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
                )
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def check_origin(self) -> bool:
        host = self.headers.get("Host", "")
        if not host:
            self.send_json({"error": "missing host header"}, 400); return False
        if len(host) > MAX_HOST_LEN:
            self.send_json({"error": "invalid host"}, 400); return False
        if any(ord(c) < 0x20 or ord(c) == 0x7F for c in host):
            self.send_json({"error": "invalid host"}, 400); return False
        if not host_is_local(host):
            self.send_json({"error": "forbidden host"}, 403); return False
        # Defense-in-depth: reject cross-origin requests when Origin is present
        origin = self.headers.get("Origin")
        if origin and not origin_is_local(origin):
            self.send_json({"error": "forbidden origin"}, 403); return False
        return True

    def check_auth(self) -> bool:
        auth = self.headers.get("Authorization", "")
        if len(auth) > MAX_AUTH_HEADER_LEN:
            self.send_json({"error": "unauthorized"}, 401); return False
        expected = f"Bearer {API_TOKEN}"
        if not secrets.compare_digest(auth, expected):
            self.send_json({"error": "unauthorized"}, 401); return False
        return True

    def do_GET(self):
        if not self.check_origin():
            return
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/ping":
            return self.send_json({"ok": True, "service": "net-guard-api"})

        if path in ("/", "/index.html"):
            return self.send_static("index.html", "text/html; charset=utf-8")
        if path == "/static/app.js":
            return self.send_static("app.js", "application/javascript; charset=utf-8")
        if path == "/static/app.css":
            return self.send_static("app.css", "text/css; charset=utf-8")

        if path.startswith("/api/"):
            if not self.check_auth():
                return

        if path == "/api/status":
            if not rate_check("get_status", max_hits=GET_RATE_MAX, window=GET_RATE_WINDOW):
                return self.send_json({"error": "rate limit"}, 429)
            return self.send_json(get_status_cached())

        if path == "/api/alerts":
            if not rate_check("get_alerts", max_hits=GET_RATE_MAX, window=GET_RATE_WINDOW):
                return self.send_json({"error": "rate limit"}, 429)
            qs = parse_qs(parsed.query)
            try:
                limit = min(MAX_ALERTS_RETURN, max(1, int(qs.get("limit", ["200"])[0])))
            except (ValueError, IndexError):
                limit = 200
            return self.send_json({"alerts": parse_alerts(tail_alert_log(limit))})

        if path == "/api/baseline":
            b, l = {}, {}
            try:
                b = json.loads(BASELINE_FILE.read_text()) if BASELINE_FILE.exists() else {}
            except Exception:
                pass
            try:
                l = json.loads(LEARNED_FILE.read_text()) if LEARNED_FILE.exists() else {}
            except Exception:
                pass
            return self.send_json({"baseline": b, "learned": l})

        if path == "/api/responder":
            policy = {}
            try:
                policy = json.loads(RESPONDER_POLICY.read_text()) if RESPONDER_POLICY.exists() else {}
            except Exception:
                pass
            state = {}
            try:
                state = json.loads(RESPONDER_STATE.read_text()) if RESPONDER_STATE.exists() else {}
            except Exception:
                pass
            return self.send_json({"policy": policy, "banned": state})

        if path == "/api/learn/status":
            if not rate_check("get_learn_status", max_hits=GET_RATE_MAX, window=GET_RATE_WINDOW):
                return self.send_json({"error": "rate limit"}, 429)
            return self.send_json(get_learn_status_cached())

        self.send_error(404)

    def do_POST(self):
        if not self.check_origin():
            return
        if not self.check_auth():
            return
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return self.send_json({"error": "Content-Type must be application/json"}, 415)
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self.send_json({"error": "bad content-length"}, 400)
        if length < 0 or length > MAX_BODY_SIZE:
            return self.send_json({"error": "body too large"}, 413)

        try:
            raw = self.rfile.read(length) if length else b""
            data = json.loads(raw) if raw else {}
            if not isinstance(data, dict):
                raise ValueError("json must be object")
        except Exception as e:
            return self.send_json({"error": f"bad json: {sanitize_log(str(e), 128)}"}, 400)

        client = self.client_address[0]

        if path in ("/api/action/start", "/api/action/stop", "/api/action/restart"):
            action = path.rsplit("/", 1)[-1]
            try:
                unit = validate_unit(str(data.get("unit", "net-guard.service")))
            except ValueError as e:
                return self.send_json({"error": str(e)}, 400)
            if not rate_check(unit):
                return self.send_json({"error": "rate limit"}, 429)
            r = systemctl(action, unit)
            log_action(action, unit, r, client)
            invalidate_status_cache()
            return self.send_json(r)

        if path == "/api/action/learn":
            try:
                dur = validate_duration(data.get("duration", 600))
            except ValueError as e:
                return self.send_json({"error": str(e)}, 400)
            if service_active("net-guard-learn.service"):
                return self.send_json({"error": "learn already active"}, 409)
            if not rate_check("learn"):
                return self.send_json({"error": "rate limit"}, 429)
            if not Path("/etc/net-guard").is_dir():
                return self.send_json(
                    {"error": "/etc/net-guard missing — run installation steps"}, 500)

            logf = None
            try:
                logf = open("/var/log/net-guard/learn.log", "ab", buffering=0)
                pop_kwargs = dict(
                    stdout=logf, stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                    cwd="/",
                    close_fds=True,
                )
                # Drop privileges when running as root. If the API is already
                # unprivileged, run the child as the same user.
                if os.geteuid() == 0:
                    pop_kwargs["user"] = "netguard"
                    pop_kwargs["group"] = "netguard"

                p = subprocess.Popen(
                    ["/usr/bin/python3", "/usr/bin/net-guard/net_guard.py",
                     "--learn", "--duration", str(dur)],
                    **pop_kwargs,
                )
                # The child has its own copy of the fd; close the parent's.
                logf.close()
                logf = None

                # Give the child a moment to fail fast (missing file, bad
                # args). If it is still alive after 0.2 s, report success —
                # the dashboard will show learn=false on the next refresh if
                # it dies later.
                time.sleep(0.2)
                rc = p.poll()
                invalidate_status_cache()
                invalidate_learn_status_cache()
                if rc is not None:
                    err = f"learn process exited immediately (rc={rc})"
                    log_action("learn", f"duration={dur} FAILED",
                               {"error": err}, client)
                    return self.send_json({
                        "returncode": rc, "pid": p.pid,
                        "stdout": "", "stderr": "", "error": err,
                    })
                log_action("learn", f"duration={dur}",
                           {"returncode": 0}, client)
                return self.send_json({
                    "returncode": 0, "pid": p.pid,
                    "stdout": "", "stderr": "",
                })
            except Exception as e:
                if logf is not None:
                    try:
                        logf.close()
                    except OSError:
                        pass
                err = sanitize_log(str(e), 256)
                log_action("learn", f"duration={dur} FAILED",
                           {"error": err}, client)
                return self.send_json({"error": err}, 500)

        if path == "/api/responder/config":
            if not rate_check("responder_config"):
                return self.send_json({"error": "rate limit"}, 429)

            allowed_keys = {
                "enabled",
                "backend",
                "ban_seconds",
                "whitelist",
                "nft_table",
                "nft_set",
                "ipset_name",
                "firewalld_zone",
                "only_shell_outbound",
                "min_detections",
                "detection_window_seconds",
                "kill_pid_on_critical",
            }

            update = {k: v for k, v in data.items() if k in allowed_keys}

            if "backend" in update and update["backend"] not in (
                "nftables", "iptables", "firewalld"
            ):
                return self.send_json({"error": "invalid backend"}, 400)

            if "ban_seconds" in update:
                try:
                    update["ban_seconds"] = max(0, min(86400 * 30,
                                                       int(update["ban_seconds"])))
                except (TypeError, ValueError):
                    return self.send_json(
                        {"error": "ban_seconds must be integer"}, 400)

            if "kill_pid_on_critical" in update:
                update["kill_pid_on_critical"] = bool(update["kill_pid_on_critical"])

            if "only_shell_outbound" in update:
                update["only_shell_outbound"] = bool(update["only_shell_outbound"])

            if "min_detections" in update:
                try:
                    update["min_detections"] = max(1, min(100,
                                                           int(update["min_detections"])))
                except (TypeError, ValueError):
                    return self.send_json(
                        {"error": "min_detections must be integer"}, 400)

            if "detection_window_seconds" in update:
                try:
                    update["detection_window_seconds"] = max(
                        10, min(86400, int(update["detection_window_seconds"])))
                except (TypeError, ValueError):
                    return self.send_json(
                        {"error": "detection_window_seconds must be integer"}, 400)

            if "whitelist" in update:
                wl = update["whitelist"]
                if not isinstance(wl, list):
                    return self.send_json({"error": "whitelist must be a list"}, 400)
                cleaned = []
                for entry in wl:
                    if not isinstance(entry, str):
                        continue
                    entry = entry.strip()
                    if not entry:
                        continue
                    try:
                        ipaddress.ip_network(entry, strict=False)
                    except ValueError:
                        return self.send_json(
                            {"error": f"invalid ip/cidr: {entry}"}, 400)
                    cleaned.append(entry)
                update["whitelist"] = cleaned

            try:
                current = (json.loads(RESPONDER_POLICY.read_text())
                           if RESPONDER_POLICY.exists() else {})
            except Exception:
                current = {}
            current.update(update)

            try:
                atomic_write_json(RESPONDER_POLICY, current)
            except OSError as e:
                return self.send_json(
                    {"error": sanitize_log(str(e), 256)}, 500)

            log_action("responder_config",
                       str(update.get("backend", "")),
                       {"returncode": 0}, client)
            return self.send_json({"ok": True, "policy": current})

        if path == "/api/alerts/clear":
            if not rate_check("clear_alerts"):
                return self.send_json({"error": "rate limit"}, 429)
            try:
                count = 0
                if ALERT_LOG.exists():
                    with ALERT_LOG.open("r", errors="replace") as f:
                        count = sum(1 for _ in f)
                with ALERT_LOG.open("w") as f:
                    pass
                log_action("clear_alerts", "alerts.log", {"returncode": 0}, client)
                invalidate_status_cache()
                return self.send_json({"ok": True, "cleared": count})
            except OSError as e:
                log_action("clear_alerts", "alerts.log", {"error": str(e)}, client)
                return self.send_json({"error": sanitize_log(str(e), 256)}, 500)

        self.send_error(404)


class ThreadedServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    MAX_CONNECTIONS = MAX_CONNECTIONS

    def __init__(self, *args, **kwargs):
        self._conn_sem = threading.Semaphore(self.MAX_CONNECTIONS)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._conn_sem.acquire(blocking=False):
            try:
                request.close()
            except Exception:
                pass
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._conn_sem.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._conn_sem.release()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    args = ap.parse_args()

    if args.bind not in ("127.0.0.1", "localhost", "::1"):
        print("ERROR: refusing to bind to non-loopback address.", file=sys.stderr)
        sys.exit(1)

    audit_sensitive_file_permissions()
    publish_token(API_TOKEN)

    print("=" * 64, file=sys.stderr)
    print(f"Net Guard API listening on http://{args.bind}:{args.port}", file=sys.stderr)
    print(f"API TOKEN: {API_TOKEN}", file=sys.stderr)
    print("Get token later with:  sudo cat /run/net-guard/api_token", file=sys.stderr)
    print("=" * 64, file=sys.stderr)

    srv = ThreadedServer((args.bind, args.port), Handler)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
