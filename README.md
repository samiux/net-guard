# Net Guard

**A host-based egress / intrusion monitor with a hardened local dashboard and an optional fail2ban-style auto-blocker.**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)]()
[![Language](https://img.shields.io/badge/lang-Python%203%20%7C%20Vanilla%20JS-informational.svg)]()

> Copyright © samiux — Licensed under the GNU General Public License v3.0.

**English** | [中文](README.zh-CN.md)

---

## Table of Contents

- [What is Net Guard?](#what-is-net-guard)
- [Why it exists](#why-it-exists)
- [Architecture](#architecture)
- [Alert types](#alert-types)
- [Web dashboard](#web-dashboard)
- [Auto-blocking (responder)](#auto-blocking-responder)
- [Installation](#installation)
- [Usage](#usage)
- [Security model](#security-model)
- [Pros and cons](#pros-and-cons)
- [License](#license)

---

## What is Net Guard?

Net Guard is a **Linux host-level monitoring and response toolkit** that watches for suspicious *outbound* activity — reverse shells, C2 beacons, webshell egress, and shells spawned by service accounts — using `auditd`, correlates it against a learned baseline, and (optionally) automatically blocks the offending remote IP with `nftables`, `iptables + ipset`, or `firewalld`.

It ships with three cooperating components:

| Component | Role |
|---|---|
| `net_guard.py` | Auditd-based sensor. Learns a baseline of "normal" connections and writes structured JSON alerts to `alerts.log`. |
| `net_guard_api.py` | Loopback-only web API + static file server (port `8443`) secured with a rotating Bearer token. |
| `net_guard_responder.py` | fail2ban-style consumer of `alerts.log`. Bans remote IPs for a configurable duration, extends bans on repeat hits, optionally kills the offending PID. |

The front end (`index.html` + `app.js`) is a dependency-free single-page dashboard written in vanilla JavaScript. No frameworks, no bundler, no external CDN.

---

## Why it exists

Most intrusion detection on Linux focuses on **inbound** traffic. But the interesting post-exploitation signal is almost always **outbound**:

- A web server (`www-data`) opening a socket to an IP on port `4444` — classic webshell.
- `bash`, `sh`, `nc`, `socat`, `python`, `perl` initiating an outbound connection — likely a reverse shell.
- A service account executing a shell interpreter it has never executed before.
- A brand-new outbound destination that was not present in the learned baseline.

Net Guard is designed to surface exactly those signals with **low ceremony** — no agent, no cloud, no dependencies beyond `auditd`, `conntrack`, and a Python 3 (v3.9+) standard library.

---

## Architecture

```
                         ┌────────────────────────────────────┐
                         │            auditd                  │
                         │  (execve, connect, bind rules)     │
                         └───────────────┬────────────────────┘
                                         │ audit events
                                         ▼
   ┌──────────────────────────────────────────────────────────────┐
   │                     net_guard.py (sensor)                    │
   │  • parse auditd events                                       │
   │  • classify: shell_outbound / suspicious_port / web_outbound │
   │              / new_connection / shell_exec                   │
   │  • compare against /etc/net-guard/baseline.json              │
   │  • append JSON lines → /var/log/net-guard/alerts.log         │
   │  • learn mode → learned_baseline.json (manual merge)         │
   └──────────────────────────┬───────────────────────────────────┘
                              │
              ┌───────────────┴────────────────┐
              │                                │
              ▼                                ▼
┌──────────────────────────────┐   ┌──────────────────────────────────┐
│ net_guard_api.py             │   │ net_guard_responder.py           │
│ • binds 127.0.0.1:8443       │   │ • inotify on alerts.log dir      │
│ • Bearer token auth          │   │ • parses CRITICAL alerts         │
│ • serves static dashboard    │   │ • dispatches ban via:            │
│ • /api/status /api/alerts    │   │     nftables / iptables+ipset /  │
│ • /api/action/* /api/responder│  │     firewalld                    │
│ • /api/learn/status          │   │ • conntrack -D to kill sessions  │
│ • CSP, X-Frame-Options DENY  │   │ • optional SIGKILL of offending  │
│ • rate limit, conn limit     │   │     PID (with ancestor checks)   │
└──────────────┬───────────────┘   └──────────────────────────────────┘
               │
               ▼
       Browser (localhost)
       http://127.0.0.1:8443
       (use SSH tunnel for remote access)
```

### Files on disk

| Path | Purpose |
|---|---|
| `/etc/net-guard/baseline.json` | Curated baseline (manually maintained). |
| `/etc/net-guard/learned_baseline.json` | Output of `--learn` runs. **You** merge into `baseline.json`. |
| `/etc/net-guard/responder.json` | Responder policy (backend, ban time, whitelist, kill toggle). |
| `/var/log/net-guard/alerts.log` | Structured JSON alerts (one per line). |
| `/var/log/net-guard/api_actions.log` | Audit trail of every dashboard action. |
| `/var/log/net-guard/learn.log` | Learn-mode stdout/stderr. |
| `/var/log/net-guard/bans.log` | Responder decisions (ban, extend, kill). |
| `/var/lib/net-guard/responder_state.json` | Currently-banned IPs + extension counts. |
| `/run/net-guard/api_token` | Rotating Bearer token (mode `0600`, dir `0700`). |

---

## Alert types

| Type | Severity | Meaning |
|---|---|---|
| `shell_outbound` | CRITICAL | A shell or network tool (`bash`, `sh`, `nc`, `socat`, `python`, `perl`) initiated an outbound connection. |
| `suspicious_port` | CRITICAL | Any process connected outbound to a known reverse-shell / C2 port (`4444`, `31337`, …). |
| `web_outbound` | HIGH | A web user (`www-data`, `nginx`, `apache`) opened an outbound connection to a non-standard port — possible webshell. |
| `shell_exec` | HIGH | A shell interpreter was executed by a service account. |
| `new_connection` | MEDIUM | A connection whose `(comm, remote_ip, remote_port)` tuple is not in the baseline. |
| `legacy` | — | Fallback for old free-text log lines. |

Alerts are stored as newline-delimited JSON, e.g.:

```json
{"ts":"2026-01-01 12:00:00","severity":"CRITICAL","type":"shell_outbound",
 "comm":"bash","pid":4242,"ppid":1,"exe":"/bin/bash",
 "remote_ip":"203.0.113.10","remote_port":4444}
```

---

## Web dashboard

The dashboard is a **single static page** served by `net_guard_api.py`:

- **Login** — paste the Bearer token from `/run/net-guard/api_token`. The client rejects empty tokens, tokens with spaces, tokens with `:` (people accidentally paste the whole log line), and tokens shorter than 20 chars.
- **Connection status** — live dot plus configurable refresh interval (2–300 s) and a pause/resume toggle. Persisted in `localStorage`.
- **Services** — start / stop / restart `net-guard`, `net-guard-api`, `net-guard-responder`, `auditd`, plus a learn-mode row with duration picker (10 min / 30 min / 1 h).
- **Blocking policy** — toggle auto-blocking, pick backend, set ban duration, edit whitelist (validated server-side as IP or CIDR), and flip the *"SIGKILL offending process on CRITICAL"* switch.
- **Banned IPs** — live list with ban time, duration, reason, backend, and extension count.
- **Alerts** — severity checkboxes (CRITICAL / HIGH / MEDIUM), time-range dropdown (all / 1 h / 6 h / 24 h / 7 d), scroll-preserving list, *Clear all* button with confirm.
- **Advice panel** — bilingual triage checklist and operational best practices.
- **Language switch** — 中文 ⇄ English, persisted.

The UI protects in-progress edits: if you are typing in the whitelist or the ban-seconds field, background refreshes will not overwrite your input until you blur or save.

---
![Net Guard Monitor Dashboard](/images/Net_Guard_Monitor_Dashboard.png "Net Guard Monitor Dashboard")        
---

## Auto-blocking (responder)

`net_guard_responder.py` is a long-running daemon that tails `alerts.log` (using **inotify** on the directory, so log rotation works) and, for each **CRITICAL** alert whose `remote_ip` is actionable:

1. Checks the whitelist (`/etc/net-guard/responder.json → whitelist`).
2. Checks the hard-coded *do-not-ban* ranges — loopback, RFC 1918, link-local, CGN, multicast, reserved — to avoid self-banning or banning internal services. Documentation ranges (TEST-NET-1/2/3) **are** bannable, so you can safely test the blocker.
3. Dispatches to the configured backend:

| Backend | Mechanism |
|---|---|
| **nftables** (default) | Creates a `timeout` set, inserts `ip saddr @set drop` in `input` **and** `ip daddr @set drop` in `output`. |
| **iptables + ipset** | Same idea using `ipset hash:ip` with timeout and `-I INPUT/OUTPUT 1 -m set --match-set … -j DROP`. |
| **firewalld** | Rich rule `rule family="ipv4" source address="…" drop` with `--timeout`. |

4. **Kills existing connections** with `conntrack -D -s/-d <ip>`, so an already-established reverse shell is torn down immediately rather than waiting for the next packet.
5. **Extends** the ban on repeat hits: it does `delete → add`, updates `responder_state.json`, and increments `extension_count`.
6. Optionally **SIGKILLs** the offending PID when `kill_pid_on_critical` is enabled. The kill path refuses PID ≤ 1, self, parent, process-group leader, and any ancestor — so it will not take down the responder or its parent systemd unit.

The *output* drop rule is the part that actually kills live reverse shells; the *input* rule stops the C2 from talking back.

---

## Installation

Requires: `auditd`, `conntrack`, Python 3, systemd. **Root privileges are required** for installation and for the responder.

```bash
# 1. Clone
git clone https://github.com/samiux/net-guard.git
cd net-guard

# 2. Run the installer (creates user, dirs, units, audit rules, initial baseline)
sudo ./install.sh
```

`install.sh` performs:

- Installs `auditd` and `conntrack` if missing.
- Creates the `netguard` system user and `/etc/net-guard`, `/var/log/net-guard`, `/var/lib/net-guard`.
- Copies binaries, units, and the dashboard to `/usr/bin/net-guard/…` and `/etc/systemd/system/`.
- Configures audit rules via `net_guard.py --setup-audit`.
- Runs a 60-second learn pass to seed `learned_baseline.json`.
- Enables and starts all services.
- Prints the API token and the SSH-tunnel hint.

After installation:

```bash
sudo cat /run/net-guard/api_token
# open http://127.0.0.1:8443/ and paste it
```

For remote access, **always** use an SSH tunnel — the API refuses non-loopback binds:

```bash
ssh -L 8443:127.0.0.1:8443 user@server
# then browse http://127.0.0.1:8443
```

---

## Usage

### Learn the baseline

Run learn mode during quiet hours so attacker traffic is not absorbed into the baseline:

```bash
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 1800
```

Or use the dashboard *Start learn* button (10 / 30 / 60 min). When the session ends, review:

```bash
cat /etc/net-guard/learned_baseline.json
```

and manually merge the entries you trust into `/etc/net-guard/baseline.json`. Net Guard deliberately does **not** auto-merge — a human is expected to approve what becomes "normal".

### Enable auto-blocking

Either toggle *Enable auto-blocking* in the dashboard, or edit `/etc/net-guard/responder.json`:

```json
{
  "enabled": true,
  "backend": "nftables",
  "ban_seconds": 3600,
  "whitelist": ["203.0.113.10", "10.0.0.0/8"],
  "kill_pid_on_critical": false
}
```

Changes take effect on the next responder tick (≤ 5 s).

### Service management

```bash
sudo systemctl status  net-guard net-guard-api net-guard-responder auditd
sudo systemctl restart net-guard-api     # rotates the API token
sudo journalctl -u net-guard-api -f
```

---

## Security model

The API is hardened by default. Concretely:

- **Loopback-only bind** — `main()` refuses to start if `--bind` is not `127.0.0.1` / `localhost` / `::1`.
- **Host header validation** — every request must have a `Host` header pointing at loopback; otherwise `403`.
- **Bearer token** — compared with `secrets.compare_digest`; `MAX_AUTH_HEADER_LEN` caps header size; **rotated on every restart** and stored in `/run/net-guard/api_token` (mode `0600`).
- **CSP** — `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`.
- **Headers** — `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`.
- **Rate limiting** — 10 actions per 60 s per unit / action key.
- **Connection cap** — `MAX_CONNECTIONS = 50` via semaphore.
- **Body limit** — 16 KB, `application/json` only, object root.
- **Unit whitelist** — only `net-guard.service`, `auditd.service`, `net-guard-learn.service`.
- **Learn duration clamp** — 60–3600 s.
- **Responder whitelist validation** — every entry parsed with `ipaddress.ip_network`.
- **Sensitive-file permission audit** at startup — warns if `baseline.json`, `learned_baseline.json`, `alerts.log`, or `api_actions.log` is world-writable.
- **PID kill safety** — refuses PID 1, self, parent, process-group leader, ancestors, and PID 0.
- **Action audit log** — every `start`/`stop`/`restart`/`learn`/`responder_config`/`clear_alerts` writes a line to `api_actions.log`.

If you expose this dashboard outside `127.0.0.1`, you are doing it wrong. Use an SSH tunnel.

---

## Pros and cons

### Pros

- **Low ceremony** — no agent, no cloud, no external Python packages. Standard library + `auditd` + `conntrack` only.
- **Focused on the signal that matters** — outbound shells, C2 ports, webshell egress, novel destinations. Inbound IDS misses all of these.
- **Bidirectional enforcement** — output drop kills the reverse shell; input drop cuts the C2 reply; `conntrack -D` tears down established sessions immediately.
- **Baseline learning** — `--learn` dramatically reduces false positives from legitimate service traffic.
- **Multi-backend firewall** — nftables, iptables+ipset, firewalld. You are not locked to one.
- **inotify-based responder** — no busy polling; survives log rotation because it watches the directory.
- **Hardened dashboard** — CSP, loopback-only bind, rotating token, rate limiting, connection cap, audit log of every action.
- **Safe PID termination** — refuses init, self, parent, ancestors, process-group leader; will not brick the host.
- **Bilingual UI** — 中文 / English, persisted.
- **No dependencies for the front end** — vanilla JS, no npm, no bundler, no CDN.

### Cons

- **Token rotates on every API restart.** This is good for security but annoying for scripted clients. Re-read `/run/net-guard/api_token` after a `systemctl restart net-guard-api`.
- **Manual baseline merge.** `learned_baseline.json` must be reviewed and merged into `baseline.json` by a human; there is no auto-approval workflow.
- **Learning can be poisoned.** Running `--learn` while an attacker is active will absorb malicious traffic into the baseline. Run it during quiet hours.
- **Linux-only, auditd-only.** It relies on auditd rules (`execve`, `connect`, `bind`). It will not run on macOS, BSD, or Windows.
- **Root required.** The responder manipulates firewall state and sends signals — no unprivileged mode.
- **Polling-based UI.** The dashboard refreshes on a timer (default 5 s, min 2 s, max 300 s); there is no WebSocket push. Fine for ops, not real-time.
- **`kill_pid_on_critical` is blunt.** It kills the offending process on *any* CRITICAL alert. If your detection rules misfire, you can kill a legitimate worker. Leave it off until you trust your baseline, or scope your audit rules tightly first.
- **No clustering / no HA.** Single host. If the host is compromised to the point of taking down systemd, Net Guard goes with it.
- **No built-in HTTPS.** Acceptable because the listener is loopback-only — but do not be tempted to "just bind 0.0.0.0" to get remote access; use an SSH tunnel.
- **`nftables` set uses `timeout` only.** Ban lifetime is managed by the kernel set timeout plus `responder_state.json`. A reboot clears the nft set; `responder_state.json` may then claim bans that no longer exist in the kernel. Expiry is reconciled, but persistent bans across reboots are not guaranteed.
- **`conntrack -D` is a best-effort tool.** It works on typical Linux setups but may fail on unusual netfilter configurations; failures are logged but not retried.

Net Guard is a **triage and response aid**, not a replacement for a proper EDR or NIDS. Treat its alerts as leads to investigate, not verdicts.

---

## License

```
Net Guard
Copyright (C) samiux

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
```

Full text: <https://www.gnu.org/licenses/gpl-3.0.txt>
