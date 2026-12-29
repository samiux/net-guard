<h1 align="center">🛡 Net Guard</h1>

<p align="center">
  <strong>Real-time RCE / reverse-shell / webshell / C2 detection and blocking for Linux servers</strong><br>
  <em>auditd-driven · Baseline learning · fail2ban-style auto-ban · Bilingual web dashboard</em>
</p>

<p align="center">
  <a href="README.zh-CN.md">🇨🇳 中文文档</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#troubleshooting">Troubleshooting</a>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux%20(any)-lightgrey">
  <img alt="Python" src="https://img.shields.io/badge/python-3.8%2B-blue">
  <img alt="Requires" src="https://img.shields.io/badge/requires-auditd-orange">
  <img alt="License" src="https://img.shields.io/badge/license-GPL3-green">
</p>

---

## Table of Contents

- [What is Net Guard?](#what-is-net-guard)
- [Why you need it](#why-you-need-it)
- [Features](#features)
- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Understanding alerts](#understanding-alerts)
- [The web dashboard](#the-web-dashboard)
- [Auto-blocking (responder)](#auto-blocking-responder)
- [Learn mode and the baseline](#learn-mode-and-the-baseline)
- [Configuration reference](#configuration-reference)
- [Command reference](#command-reference)
- [API reference](#api-reference)
- [Security model](#security-model)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)
- [Limitations](#limitations)
- [Contributing](#contributing)
- [License](#license)

---

## What is Net Guard?

**Net Guard** is a self-contained monitoring suite that watches every `connect()`
system call on a Linux server, compares it against a learned baseline, and
alerts — or blocks — when a process does something that looks like an attacker
calling home.

It is designed for the specific threat class:

- **RCE** (remote code execution) — a shell spawned from `nginx`/`apache`/`php-fpm`
  that starts talking to the internet
- **Reverse shell** — `bash`, `nc`, `socat`, `python`, `perl` opening a connection
  to a well-known C2 port
- **Webshell** — a web user (`www-data`, `nginx`, `apache`) connecting outbound to
  something that isn't `80`/`443`/`8080`/`8443`
- **Backdoor** — a new listening port that isn't in your baseline
- **Trojan C2** — any process hitting a port in the classic reverse-shell range
  (`4444`, `31337`, `9001`, ...)

Everything is local. No cloud, no external deps, no log shipping.

---

## Why you need it

A typical Linux server has dozens of processes making outbound connections every
minute. Spotting the one that's a reverse shell in that noise is hard.

Traditional approaches:

| Approach | Problem |
|---|---|
| Read `/var/log/auth.log` | Only sees `sshd` — misses RCE from web processes |
| `tcpdump` | Way too noisy, requires deep network knowledge |
| Commercial EDR | Expensive, cloud-linked, slow to deploy |
| `netstat` snapshots | Miss everything that lives < 30 s |

Net Guard solves this by leaning on **auditd**, which captures every `connect()`
syscall as it happens — the process literally cannot escape detection even if it
dies in 100 milliseconds.

---

![Net Guard Monitor Dashboard](/images/Net_Guard_Monitor_Dashboard.png "Net Guard Monitor Dashboard")        

---

## Features

### Detection

- ✅ **syscall-level** — auditd sees the `connect()` even if the process exits instantly
- ✅ **process attribution** — records PID, PPID, `comm`, `exe`, UID, full cmdline
- ✅ **baseline learning** — one command to learn what "normal" looks like on your server
- ✅ **shell-only detection** — flags any shell/network tool that opens outbound connections
- ✅ **C2 port detection** — flags connections to `4444`, `31337`, `1337`, `9001`, ...
- ✅ **web-process detection** — flags `www-data`/`nginx`/`apache` outbound to non-standard ports
- ✅ **process tree analysis** — flags shell children of web servers (classic RCE signature)
- ✅ **loopback/private-IP exclusion** — avoids noise from internal service traffic

### Response

- ✅ **fail2ban-style auto-ban** — nftables, iptables+ipset, or firewalld
- ✅ **ban extension on repeat** — every new detection resets the timer
- ✅ **instant connection kill** — `conntrack -D` cuts established sessions in milliseconds
- ✅ **optional `SIGKILL`** — terminates the offending process directly
- ✅ **hot-reloadable policy** — change backend, ban duration, or whitelist without restart
- ✅ **live ban list** — see who's blocked and why, right in the dashboard

### Operations

- ✅ **bilingual dashboard** — Chinese and English, one click to switch
- ✅ **severity filters** — hide MEDIUM/HIGH to focus on CRITICAL
- ✅ **time-range filter** — see last hour, 24 hours, 7 days, or everything
- ✅ **scrollable, sortable alert list** — scroll position survives auto-refresh
- ✅ **clear-all button** — wipe the log after triaging
- ✅ **auto-refresh with editable interval** — 2–300 s, remembered in your browser
- ✅ **pause/resume** — freeze the view while you're investigating
- ✅ **token authentication** — 256-bit Bearer token, rotated on every restart
- ✅ **loopback-only binding** — refuses to bind to `0.0.0.0`
- ✅ **systemd hardening** — `ProtectSystem=strict`, `MemoryDenyWriteExecute`, `NoNewPrivileges`, ...

---

## How it works

```
┌─────────────────────────────────────────────────────────────────┐
│  Kernel: syscall  connect()  /  execve()                        │
└───────────────────────────────┬─────────────────────────────────┘
                                │ (immediately, in the kernel)
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│  auditd  ──►  /var/log/audit/audit.log                          │
│  Rules:  key=net_guard_connect   key=net_guard_exec             │
└───────────────────────────────┬─────────────────────────────────┘
                                │ (2 s poll)
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│  net_guard.py  (systemd: net-guard.service)                     │
│  • Parse audit records                                          │
│  • Classify: CRITICAL / HIGH / MEDIUM                           │
│  • Write one JSON object per line to alerts.log                 │
└────────────┬────────────────────────────────┬───────────────────┘
             │                                │
             ▼                                ▼
┌────────────────────────────┐   ┌─────────────────────────────────┐
│  alerts.log                │   │  journalctl -u net-guard        │
│  (JSONL, structured)       │   │  (human-readable Chinese)       │
└────────────┬───────────────┘   └─────────────────────────────────┘
             │
             ├────────────────────────────┐
             ▼                            ▼
┌────────────────────────┐    ┌─────────────────────────────────────┐
│  net_guard_api.py      │    │  net_guard_responder.py             │
│  • HTTP on 127.0.0.1   │    │  • Read new CRITICAL alerts         │
│  • Serves dashboard    │    │  • Extract remote IP                │
│  • Token auth          │    │  • nftables / iptables / firewalld  │
└────────────────────────┘    │  • conntrack -D (kill established)  │
                              │  • Optional SIGKILL of offending    │
                              └─────────────────────────────────────┘
```

**Data flow in one sentence**: auditd captures the syscall → `net_guard.py`
classifies it and writes JSONL → the dashboard shows it, and `net_guard_responder.py`
optionally blocks the source IP.

---

## Requirements

| Component | Minimum | Recommended |
|---|---|---|
| OS | Any modern Linux | Debian 11+, Ubuntu 20.04+, RHEL 8+, Rocky/Alma 8+ |
| Kernel | 4.18+ | 5.4+ (better nftables support) |
| Python | 3.8 | 3.10+ |
| auditd | Installed and running | `auditd` + `auditd-tools` |
| `conntrack` | Optional (for instant kill) | `conntrack-tools` or `conntrack` |
| Firewall | nftables preferred | nftables 0.9+, iptables+ipset, or firewalld |
| systemd | Required for service management | any recent version |

### Check your system

```bash
# Python
python3 --version               # should be 3.8 or newer

# auditd
systemctl is-active auditd      # should print "active"
which auditctl ausearch         # both should exist

# nftables (or alternatives)
which nft
which iptables ipset
which firewall-cmd
which conntrack
```

---

## Installation

### Step 1 — Install prerequisites

**Debian / Ubuntu**

```bash
sudo apt update
sudo apt install -y auditd audispd-plugins conntrack nftables python3 python3-pip
sudo systemctl enable --now auditd
```

**RHEL / Rocky / AlmaLinux / Fedora**

```bash
sudo dnf install -y audit audit-libs conntrack-tools nftables python3
sudo systemctl enable --now auditd
```

### Step 2 — Create the service user and directories

```bash
# Dedicated system user (no shell, no home)
sudo useradd --system --no-create-home --shell /usr/sbin/nologin netguard

# Directories
sudo mkdir -p /usr/bin/net-guard/api
sudo mkdir -p /etc/net-guard
sudo mkdir -p /var/log/net-guard
sudo mkdir -p /var/lib/net-guard

# Ownership and permissions
sudo chown root:netguard /etc/net-guard /var/log/net-guard
sudo chmod 750 /etc/net-guard
sudo chmod 2770 /var/log/net-guard     # 2 = setgid; group write needed
sudo chown root:root /var/lib/net-guard
sudo chmod 700 /var/lib/net-guard
```

### Step 3 — Copy the files

| File | Where |
|---|---|
| `net_guard.py` | `/usr/bin/net-guard/net_guard.py` |
| `net_guard_responder.py` | `/usr/bin/net-guard/net_guard_responder.py` |
| `net_guard_api.py` | `/usr/bin/net-guard/api/net_guard_api.py` |
| `index.html` | `/usr/bin/net-guard/api/index.html` |
| `app.js` | `/usr/bin/net-guard/api/app.js` |
| `app.css` | `/usr/bin/net-guard/api/app.css` |
| `net-guard.service` | `/etc/systemd/system/net-guard.service` |
| `net-guard-api.service` | `/etc/systemd/system/net-guard-api.service` |
| `net-guard-responder.service` | `/etc/systemd/system/net-guard-responder.service` |

```bash
# Example for a repo checkout
sudo cp net_guard.py            /usr/bin/net-guard/
sudo cp net_guard_responder.py  /usr/bin/net-guard/
sudo cp api/net_guard_api.py    /usr/bin/net-guard/api/
sudo cp api/index.html          /usr/bin/net-guard/api/
sudo cp api/app.js              /usr/bin/net-guard/api/
sudo cp api/app.css             /usr/bin/net-guard/api/
sudo cp systemd/*.service       /etc/systemd/system/

# Permissions
sudo chown root:root /usr/bin/net-guard/*.py /usr/bin/net-guard/api/*
sudo chmod 755 /usr/bin/net-guard/net_guard.py \
              /usr/bin/net-guard/net_guard_responder.py \
              /usr/bin/net-guard/api/net_guard_api.py
sudo chmod 644 /usr/bin/net-guard/api/index.html \
              /usr/bin/net-guard/api/app.js \
              /usr/bin/net-guard/api/app.css
```

### Step 4 — Load audit rules (first time only)

```bash
sudo python3 /usr/bin/net-guard/net_guard.py --setup-audit
```

This writes four audit rules to the kernel and to `/etc/audit/rules.d/90-net-guard.rules`:

```
-a exit,always -F arch=b64 -S connect -k net_guard_connect
-a exit,always -F arch=b32 -S connect -k net_guard_connect
-a exit,always -F arch=b64 -S execve  -k net_guard_exec
-a exit,always -F arch=b32 -S execve  -k net_guard_exec
```

Verify:

```bash
sudo auditctl -l | grep net_guard
# should print 4 lines
```

### Step 5 — Generate the baseline (recommended)

**Do this on a clean server, ideally when there's no active attack.**

```bash
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 3600
```

This runs for one hour. It observes outbound connections and writes any
"legitimate-looking" process → port combinations to
`/etc/net-guard/learned_baseline.json`. Shell tools and C2 ports are
**never learned**, even if they appear during the window — this keeps an
attacker from poisoning your baseline.

After the hour:

```bash
# Review what was learned
sudo cat /etc/net-guard/learned_baseline.json
```

Each entry looks like:

```json
{
  "/usr/bin/curl|curl|443": {
    "exe": "/usr/bin/curl",
    "comm": "curl",
    "remote_port": 443,
    "count": 42,
    "first_seen": "2026-12-29T03:14:15"
  }
}
```

**Sanity-check the `exe` paths.** Anything pointing into `/tmp`, `/dev/shm`,
`/var/tmp`, or an unusual directory is suspicious and should be investigated
before being promoted to baseline.

Once satisfied, copy the vetted entries into `baseline.json`:

```bash
sudo cp /etc/net-guard/learned_baseline.json /etc/net-guard/baseline.json
```

Or, if you'd rather start with no baseline (only CRITICAL/HIGH rules will fire):

```bash
sudo touch /etc/net-guard/baseline.json
echo '{}' | sudo tee /etc/net-guard/baseline.json > /dev/null
```

### Step 6 — Enable and start services

```bash
sudo systemctl daemon-reload

sudo systemctl enable --now auditd
sudo systemctl enable --now net-guard.service
sudo systemctl enable --now net-guard-api.service
sudo systemctl enable --now net-guard-responder.service
```

### Step 7 — Get the API token

```bash
sudo cat /run/net-guard/api_token
```

You'll get something like `qZ8xK2mP9nR4tV7yB1cF6hJ3wL5sD0eA`. Save it — you'll need
it for the dashboard.

The token is **regenerated on every restart of `net-guard-api`**. If you can't
sign in later, re-read the file.

### Step 8 — Open the dashboard

```bash
# From the server itself
xdg-open http://127.0.0.1:8443/       # or just open the URL in a browser

# From your laptop — use an SSH tunnel
ssh -N -L 8443:127.0.0.1:8443 user@your-server
# then open http://127.0.0.1:8443/ locally
```

Paste the token and you're in.

---

## Quick start

If you just want to see it work:

```bash
# 1. Install
sudo apt install -y auditd conntrack nftables python3
sudo useradd --system --no-create-home --shell /usr/sbin/nologin netguard || true
sudo mkdir -p /usr/bin/net-guard/api /etc/net-guard /var/log/net-guard /var/lib/net-guard
sudo chown root:netguard /etc/net-guard /var/log/net-guard
sudo chmod 750 /etc/net-guard
sudo chmod 2770 /var/log/net-guard
sudo chmod 700 /var/lib/net-guard
# ...copy files as in Step 3...

# 2. Audit rules + baseline
sudo python3 /usr/bin/net-guard/net_guard.py --setup-audit
echo '{}' | sudo tee /etc/net-guard/baseline.json > /dev/null

# 3. Services
sudo systemctl daemon-reload
sudo systemctl enable --now auditd net-guard.service net-guard-api.service net-guard-responder.service

# 4. Get token
sudo cat /run/net-guard/api_token

# 5. Open http://127.0.0.1:8443/

# 6. Test detection (in another terminal)
bash -c 'exec 3<>/dev/tcp/1.1.1.1/4444; exec 3<&-' 2>/dev/null || true
sleep 3

# 7. See the alert
sudo tail -3 /var/log/net-guard/alerts.log
```

Within 3 seconds of the trigger you should see a `[CRITICAL]` line with
`bash` and port `4444`.

---

## Understanding alerts

### Severity levels

| Level | What it means | Typical trigger | Default action |
|---|---|---|---|
| 🚨 **CRITICAL** | High-confidence attacker signature | Shell or network tool outbound; connection to C2 port | **Auto-ban** (if responder enabled) |
| ⚠ **HIGH** | Suspicious but not conclusive | Web user outbound to non-standard port; shell interpreter launched | Alert only |
| 🟡 **MEDIUM** | Something new, likely benign | Outbound not in baseline | Alert only |

### Alert types

| Type | Severity | Meaning |
|---|---|---|
| `shell_outbound` | CRITICAL | A shell or network tool (`bash`, `sh`, `nc`, `python`, ...) opened an outbound connection |
| `suspicious_port` | CRITICAL | Any process connected to a well-known reverse-shell/C2 port |
| `web_outbound` | HIGH | A web service user connected to something other than `80`/`443`/`8080`/`8443` |
| `shell_exec` | HIGH | A shell interpreter was launched (noisy — cron, logrotate, admin scripts all do this) |
| `new_connection` | MEDIUM | An outbound connection not present in `baseline.json` |

### Example alert (JSONL)

Each line in `/var/log/net-guard/alerts.log` is a JSON object:

```json
{"ts":"2026-12-29 04:15:33","severity":"CRITICAL","type":"shell_outbound","pid":12847,"comm":"bash","exe":"/usr/bin/bash","remote_ip":"203.0.113.45","remote_port":4444}
```

Fields:

| Field | Meaning |
|---|---|
| `ts` | Timestamp (server local time) |
| `severity` | `CRITICAL`, `HIGH`, or `MEDIUM` |
| `type` | Alert type — matches the table above |
| `pid` | Process ID that made the connection |
| `comm` | Process short name |
| `exe` | Full path to executable (from `/proc/<pid>/exe`) |
| `remote_ip` | Destination IP |
| `remote_port` | Destination port |

### Where to see alerts

| Location | Language | When to use |
|---|---|---|
| **Web dashboard** | Chinese or English | Default view for operators |
| `/var/log/net-guard/alerts.log` | JSONL | Machine processing, grep, SIEM ingestion |
| `journalctl -u net-guard` | Chinese (human) | Quick triage via SSH |

---

## The web dashboard

### Login

Open `http://127.0.0.1:8443/` (or your SSH tunnel). You'll see a login form
with the exact command to fetch the token:

```bash
sudo cat /run/net-guard/api_token
```

Paste only the value (no spaces, no prefix).

### Top bar

| Control | Purpose |
|---|---|
| 🟢 / 🔴 dot + label | Connection status to API |
| `next in Ns` | Countdown until next refresh |
| `Refresh: [5] s` | Editable auto-refresh interval (2–300 s), remembered in your browser |
| `⏸ Pause` / `▶ Resume` | Freeze updates while investigating |
| `EN` / `中文` | Toggle language |
| `Logout` | Clear session token |

### Statistics cards

Three cards show counts in the last hour (filtered by severity checkboxes):

| Card | Meaning |
|---|---|
| **CRITICAL** | Must investigate immediately |
| **HIGH** | Investigate today |
| **MEDIUM** | Verify when convenient |

### Services panel

| Row | Controls |
|---|---|
| `net-guard` `net-guard-api` `net-guard-responder`  | Start / Stop / Restart the monitor |
| `auditd` | Start / Stop / Restart auditd |
| `learn mode` | Select duration, start, or stop a learning session |

### Responder panel (auto-blocking)

See [Auto-blocking](#auto-blocking-responder).

### Alerts panel

Toolbar:

| Control | Purpose |
|---|---|
| ☑ CRITICAL ☑ HIGH ☑ MEDIUM | Filter by severity (state saved in browser) |
| Time dropdown | `All time`, `Last 1 hour`, `Last 6 hours`, `Last 24 hours`, `Last 7 days` |
| `Showing X / Y` | Filtered count |
| `Clear all` | Permanently delete `alerts.log` on the server |

Below the toolbar is a **scrollable list** of alerts, newest first. Each row
shows time, severity badge, alert type, and message. Scroll position is
preserved across auto-refreshes — the list won't jump while you're reading.

---

## Auto-blocking (responder)

The responder is a fail2ban-style process that reacts to CRITICAL alerts by
adding the source IP to a firewall blocklist.

### Enabling

1. Open the dashboard → **阻断策略 / Blocking policy** panel.
2. **Add your own admin IP to the whitelist first.** Otherwise you may lock
   yourself out.
3. Choose a **backend**:
   - **nftables** (recommended on modern distros)
   - **iptables + ipset** (works on older systems)
   - **firewalld** (RHEL family with firewalld)
4. Set **ban duration** in seconds (default `3600` = 1 hour; `0` = permanent, not recommended).
5. **Enable** auto-blocking.

### What gets blocked

- Only **CRITICAL** alerts generate bans (`shell_outbound`, `suspicious_port`)
- Only **public IPv4/IPv6** addresses are blocked
- Whitelisted IPs/CIDRs are **never** blocked
- Loopback, link-local, and RFC 1918 private ranges are **never** blocked

### Ban extension

If the same IP triggers another CRITICAL alert during its ban window:

1. The existing firewall entry is deleted
2. A new one is added with a **fresh** full-duration timeout
3. `extension_count` is incremented (visible in the dashboard)

So a persistent attacker makes their own ban indefinite — but each extension
is a fresh timeout. Stop attacking and you're unbanned in N seconds.

### Instant connection kill

Merely adding an IP to the firewall blocks **new** connections. An
**already-established** reverse shell would survive until it timed out or the
attacker closed it.

The responder closes that gap with four techniques:

1. **`nft insert rule`** (not `add rule`) — the drop rule is placed **before**
   any `ct state established accept` at the top of the chain
2. **`OUTPUT` chain rule** — blocks the victim machine from sending data to the C2
3. **`conntrack -D`** — deletes the flow entries in the kernel's connection tracker
4. **`SIGKILL`** (optional) — kills the offending process directly

With all four, a detected reverse shell dies at the **next packet** — typically
under 100 ms.

### Optional: `kill_pid_on_critical`

Set `"kill_pid_on_critical": true` in `/etc/net-guard/responder.json` to
also send `SIGKILL` to the offending process. Use with care:
false positives will kill legitimate processes. Recommended only after you've
run the monitor in alert-only mode for a while and trust it.

---

## Learn mode and the baseline

### Why a baseline?

Without a baseline, every process → port connection is flagged as MEDIUM.
The baseline tells Net Guard what "normal outbound" looks like on this server.

### Running learn mode

From the dashboard:

> **Services → learn mode → 10 min / 30 min / 1 hour → Start learn**

Or from the command line:

```bash
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 3600
```

### What it learns and what it doesn't

**Learns**:
- Non-shell process → non-C2 port connections
- Non-loopback, non-private destinations

**Never learns**:
- Shell interpreters (`bash`, `sh`, `python`, `nc`, ...)
- Connections to C2 ports (`4444`, `31337`, ...)
- Loopback and private-IP traffic

This means **even if an attacker is active during your learning window**, their
behavior won't be promoted to baseline.

### Promoting learned entries to baseline

After a learning session:

```bash
# 1. Review
sudo cat /etc/net-guard/learned_baseline.json

# 2. Verify every "exe" path is legitimate.
#    Suspicious examples:
#      /tmp/...
#      /dev/shm/...
#      /var/tmp/...
#      anything outside /usr, /bin, /sbin, /lib, /opt

# 3. Merge into baseline
sudo cp /etc/net-guard/learned_baseline.json /etc/net-guard/baseline.json
```

The monitor and responder hot-reload the baseline — no restart needed.

### When to re-learn

- After deploying a new application that makes new outbound connections
- After upgrading a service that changes its port
- After major OS upgrade

**Never** re-learn during an active incident.

---

## Configuration reference

### `/etc/net-guard/responder.json`

```json
{
  "enabled": false,
  "backend": "nftables",
  "ban_seconds": 3600,
  "whitelist": ["203.0.113.10", "10.0.0.0/8"],
  "nft_table": "inet filter",
  "nft_set": "netguard_blocklist",
  "ipset_name": "netguard_block",
  "firewalld_zone": "",
  "only_shell_outbound": false,
  "kill_pid_on_critical": false,
  "min_detections": 1,
  "detection_window_seconds": 300
}
```

| Key | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `false` | Master switch for auto-blocking |
| `backend` | string | `nftables` | `nftables`, `iptables`, or `firewalld` |
| `ban_seconds` | int | `3600` | Ban duration; `0` = permanent |
| `whitelist` | string[] | `[]` | IP or CIDR entries never to block |
| `nft_table` | string | `inet filter` | nftables table (auto-detected if missing) |
| `nft_set` | string | `netguard_blocklist` | nftables set name |
| `ipset_name` | string | `netguard_block` | ipset name for iptables backend |
| `firewalld_zone` | string | `""` | firewalld zone (empty = default zone) |
| `only_shell_outbound` | bool | `false` | Only ban `shell_outbound` (skip `suspicious_port`) |
| `kill_pid_on_critical` | bool | `false` | Also `SIGKILL` the offending process |
| `min_detections` | int | `1` | Alerts required in window before banning |
| `detection_window_seconds` | int | `300` | Window for `min_detections` |

### `/etc/net-guard/baseline.json`

Learned via `--learn`. Format:

```json
{
  "/usr/bin/curl|curl|443": {
    "exe": "/usr/bin/curl",
    "comm": "curl",
    "remote_port": 443,
    "count": 42,
    "first_seen": "2026-12-29T03:14:15"
  }
}
```

Empty `{}` means "no baseline" — only CRITICAL/HIGH fire, MEDIUM is disabled.

### `/etc/net-guard/learned_baseline.json`

Staging area for learn-mode output. Same format as `baseline.json`. Review and
manually merge into `baseline.json` after each session.

---

## Command reference

### `net_guard.py`

```bash
# Load audit rules (run once)
sudo python3 /usr/bin/net-guard/net_guard.py --setup-audit

# Learn for 1 hour
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 3600

# Run the monitor (usually handled by systemd)
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --monitor \
    --baseline /etc/net-guard/baseline.json \
    --log /var/log/net-guard/alerts.log

# Self-check (used by systemd ExecStartPre)
sudo python3 /usr/bin/net-guard/net_guard.py --self-check
```

### `net_guard_responder.py`

```bash
# Run (usually handled by systemd)
sudo python3 /usr/bin/net-guard/net_guard_responder.py --interval 2

# One-shot mode (process once, then exit)
sudo python3 /usr/bin/net-guard/net_guard_responder.py --once
```

### `net_guard_api.py`

```bash
# Run (usually handled by systemd)
sudo python3 /usr/bin/net-guard/api/net_guard_api.py --bind 127.0.0.1 --port 8443
```

### Useful day-to-day commands

```bash
# Tail live alerts
sudo tail -f /var/log/net-guard/alerts.log

# See ban actions
sudo tail -f /var/log/net-guard/bans.log

# See everything the monitor logged to journal
sudo journalctl -u net-guard -f

# See API activity
sudo journalctl -u net-guard-api -f

# See responder activity
sudo journalctl -u net-guard-responder -f

# Restart everything
sudo systemctl restart net-guard net-guard-api net-guard-responder

# Current API token (after any restart)
sudo cat /run/net-guard/api_token

# Manually clear all alerts
sudo truncate -s 0 /var/log/net-guard/alerts.log
```

---

## API reference

All endpoints except `/api/ping` require an `Authorization: Bearer <token>` header.

Base URL: `http://127.0.0.1:8443` (loopback only — the server refuses to bind elsewhere).

### `GET /api/ping`

No auth required. Returns `{"ok": true, "service": "net-guard-api"}`. Useful for health checks.

### `GET /api/status`

Returns service states, alert counts, and baseline size.

### `GET /api/alerts?limit=N`

Returns parsed alerts, most recent last. Default limit 200, max 2000.

### `GET /api/baseline`

Returns the current baseline and the learned (staging) baseline.

### `GET /api/responder`

Returns the responder policy and the current ban list.

### `POST /api/action/start|stop|restart`

Body: `{"unit": "net-guard.service"}`. Whitelisted units:
`net-guard.service`, `auditd.service`, `net-guard-learn.service`.

### `POST /api/action/learn`

Body: `{"duration": 600}` (60–3600 seconds). Launches a transient learning unit.

### `POST /api/alerts/clear`

Truncates `/var/log/net-guard/alerts.log` to zero.

### `POST /api/responder/config`

Body: any subset of the `responder.json` keys. Whitelist is validated to be a
list of valid IP/CIDR strings.

### Example: manual ban via API

```bash
TOKEN=$(sudo cat /run/net-guard/api_token)

# Check responder policy
curl -s -H "Authorization: Bearer $TOKEN" \
     http://127.0.0.1:8443/api/responder | jq

# Update policy
curl -s -X POST \
     -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"enabled": true, "ban_seconds": 600, "backend": "nftables"}' \
     http://127.0.0.1:8443/api/responder/config | jq
```

---

## Security model

### What Net Guard protects against

- ✅ Remote code execution via web apps
- ✅ Webshell outbound connections
- ✅ Reverse shells to C2
- ✅ New backdoor listening ports
- ✅ Known reverse-shell destination ports

### What Net Guard does **not** protect against

- ❌ **Local root** — root can read the token, kill the API, edit `audit.log`, or unload the audit rules. This is a property of Unix, not a bug.
- ❌ **Kernel exploits** — if the kernel itself is compromised, syscalls can be hidden.
- ❌ **Encrypted C2 on 443** — if a legitimate-looking web process makes an HTTPS request to an attacker's API-shaped endpoint, MEDIUM rules might eventually whitelist it. Never run learn mode during a suspected compromise.
- ❌ **Supply chain attacks** — a backdoored Python or auditd defeats every check.

### Hardening built in

| Area | Mitigation |
|---|---|
| **Authentication** | 256-bit Bearer token, `secrets.compare_digest`, rotated on restart |
| **Binding** | Refuses to bind to anything but `127.0.0.1` / `::1` |
| **CSRF** | Bearer header (no cookies), POST requires `Content-Type: application/json` |
| **XSS** | No `innerHTML`, only `textContent`; CSP `script-src 'self'` |
| **Path traversal** | Static files resolved and confined to `STATIC_DIR` |
| **Command injection** | `subprocess.run(..., shell=False)` everywhere; all IPs validated by `ipaddress` |
| **Brute force** | 10 requests/minute per action key |
| **DoS** | 30 s socket timeout, 50-connection semaphore, 1 s status cache |
| **DNS rebinding** | `Host` header must be `127.0.0.1` / `localhost` / `[::1]` |
| **Log injection** | All logged fields sanitized (control chars stripped) |
| **Privilege escalation** | `NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute` |

### For remote access

**Never expose port 8443 to the internet.** Use an SSH tunnel:

```bash
ssh -N -L 8443:127.0.0.1:8443 user@your-server
```

Then browse `http://127.0.0.1:8443/` locally. The traffic is encrypted by SSH,
authenticated by SSH keys, and the token is an additional factor.

---

## Troubleshooting

### Can't sign in — 401

**Symptom**: Login form rejects the token.

**Cause**: Token rotated (service restarted) or copy-paste error.

**Fix**:

```bash
sudo cat /run/net-guard/api_token
```

Copy the exact value. Do **not** paste the whole log line — just the token.

### No alerts appearing at all

**Symptom**: Dashboard shows nothing, even after triggering suspicious activity.

**Diagnostic**:

```bash
# 1. Is auditd running?
systemctl is-active auditd

# 2. Are audit rules loaded?
sudo auditctl -l | grep net_guard

# 3. Did auditd actually capture a connect?
sudo ausearch -k net_guard_connect --start recent | tail -20

# 4. Is net-guard.service running?
systemctl is-active net-guard
sudo journalctl -u net-guard -n 20

# 5. Does alerts.log exist?
ls -la /var/log/net-guard/alerts.log
sudo -u netguard touch /var/log/net-guard/alerts.log
```

**Most common cause**: `/var/log/net-guard` not writable by `netguard` user.
Fix: `sudo chmod 2770 /var/log/net-guard`.

### `nftables set 创建失败: Error: No such file or directory`

**Symptom**: Ban fails with an nftables error about missing table.

**Cause**: The default `nft_table` (`inet filter`) doesn't exist on your system.
Many systems only have `ip filter`.

**Fix**: The responder auto-detects `inet filter` or `ip filter`. If it still
fails, check what tables you have:

```bash
sudo nft list tables
```

Then either:

**Option A** — let it auto-detect (default behavior in current version).

**Option B** — create the missing table manually:

```bash
sudo nft create table inet filter
sudo nft add chain inet filter input '{ type filter hook input priority 0 ; policy accept ; }'
sudo nft add chain inet filter output '{ type filter hook output priority 0 ; policy accept ; }'
```

**Option C** — edit `responder.json`:

```json
{ "nft_table": "ip filter" }
```

### Established shell connection not killed

**Symptom**: Alert fires, IP is banned, but the shell prompt in the
attacker's session is still responsive.

**Cause**: Only the new-connection drop rule is in place. Established sessions
survive until they time out.

**Fix**: See [Instant connection kill](#instant-connection-kill). The current
responder inserts `OUTPUT` chain rules and calls `conntrack -D`, which kills
the session at the next packet.

To verify the fix is active:

```bash
# Should show ip daddr @netguard_blocklist drop
sudo nft list chain ip filter output | grep netguard

# Should show conntrack deletion in bans.log
sudo grep conntrack /var/log/net-guard/bans.log
```

### Whitelist textarea keeps clearing

**Symptom**: You type an IP, look away, and it's gone.

**Cause**: Old frontend code that rebuilt the panel on every refresh.

**Fix**: The current frontend tracks a `whitelistDirty` flag and never touches
the textarea while you're editing. If you still see this, make sure
`app.js` matches the latest version (Ctrl+Shift+R to bypass cache).

### Ban doesn't extend on repeat detection

**Symptom**: An IP triggers multiple CRITICALs but the timer never resets.

**Cause**: Old responder used `nft add element` / `ipset add`, which silently
fail if the element already exists.

**Fix**: Current responder does `delete` then `add` — the timeout is always
refreshed. Check `extension_count` in the dashboard's ban list; it should
increase with each repeat.

### Dashboard 404 on `/`

**Symptom**: `/api/ping` works but `/` returns 404.

**Cause**: `index.html` / `app.js` / `app.css` not present in `/usr/bin/net-guard/api/`.

**Fix**:

```bash
ls -la /usr/bin/net-guard/api/
# should show index.html, app.js, app.css

# If missing:
sudo cp <your-files> /usr/bin/net-guard/api/
sudo chmod 644 /usr/bin/net-guard/api/*.html /usr/bin/net-guard/api/*.js /usr/bin/net-guard/api/*.css
```

No service restart needed — the API re-reads static files on every request.

### `Permission denied` writing alerts.log

**Symptom**: Alert appears in journal but not in `alerts.log`.

**Fix**:

```bash
sudo chown root:netguard /var/log/net-guard
sudo chmod 2770 /var/log/net-guard
sudo touch /var/log/net-guard/alerts.log
sudo chown netguard:netguard /var/log/net-guard/alerts.log
sudo chmod 640 /var/log/net-guard/alerts.log
```

### Everything is on fire — false positive storm

**Symptom**: Hundreds of alerts per minute; the responder keeps banning internal IPs.

**Diagnostic**:

```bash
sudo tail -50 /var/log/net-guard/alerts.log | jq -r '.type' | sort | uniq -c
```

The most common type is the culprit.

**Fixes by type**:

| Type flooding | Fix |
|---|---|
| `shell_exec` | This is normal on busy systems — cron, logrotate, scripts. Consider removing `sh` from `SHELL_COMMS` or ignoring this type entirely |
| `new_connection` | Run learn mode during a quiet period |
| `web_outbound` | Add the legitimate port to `WEB_LEGIT_OUTBOUND_PORTS` in `net_guard.py` |
| `suspicious_port` | A business process is using `4444`/`9001`/etc. Add its IP to whitelist or change the process port |

**Immediate mitigation**:

1. Disable responder temporarily: dashboard → Blocking policy → uncheck "Enable"
2. Add the offending IPs to whitelist
3. Investigate whether they're legitimate
4. Re-enable once you've confirmed

---

## FAQ

### Do I need to install anything on the firewall?

No. Net Guard uses your existing firewall (nftables, iptables, or firewalld).

### Will it slow down my server?

The monitor reads audit records in a 2-second loop and processes maybe a few
hundred events per iteration. On a server doing 1,000 connections/second, CPU
usage is typically under 2% of one core. Auditd itself has some overhead —
that's the price of syscall visibility.

### Can I run it on a Docker host?

Yes, but be aware:
- Containers share the host's audit log and network namespace
- A container process making an outbound connection will appear with its
  container PID, which may not have a corresponding `/proc/<pid>/exe`
- The responder bans at the host level — that will block the container's
  traffic too

Test carefully before enabling responder on a Docker host.

### Can multiple servers send alerts to one dashboard?

Not out of the box. The API and dashboard are per-host. For a fleet, you'd
need to centralize `alerts.log` (rsyslog, filebeat, etc.) and adapt the API to
read from a shared store. This is intentionally out of scope — Net Guard is
designed to be a self-contained per-server solution.

### What about IPv6?

Detection supports IPv6 (`connect()` events are parsed the same way).
Responder bans work for IPv6 with nftables and ipset. Firewalld bans need
IPv4-formatted rules — for IPv6-specific bans, you'd need to extend the
`firewalld_ban` function.

### Does it work with SELinux/AppArmor?

Yes. Net Guard operates in user space and syscall level — it doesn't need
privileged access to sensitive files, and SELinux/AppArmor rules don't
interfere with it.

### How do I uninstall?

```bash
# Stop and disable
sudo systemctl disable --now net-guard net-guard-api net-guard-responder

# Remove audit rules
sudo rm /etc/audit/rules.d/90-net-guard.rules
sudo auditctl -D  # careful: this removes ALL rules, not just ours

# Remove files
sudo rm -rf /usr/bin/net-guard /etc/net-guard /var/log/net-guard /var/lib/net-guard

# Remove user
sudo userdel netguard

# Remove firewall rules created by responder
sudo nft delete set inet filter netguard_blocklist 2>/dev/null || true
sudo ipset destroy netguard_block 2>/dev/null || true
```

---

## Limitations

Honest list of things Net Guard cannot do:

- ~~**Cannot stop the first connection** — the attack happens, then we detect it, then we block. The initial RCE or reverse shell connection succeeds. What we stop is the *second* connection and beyond, plus we cut the *ongoing* session.~~
- **Cannot see inside TLS** — encrypted C2 on 443 looks like normal HTTPS to a web process.
- **Cannot detect memory-only malware** — if no syscalls are made, there's nothing for auditd to see.
- **Cannot block private IPs** — by design, to avoid breaking internal services.
- **Cannot run without auditd** — the whole detection pipeline is built on audit's syscall events.
- **Cannot survive a local-root attacker** — root can disable auditd, kill the API, or read the token.

For critical servers, layer Net Guard with:
- Outbound egress firewall (default-deny for servers)
- Host-based IDS (Wazuh, OSSEC)
- Kernel module integrity checks (to detect rootkits)
- Centralized logging (so a compromised host can't hide its own logs)

---

## Contributing

Issues and pull requests welcome. Please:

- Keep changes to the API surface small and auditable
- Add a test case if you modify detection or blocking logic
- Preserve the security posture (see [Security model](#security-model))
- Follow the existing Chinese-default UI convention

---

## License

GPL3.0 — see `LICENSE` file.

---

<p align="center">
  <sub>Built for operators who'd rather catch a shell early than explain a breach later.</sub>
</p>
