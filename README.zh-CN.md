# Net Guard

**一个基于主机的出站流量 / 入侵监控工具，附带加固的本地仪表盘与可选的 fail2ban 风格自动封禁器。**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)]()
[![Language](https://img.shields.io/badge/lang-Python%203%20%7C%20Vanilla%20JS-informational.svg)]()

> 版权所有 © samiux — 依据 GNU 通用公共许可证 v3.0 发布。

[English](README.md) | **中文**

---

## 目录

- [Net Guard 是什么？](#net-guard-是什么)
- [为什么需要它](#为什么需要它)
- [架构](#架构)
- [告警类型](#告警类型)
- [Web 仪表盘](#web-仪表盘)
- [自动封禁（responder）](#自动封禁responder)
- [安装](#安装)
- [使用](#使用)
- [安全模型](#安全模型)
- [优点与缺点](#优点与缺点)
- [许可证](#许可证)

---

## Net Guard 是什么？

Net Guard 是一套 **Linux 主机级监控与响应工具集**，通过 `auditd` 监视可疑的**出站**活动 —— 反弹 Shell、C2 回连、Webshell 出站，以及服务账户启动的 Shell —— 与已学习的基线进行比对，并可选择自动使用 `nftables`、`iptables + ipset` 或 `firewalld` 封禁远端 IP。

它由三个协作组件构成：

| 组件 | 作用 |
|---|---|
| `net_guard.py` | 基于 auditd 的传感器。学习"正常"连接的基线，并将结构化 JSON 告警写入 `alerts.log`。 |
| `net_guard_api.py` | 仅绑定回环地址的 Web API + 静态文件服务器（端口 `8443`），使用轮换的 Bearer Token 保护。 |
| `net_guard_responder.py` | fail2ban 风格的 `alerts.log` 消费者。封禁远端 IP，重复命中时延长封禁，可选终止违规进程。 |

前端（`index.html` + `app.js`）是一个**零依赖**的纯 JavaScript 单页仪表盘。没有框架、没有打包器、没有外部 CDN。

---

## 为什么需要它

Linux 上的入侵检测大多聚焦于**入站**流量，但真正有价值的入侵后信号几乎都来自**出站**：

- Web 服务（`www-data`）向某个 IP 的 `4444` 端口发起连接 —— 典型 Webshell。
- `bash`、`sh`、`nc`、`socat`、`python`、`perl` 发起出站连接 —— 很可能是反弹 Shell。
- 服务账户执行了它从未执行过的 Shell 解释器。
- 一个全新的出站目标，从未出现在已学习的基线中。

Net Guard 的目的就是**低门槛**地暴露这些信号 —— 没有 Agent，没有云端，除 `auditd`、`conntrack` 和 Python 3 (v3.9+) 标准库外没有其他依赖。

---

## 架构

```
                         ┌────────────────────────────────────┐
                         │            auditd                  │
                         │  （execve, connect, bind 规则）    │
                         └───────────────┬────────────────────┘
                                         │ 审计事件
                                         ▼
   ┌──────────────────────────────────────────────────────────────┐
   │                     net_guard.py（传感器）                    │
   │  • 解析 auditd 事件                                          │
   │  • 分类：shell_outbound / suspicious_port / web_outbound     │
   │          / new_connection / shell_exec                       │
   │  • 与 /etc/net-guard/baseline.json 比对                      │
   │  • 追加 JSON 行 → /var/log/net-guard/alerts.log              │
   │  • 学习模式 → learned_baseline.json（需人工合并）             │
   └──────────────────────────┬───────────────────────────────────┘
                              │
              ┌───────────────┴────────────────┐
              │                                │
              ▼                                ▼
┌──────────────────────────────┐   ┌──────────────────────────────────┐
│ net_guard_api.py             │   │ net_guard_responder.py           │
│ • 仅绑定 127.0.0.1:8443      │   │ • 对 alerts.log 目录 inotify     │
│ • Bearer Token 鉴权          │   │ • 解析 CRITICAL 告警             │
│ • 提供静态仪表盘             │   │ • 通过以下后端封禁：             │
│ • /api/status /api/alerts    │   │     nftables / iptables+ipset /  │
│ • /api/action/* /api/responder│  │     firewalld                    │
│ • /api/learn/status          │   │ • conntrack -D 切断已建立连接    │
│ • CSP, X-Frame-Options DENY  │   │ • 可选 SIGKILL 违规 PID          │
│ • 速率限制、连接数限制       │   │     （带祖先进程保护）           │
└──────────────┬───────────────┘   └──────────────────────────────────┘
               │
               ▼
        浏览器（本机）
        http://127.0.0.1:8443
        （远程访问请使用 SSH 隧道）
```

### 磁盘文件

| 路径 | 用途 |
|---|---|
| `/etc/net-guard/baseline.json` | 人工维护的基线。 |
| `/etc/net-guard/learned_baseline.json` | `--learn` 的输出。**由你**合并进 `baseline.json`。 |
| `/etc/net-guard/responder.json` | 封禁器策略（后端、封禁时长、白名单、SIGKILL 开关）。 |
| `/var/log/net-guard/alerts.log` | 结构化 JSON 告警（每行一条）。 |
| `/var/log/net-guard/api_actions.log` | 仪表盘每个操作的审计记录。 |
| `/var/log/net-guard/learn.log` | 学习模式的标准输出/错误。 |
| `/var/log/net-guard/bans.log` | 封禁器决策日志（封禁、延长、终止）。 |
| `/var/lib/net-guard/responder_state.json` | 当前被封禁的 IP + 延长次数。 |
| `/run/net-guard/api_token` | 轮换的 Bearer Token（文件 `0600`，目录 `0700`）。 |

---

## 告警类型

| 类型 | 严重级别 | 含义 |
|---|---|---|
| `shell_outbound` | CRITICAL | Shell 或网络工具（`bash`、`sh`、`nc`、`socat`、`python`、`perl`）发起出站连接。 |
| `suspicious_port` | CRITICAL | 任意进程出站连接到已知反弹 Shell / C2 端口（`4444`、`31337` 等）。 |
| `web_outbound` | HIGH | Web 用户（`www-data`、`nginx`、`apache`）出站连接到非常规端口 —— 可能是 Webshell。 |
| `shell_exec` | HIGH | 服务账户执行了 Shell 解释器。 |
| `new_connection` | MEDIUM | `(comm, remote_ip, remote_port)` 三元组不在基线中的连接。 |
| `legacy` | — | 旧格式纯文本日志的回退类型。 |

告警以 NDJSON 存储：

```json
{"ts":"2026-01-01 12:00:00","severity":"CRITICAL","type":"shell_outbound",
 "comm":"bash","pid":4242,"ppid":1,"exe":"/bin/bash",
 "remote_ip":"203.0.113.10","remote_port":4444}
```

---

## Web 仪表盘

仪表盘是 `net_guard_api.py` 提供的**单个静态页面**：

- **登录** —— 粘贴 `/run/net-guard/api_token` 中的 Bearer Token。客户端会拒绝空 Token、含空格 Token、含 `:` 的 Token（常见误操作：粘贴整行日志）、长度小于 20 的 Token。
- **连接状态** —— 实时状态点、可配置刷新间隔（2–300 秒）、暂停/继续开关。保存在 `localStorage`。
- **服务** —— 启动 / 停止 / 重启 `net-guard`、`net-guard-api`、`net-guard-responder`、`auditd`，以及带时长选择（10 分钟 / 30 分钟 / 1 小时）的学习模式行。
- **封禁策略** —— 启用自动封禁、选择后端、设置封禁时长、编辑白名单（服务端按 IP / CIDR 校验）、切换 *「严重告警时直接终止违规进程 (SIGKILL)」*。
- **已封禁 IP** —— 实时列表，含封禁时间、时长、原因、后端与延长次数。
- **告警** —— 严重级别复选框（CRITICAL / HIGH / MEDIUM）、时间范围下拉框（全部 / 1 小时 / 6 小时 / 24 小时 / 7 天）、滚动位置保留、*清空日志* 按钮（带确认）。
- **建议面板** —— 双语分诊清单与运维最佳实践。
- **语言切换** —— 中文 ⇄ English，已持久化。

仪表盘保护正在进行的编辑：当你在白名单或封禁时长输入框中输入时，后台刷新不会覆盖你的输入，直到失焦或保存。

---
![Net Guard 仪表盘](/images/Net_Guard_Monitor_Dashboard.png "Net Guard 仪表盘")        
---

## 自动封禁（responder）

`net_guard_responder.py` 是一个长期运行的守护进程，tail `alerts.log`（使用**目录 inotify**，因此能正确处理日志轮转），对每条 `remote_ip` 可执行的 **CRITICAL** 告警：

1. 检查白名单（`/etc/net-guard/responder.json → whitelist`）。
2. 检查内置的*不封禁*范围 —— 回环、RFC 1918、链路本地、CGN、组播、保留地址 —— 避免自封或封禁内部服务。文档保留地址段（TEST-NET-1/2/3）**可以**被封禁，方便你安全测试封禁逻辑。
3. 分发到配置的后端：

| 后端 | 机制 |
|---|---|
| **nftables**（默认） | 创建 `timeout` 集合，在 `input` 插入 `ip saddr @set drop`，在 `output` 插入 `ip daddr @set drop`。 |
| **iptables + ipset** | 同样的思路，使用带 timeout 的 `ipset hash:ip` 和 `-I INPUT/OUTPUT 1 -m set --match-set … -j DROP`。 |
| **firewalld** | Rich rule `rule family="ipv4" source address="…" drop` 加 `--timeout`。 |

4. 用 `conntrack -D -s/-d <ip>` **立即切断已建立的连接**，已建立的反弹 Shell 会在下一包到达前被拆掉，而不是被动等待。
5. **延长封禁**：重复命中时执行 `delete → add`，更新 `responder_state.json`，`extension_count` 加一。
6. 当 `kill_pid_on_critical` 启用时，可选**对违规 PID 发送 SIGKILL**。终止路径会拒绝 PID ≤ 1、自身、父进程、进程组组长、任何祖先进程 —— 不会把 responder 或它的 systemd 父单元干掉。

真正杀死反弹 Shell 的是 *output* drop 规则；*input* 规则则阻断 C2 的回连。

---

## 安装

依赖：`auditd`、`conntrack`、Python 3、systemd。安装和 responder 都需要 **root 权限**。

```bash
# 1. 克隆
git clone https://github.com/samiux/net-guard.git
cd net-guard

# 2. 运行安装脚本（创建用户、目录、单元、审计规则、初始基线）
sudo ./install.sh
```

`install.sh` 会：

- 若缺失则安装 `auditd` 和 `conntrack`。
- 创建 `netguard` 系统用户以及 `/etc/net-guard`、`/var/log/net-guard`、`/var/lib/net-guard`。
- 将二进制、单元和仪表盘复制到 `/usr/bin/net-guard/…` 和 `/etc/systemd/system/`。
- 通过 `net_guard.py --setup-audit` 配置审计规则。
- 运行一次 60 秒学习，为 `learned_baseline.json` 播种。
- 启用并启动所有服务。
- 打印 API Token 和 SSH 隧道提示。

安装完成后：

```bash
sudo cat /run/net-guard/api_token
# 打开 http://127.0.0.1:8443/ 并粘贴
```

远程访问时**务必**使用 SSH 隧道 —— API 拒绝非回环绑定：

```bash
ssh -L 8443:127.0.0.1:8443 user@server
# 然后访问 http://127.0.0.1:8443
```

---

## 使用

### 学习基线

在低峰期运行学习模式，避免攻击流量被学进基线：

```bash
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 1800
```

或使用仪表盘的 *开始学习* 按钮（10 / 30 / 60 分钟）。学习会话结束后，审阅：

```bash
cat /etc/net-guard/learned_baseline.json
```

然后**手动**把你信任的条目合并到 `/etc/net-guard/baseline.json`。Net Guard 刻意**不**自动合并 —— 成为"正常"的东西必须由人来批准。

### 启用自动封禁

在仪表盘中切换 *启用自动封禁*，或编辑 `/etc/net-guard/responder.json`：

```json
{
  "enabled": true,
  "backend": "nftables",
  "ban_seconds": 3600,
  "whitelist": ["203.0.113.10", "10.0.0.0/8"],
  "kill_pid_on_critical": false
}
```

更改在 responder 的下一个 tick（≤ 5 秒）生效。

### 服务管理

```bash
sudo systemctl status  net-guard net-guard-api net-guard-responder auditd
sudo systemctl restart net-guard-api     # 会轮换 API Token
sudo journalctl -u net-guard-api -f
```

---

## 安全模型

API 默认经过加固。具体包括：

- **仅回环绑定** —— `main()` 在 `--bind` 非 `127.0.0.1` / `localhost` / `::1` 时拒绝启动。
- **Host 头校验** —— 每个请求的 `Host` 头必须指向回环，否则 `403`。
- **Bearer Token** —— 使用 `secrets.compare_digest` 比较；`MAX_AUTH_HEADER_LEN` 限制头长度；**每次重启轮换**并存储于 `/run/net-guard/api_token`（`0600`）。
- **CSP** —— `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'`。
- **响应头** —— `X-Content-Type-Options: nosniff`、`X-Frame-Options: DENY`、`Referrer-Policy: no-referrer`、`Cross-Origin-Opener-Policy: same-origin`、`Cross-Origin-Resource-Policy: same-origin`。
- **速率限制** —— 每个 unit / action key 每 60 秒 10 次。
- **连接数上限** —— 通过信号量限制 `MAX_CONNECTIONS = 50`。
- **请求体上限** —— 16 KB，仅 `application/json`，根必须是对象。
- **Unit 白名单** —— 仅允许 `net-guard.service`、`auditd.service`、`net-guard-learn.service`。
- **学习时长钳制** —— 60–3600 秒。
- **封禁器白名单校验** —— 每个条目都用 `ipaddress.ip_network` 解析。
- **启动时敏感文件权限审计** —— 若 `baseline.json`、`learned_baseline.json`、`alerts.log` 或 `api_actions.log` 被全局可写则发出警告。
- **PID 终止安全** —— 拒绝 PID 1、自身、父进程、进程组组长、祖先进程和 PID 0。
- **操作审计日志** —— 每个 `start`/`stop`/`restart`/`learn`/`responder_config`/`clear_alerts` 都向 `api_actions.log` 写入一行。

如果你把这个仪表盘暴露在 `127.0.0.1` 之外，那就是用错了。请使用 SSH 隧道。

---

## 优点与缺点

### 优点

- **低门槛** —— 无 Agent、无云端、无第三方 Python 包。仅标准库 + `auditd` + `conntrack`。
- **聚焦于真正重要的信号** —— 出站 Shell、C2 端口、Webshell 出站、新奇目标。入站 IDS 对这些都视而不见。
- **双向拦截** —— output drop 杀死反弹 Shell，input drop 阻断 C2 回应，`conntrack -D` 立即拆掉已建立会话。
- **基线学习** —— `--learn` 显著降低来自正常服务流量的误报。
- **多防火墙后端** —— nftables、iptables+ipset、firewalld，不被单一后端锁定。
- **基于 inotify 的 responder** —— 无忙轮询；监听目录，因此日志轮转不会漏读。
- **加固的仪表盘** —— CSP、仅回环绑定、轮换 Token、速率限制、连接数上限、每个操作都有审计日志。
- **安全的 PID 终止** —— 拒绝 init、自身、父进程、祖先进程、进程组组长，不会把主机搞挂。
- **双语 UI** —— 中文 / English，已持久化。
- **前端零依赖** —— 纯 JavaScript，无 npm、无打包器、无 CDN。

### 缺点

- **API 每次重启都会轮换 Token。** 对安全性好，但对脚本客户端不友好。`systemctl restart net-guard-api` 后需要重新读取 `/run/net-guard/api_token`。
- **基线需人工合并。** `learned_baseline.json` 必须由人审阅并合并进 `baseline.json`，没有自动审批流程。
- **学习可能被投毒。** 在攻击进行期间运行 `--learn` 会把恶意流量学进基线。请在低峰期运行。
- **仅限 Linux + auditd。** 依赖 auditd 规则（`execve`、`connect`、`bind`）。无法在 macOS、BSD 或 Windows 上运行。
- **需要 root 权限。** Responder 操作防火墙状态并发送信号 —— 不提供非特权模式。
- **UI 为轮询式。** 仪表盘按定时器刷新（默认 5 秒，最小 2 秒，最大 300 秒），没有 WebSocket 推送。对运维足够，但不是实时。
- **`kill_pid_on_critical` 较粗暴。** 任何 CRITICAL 告警都会终止违规进程。若检测规则误判，可能杀掉合法 worker。在信任基线之前保持关闭，或先把审计规则收窄。
- **无集群 / 无高可用。** 单机方案。若主机已被打到能干掉 systemd 的程度，Net Guard 也随之失效。
- **无内置 HTTPS。** 由于只监听回环尚可接受 —— 但不要为了远程访问就"顺手绑到 0.0.0.0"；请使用 SSH 隧道。
- **`nftables` 集合仅使用 `timeout`。** 封禁生命周期由内核集合 timeout 加 `responder_state.json` 共同管理。重启会清空 nft 集合；`responder_state.json` 可能记录着内核里已不存在的封禁。过期项会被清理，但跨重启的持久封禁无法保证。
- **`conntrack -D` 是尽力而为。** 在典型 Linux 上有效，但在特殊的 netfilter 配置下可能失败；失败会记录但不会重试。

Net Guard 是一个**分诊与响应辅助工具**，不能替代正规的 EDR 或 NIDS。请把它的告警当作需要调查的线索，而不是结论。

---

## 许可证

```
Net Guard
Copyright (C) samiux

本程序是自由软件：你可以依据自由软件基金会发布的 GNU 通用公共许可证
（第 3 版或你选择的任何更新版本）的条款重新分发和/或修改它。

本程序的分发是希望它能派上用场，但不提供任何担保；甚至不提供
适销性或特定用途适用性的默示担保。详情请参阅 GNU 通用公共许可证。

你应该已随本程序收到一份 GNU 通用公共许可证的副本。
如果没有，请参阅 <https://www.gnu.org/licenses/>。
```

完整文本：<https://www.gnu.org/licenses/gpl-3.0.txt>
