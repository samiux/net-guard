<h1 align="center">🛡 Net Guard</h1>

<p align="center">
  <strong>Linux 服务器实时 RCE / 反向 Shell / Webshell / C2 检测与阻断</strong><br>
  <em>auditd 驱动 · 基线自学习 · fail2ban 风格自动封禁 · 中英文 Web 面板</em>
</p>

<p align="center">
  <a href="README.md">🇬🇧 English Docs</a> ·
  <a href="#安装">安装</a> ·
  <a href="#快速开始">快速开始</a> ·
  <a href="#故障排查">故障排查</a>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Linux%20(any)-lightgrey">
  <img alt="Python" src="https://img.shields.io/badge/python-3.8%2B-blue">
  <img alt="Requires" src="https://img.shields.io/badge/requires-auditd-orange">
  <img alt="License" src="https://img.shields.io/badge/license-GPL3-green">
</p>

---

## 目录

- [Net Guard 是什么](#net-guard-是什么)
- [为什么需要它](#为什么需要它)
- [功能特性](#功能特性)
- [工作原理](#工作原理)
- [环境要求](#环境要求)
- [安装](#安装)
- [快速开始](#快速开始)
- [告警级别说明](#告警级别说明)
- [Web 控制面板](#web-控制面板)
- [自动封禁（Responder）](#自动封禁responder)
- [学习模式与基线](#学习模式与基线)
- [配置参考](#配置参考)
- [命令参考](#命令参考)
- [API 参考](#api-参考)
- [安全模型](#安全模型)
- [故障排查](#故障排查)
- [常见问题](#常见问题)
- [已知限制](#已知限制)
- [贡献](#贡献)
- [许可证](#许可证)

---

## Net Guard 是什么

**Net Guard** 是一套自包含的 Linux 监控套件，它监控服务器上每一次 `connect()`
系统调用，与学习到的基线对比，当发现某个进程有"回连攻击者"的迹象时——
**告警**，或**直接封禁**。

它专门针对以下威胁：

- **RCE（远程代码执行）** — `nginx`/`apache`/`php-fpm` 派生的 shell 进程开始与外部通信
- **反向 Shell** — `bash`、`nc`、`socat`、`python`、`perl` 连接已知 C2 端口
- **Webshell** — Web 用户（`www-data`、`nginx`、`apache`）向非 `80`/`443`/`8080`/`8443` 端口外连
- **后门** — 基线中没有的新监听端口
- **木马 C2** — 任何进程连接常见的反弹 Shell 端口段（`4444`、`31337`、`9001` …）

全部本地运行。不依赖云端，不依赖外部服务，不做日志外发。

---

## 为什么需要它

一台典型的 Linux 服务器每分钟有几十个进程在做外连。从这堆噪音里精准识别
出一个反向 Shell，难度很大。

传统方案的问题：

| 方案 | 问题 |
|---|---|
| 看 `/var/log/auth.log` | 只看得到 `sshd`，看不到 Web 进程的 RCE |
| `tcpdump` | 太吵，需要专业网络知识 |
| 商业 EDR | 贵、上云、部署慢 |
| `netstat` 快照 | 存活不到 30 秒的连接全部错过 |

Net Guard 的做法是借助 **auditd**，它在 `connect()` 系统调用发生的瞬间就
捕获事件——**进程即使 100 毫秒后退出，也逃不掉**。

---

![Net Guard Monitor Dashboard](/images/Net_Guard_Monitor_Dashboard.png "Net Guard Monitor Dashboard")        

---

## 功能特性

### 检测能力

- ✅ **系统调用级** — 进程即使瞬间退出，`connect()` 事件也已留存
- ✅ **进程归属完整** — 记录 PID、PPID、`comm`、`exe`、UID、完整 cmdline
- ✅ **基线学习** — 一条命令学出本机的"正常外连画像"
- ✅ **Shell 检测** — 任何 Shell/网络工具发起的对外连接都会被标记
- ✅ **C2 端口检测** — 命中 `4444`、`31337`、`1337`、`9001` 等已知端口
- ✅ **Web 进程检测** — `www-data`/`nginx`/`apache` 向非标准端口外连
- ✅ **进程树分析** — Web 进程派生子 Shell（经典 RCE 特征）
- ✅ **排除回环和内网** — 避免误报

### 响应能力

- ✅ **fail2ban 风格自动封禁** — 支持 nftables、iptables+ipset、firewalld
- ✅ **重复检测延长封禁** — 每次新检测都会重置超时
- ✅ **立即切断已建立连接** — `conntrack -D`，毫秒级切断存活会话
- ✅ **可选 `SIGKILL`** — 直接杀死违规进程
- ✅ **策略热重载** — 切换后端、修改时长、编辑白名单，无需重启
- ✅ **封禁列表实时展示** — 在面板里看到谁被封了、为什么

### 运维能力

- ✅ **中英文双语面板** — 默认中文，一键切换
- ✅ **按严重级别筛选** — 可隐藏 HIGH/MEDIUM，聚焦 CRITICAL
- ✅ **时间范围筛选** — 最近 1 小时、24 小时、7 天、全部
- ✅ **可滚动告警列表** — 自动刷新时滚动位置不丢
- ✅ **一键清空日志** — 处理完历史记录后清理
- ✅ **自动刷新间隔可调** — 2–300 秒，记在浏览器里
- ✅ **暂停/继续** — 调查时冻结视图
- ✅ **Token 认证** — 256 位 Bearer Token，每次重启自动换新
- ✅ **仅监听本机回环** — 拒绝绑定到 `0.0.0.0`
- ✅ **systemd 加固** — `ProtectSystem=strict`、`MemoryDenyWriteExecute`、`NoNewPrivileges` …

---

## 工作原理

```
┌─────────────────────────────────────────────────────────────────┐
│  内核：系统调用  connect()  /  execve()                           │
└───────────────────────────────┬─────────────────────────────────┘
                                │ （内核中立即捕获）
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│  auditd  ──►  /var/log/audit/audit.log                          │
│  规则：  key=net_guard_connect   key=net_guard_exec               │
└───────────────────────────────┬─────────────────────────────────┘
                                │ （每 2 秒轮询）
                                ▼
┌─────────────────────────────────────────────────────────────────┐
│  net_guard.py  （systemd: net-guard.service）                   │
│  • 解析审计记录                                                 │
│  • 分级：CRITICAL / HIGH / MEDIUM                               │
│  • 每条告警一行 JSON 写入 alerts.log                              │
└────────────┬────────────────────────────────┬───────────────────┘
             │                                │
             ▼                                ▼
┌────────────────────────────┐   ┌─────────────────────────────────┐
│  alerts.log（JSONL）        │   │  journalctl -u net-guard        │
│  结构化数据                 │   │  中文人类可读                    │
└────────────┬───────────────┘   └─────────────────────────────────┘
             │
             ├────────────────────────────┐
             ▼                            ▼
┌────────────────────────┐    ┌─────────────────────────────────────┐
│  net_guard_api.py      │    │  net_guard_responder.py             │
│  • HTTP 服务 127.0.0.1 │    │  • 读新增 CRITICAL 告警              │
│  • 提供前端资源         │    │  • 提取远端 IP                      │
│  • Token 认证          │    │  • nftables / iptables / firewalld  │
└────────────────────────┘    │  • conntrack -D（切断现有连接）      │
                              │  • 可选 SIGKILL 违规进程             │
                              └─────────────────────────────────────┘
```

**一句话概括数据流**：auditd 捕获系统调用 → `net_guard.py` 分级并写 JSONL →
面板展示，同时 `net_guard_responder.py` 可选地封禁源 IP。

---

## 环境要求

| 组件 | 最低要求 | 推荐配置 |
|---|---|---|
| 操作系统 | 任何现代 Linux | Debian 11+、Ubuntu 20.04+、RHEL 8+、Rocky/Alma 8+ |
| 内核 | 4.18+ | 5.4+（nftables 支持更好） |
| Python | 3.8 | 3.10+ |
| auditd | 已安装并运行 | `auditd` + `auditd-tools` |
| `conntrack` | 可选（用于立即切断） | `conntrack-tools` 或 `conntrack` |
| 防火墙 | 首选 nftables | nftables 0.9+、iptables+ipset 或 firewalld |
| systemd | 服务管理必需 | 任何较新版本 |

### 检查你的系统

```bash
# Python
python3 --version               # 应输出 3.8 或更高

# auditd
systemctl is-active auditd      # 应输出 "active"
which auditctl ausearch         # 两个都应存在

# nftables（或其他防火墙）
which nft
which iptables ipset
which firewall-cmd
which conntrack
```

---

## 安装

### 第一步 — 安装依赖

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

### 第二步 — 创建服务用户与目录

```bash
# 专用系统用户（无 shell、无家目录）
sudo useradd --system --no-create-home --shell /usr/sbin/nologin netguard

# 目录
sudo mkdir -p /usr/bin/net-guard/api
sudo mkdir -p /etc/net-guard
sudo mkdir -p /var/log/net-guard
sudo mkdir -p /var/lib/net-guard

# 属主与权限
sudo chown root:netguard /etc/net-guard /var/log/net-guard
sudo chmod 750 /etc/net-guard
sudo chmod 2770 /var/log/net-guard     # 2 为 setgid；组写权限是必需的
sudo chown root:root /var/lib/net-guard
sudo chmod 700 /var/lib/net-guard
```

### 第三步 — 复制文件

| 文件 | 目标路径 |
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
# 从仓库拷贝的示例
sudo cp net_guard.py            /usr/bin/net-guard/
sudo cp net_guard_responder.py  /usr/bin/net-guard/
sudo cp api/net_guard_api.py    /usr/bin/net-guard/api/
sudo cp api/index.html          /usr/bin/net-guard/api/
sudo cp api/app.js              /usr/bin/net-guard/api/
sudo cp api/app.css             /usr/bin/net-guard/api/
sudo cp systemd/*.service       /etc/systemd/system/

# 权限
sudo chown root:root /usr/bin/net-guard/*.py /usr/bin/net-guard/api/*
sudo chmod 755 /usr/bin/net-guard/net_guard.py \
              /usr/bin/net-guard/net_guard_responder.py \
              /usr/bin/net-guard/api/net_guard_api.py
sudo chmod 644 /usr/bin/net-guard/api/index.html \
              /usr/bin/net-guard/api/app.js \
              /usr/bin/net-guard/api/app.css
```

### 第四步 — 加载审计规则（仅首次）

```bash
sudo python3 /usr/bin/net-guard/net_guard.py --setup-audit
```

这会向内核和 `/etc/audit/rules.d/90-net-guard.rules` 写入四条规则：

```
-a exit,always -F arch=b64 -S connect -k net_guard_connect
-a exit,always -F arch=b32 -S connect -k net_guard_connect
-a exit,always -F arch=b64 -S execve  -k net_guard_exec
-a exit,always -F arch=b32 -S execve  -k net_guard_exec
```

验证：

```bash
sudo auditctl -l | grep net_guard
# 应输出 4 行
```

### 第五步 — 生成基线（强烈推荐）

**请在服务器干净状态下执行，最好没有正在进行的攻击。**

```bash
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 3600
```

运行一小时。观察所有外连，把"看起来正常"的进程→端口组合写入
`/etc/net-guard/learned_baseline.json`。Shell 工具和 C2 端口**永远不会**被
学习进去——即使学习窗口期间正好撞上攻击，也不会把攻击行为学成白名单。

一小时后：

```bash
# 查看学习结果
sudo cat /etc/net-guard/learned_baseline.json
```

每条记录形如：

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

**请人工检查 `exe` 路径**。凡是出现在 `/tmp`、`/dev/shm`、`/var/tmp` 或者
奇怪目录下的，都应先调查再决定是否加入基线。

确认无误后，把条目合并到 `baseline.json`：

```bash
sudo cp /etc/net-guard/learned_baseline.json /etc/net-guard/baseline.json
```

或者不想用基线（只有 CRITICAL/HIGH 生效，MEDIUM 不触发）：

```bash
sudo touch /etc/net-guard/baseline.json
echo '{}' | sudo tee /etc/net-guard/baseline.json > /dev/null
```

### 第六步 — 启用并启动服务

```bash
sudo systemctl daemon-reload

sudo systemctl enable --now auditd
sudo systemctl enable --now net-guard.service
sudo systemctl enable --now net-guard-api.service
sudo systemctl enable --now net-guard-responder.service
```

### 第七步 — 获取 API Token

```bash
sudo cat /run/net-guard/api_token
```

会得到类似 `qZ8xK2mP9nR4tV7yB1cF6hJ3wL5sD0eA` 的字符串，先复制保存。

**每次重启 `net-guard-api`，Token 都会重新生成**。下次登录不上，重新读一遍
文件即可。

### 第八步 — 打开控制面板

```bash
# 从服务器本机
xdg-open http://127.0.0.1:8443/       # 或用浏览器直接打开

# 从你的笔记本 — 使用 SSH 隧道
ssh -N -L 8443:127.0.0.1:8443 user@your-server
# 然后本地打开 http://127.0.0.1:8443/
```

粘贴 Token 即可登录。

---

## 快速开始

想快速看一眼效果的话：

```bash
# 1. 安装
sudo apt install -y auditd conntrack nftables python3
sudo useradd --system --no-create-home --shell /usr/sbin/nologin netguard || true
sudo mkdir -p /usr/bin/net-guard/api /etc/net-guard /var/log/net-guard /var/lib/net-guard
sudo chown root:netguard /etc/net-guard /var/log/net-guard
sudo chmod 750 /etc/net-guard
sudo chmod 2770 /var/log/net-guard
sudo chmod 700 /var/lib/net-guard
# ...按第三步拷贝文件...

# 2. 审计规则 + 空基线
sudo python3 /usr/bin/net-guard/net_guard.py --setup-audit
echo '{}' | sudo tee /etc/net-guard/baseline.json > /dev/null

# 3. 服务
sudo systemctl daemon-reload
sudo systemctl enable --now auditd net-guard.service net-guard-api.service net-guard-responder.service

# 4. 获取 Token
sudo cat /run/net-guard/api_token

# 5. 浏览器打开 http://127.0.0.1:8443/

# 6. 在另一个终端触发检测
bash -c 'exec 3<>/dev/tcp/1.1.1.1/4444; exec 3<&-' 2>/dev/null || true
sleep 3

# 7. 查看告警
sudo tail -3 /var/log/net-guard/alerts.log
```

触发后 3 秒内应该能看到一条包含 `bash` 和端口 `4444` 的 `[CRITICAL]` 记录。

---

## 告警级别说明

### 严重级别

| 级别 | 含义 | 典型触发 | 默认动作 |
|---|---|---|---|
| 🚨 **CRITICAL** | 高置信度攻击特征 | Shell/网络工具外连；命中 C2 端口 | **自动封禁**（启用 Responder 时） |
| ⚠ **HIGH** | 可疑但不确定 | Web 用户向非标准端口外连；启动 Shell 解释器 | 仅告警 |
| 🟡 **MEDIUM** | 新出现的，可能无害 | 基线里没有的外连 | 仅告警 |

### 告警类型

| 类型 | 级别 | 含义 |
|---|---|---|
| `shell_outbound` | CRITICAL | Shell 或网络工具（`bash`、`sh`、`nc`、`python` …）发起外连 |
| `suspicious_port` | CRITICAL | 任何进程连接已知反弹 Shell/C2 端口 |
| `web_outbound` | HIGH | Web 服务用户连接非 `80`/`443`/`8080`/`8443` 端口 |
| `shell_exec` | HIGH | 启动了 Shell 解释器（噪音大——cron、logrotate 都会） |
| `new_connection` | MEDIUM | `baseline.json` 里没有的外连 |

### 告警示例（JSONL）

`/var/log/net-guard/alerts.log` 里每行是一个 JSON 对象：

```json
{"ts":"2026-12-29 04:15:33","severity":"CRITICAL","type":"shell_outbound","pid":12847,"comm":"bash","exe":"/usr/bin/bash","remote_ip":"203.0.113.45","remote_port":4444}
```

字段说明：

| 字段 | 含义 |
|---|---|
| `ts` | 时间戳（服务器本地时间） |
| `severity` | `CRITICAL`、`HIGH` 或 `MEDIUM` |
| `type` | 告警类型（对应上表） |
| `pid` | 发起连接的进程 ID |
| `comm` | 进程短名 |
| `exe` | 可执行文件完整路径（来自 `/proc/<pid>/exe`） |
| `remote_ip` | 目标 IP |
| `remote_port` | 目标端口 |

### 在哪里看告警

| 位置 | 语言 | 适用场景 |
|---|---|---|
| **Web 面板** | 中文/英文 | 运维人员日常查看 |
| `/var/log/net-guard/alerts.log` | JSONL | 机器处理、grep、SIEM 接入 |
| `journalctl -u net-guard` | 中文（人类可读） | SSH 下快速排查 |

---

## Web 控制面板

### 登录

浏览器打开 `http://127.0.0.1:8443/`（或你的 SSH 隧道）。登录页会给出获取
Token 的精确命令：

```bash
sudo cat /run/net-guard/api_token
```

只粘贴值本身（不要有空格、不要带前缀）。

### 顶栏

| 控件 | 作用 |
|---|---|
| 🟢 / 🔴 圆点 + 文字 | API 连接状态 |
| `下次 N 秒后` | 距下次自动刷新的倒计时 |
| `刷新: [5] 秒` | 可编辑的自动刷新间隔（2–300 秒），记在浏览器里 |
| `⏸ 暂停` / `▶ 继续` | 调查期间冻结视图 |
| `EN` / `中文` | 切换语言 |
| `登出` | 清除会话 Token |

### 统计卡片

三张卡片显示最近一小时的告警数量（受严重级别复选框过滤）：

| 卡片 | 含义 |
|---|---|
| **严重** | 需立即调查 |
| **高危** | 今天内调查 |
| **中危** | 有空时核实 |

### 服务状态面板

| 行 | 控件 |
|---|---|
| `net-guard` `net-guard-api` `net-guard-responder`  | 启动 / 停止 / 重启监测服务 |
| `auditd` | 启动 / 停止 / 重启 auditd |
| `learn mode` | 选择时长、开始或停止学习 |

### 阻断策略面板（自动封禁）

见[自动封禁](#自动封禁responder)。

### 告警面板

工具栏：

| 控件 | 作用 |
|---|---|
| ☑ 严重 ☑ 高危 ☑ 中危 | 按级别过滤（状态保存在浏览器） |
| 时间下拉框 | `全部`、`最近 1 小时`、`最近 6 小时`、`最近 24 小时`、`最近 7 天` |
| `显示 X / Y` | 过滤后数量 |
| `清空日志` | 永久清空服务器上的 `alerts.log` |

工具栏下方是**可滚动的告警列表**，最新在上。每行显示时间、级别徽章、
告警类型和消息内容。**滚动位置在自动刷新时保持不变**——你正在阅读时列表
不会跳。

---

## 自动封禁（Responder）

Responder 是 fail2ban 风格的进程，收到 CRITICAL 告警后把源 IP 加入防火墙
黑名单。

### 启用流程

1. 打开面板 → **阻断策略 / Blocking policy** 面板
2. **先把你自己管理用的 IP 加到白名单里**。否则可能把自己锁在外面
3. 选择**防火墙后端**：
   - **nftables**（现代发行版推荐）
   - **iptables + ipset**（老系统可用）
   - **firewalld**（RHEL 系有 firewalld 时使用）
4. 设置**封禁时长**（秒），默认 `3600` = 1 小时，`0` = 永久（不推荐）
5. **启用**自动阻断

### 什么会被封

- 只有 **CRITICAL** 级别告警才触发封禁（`shell_outbound`、`suspicious_port`）
- 只有**公网 IPv4/IPv6 地址**会被封
- 白名单内的 IP/CIDR **永不**被封
- 回环、链路本地、RFC 1918 私网地址**永不**被封

### 重复检测延长封禁

如果同一 IP 在封禁期内再次触发 CRITICAL 告警：

1. 删除原有防火墙元素
2. 重新添加，**超时从零开始**（延长）
3. `extension_count` 加一（面板里可见）

这样一来持续攻击者会把自己的封禁期越拖越长——但每次都是新的完整时长。
**一旦停手，N 秒后自动解封**。

### 立即切断已建立的连接

仅仅把 IP 加入防火墙只能阻断**新**连接。**已经建立的**反向 Shell 会在
攻击者退出或超时前一直存活。

Responder 用四层技术补上这个缺口：

1. **`nft insert rule`**（而非 `add rule`）—— drop 规则插在**最前面**，
   先于任何 `ct state established accept`
2. **`OUTPUT` 链规则** —— 阻止受害机继续向 C2 发送数据
3. **`conntrack -D`** —— 清除内核连接跟踪表中的条目
4. **`SIGKILL`**（可选）—— 直接杀死违规进程

四层齐上，被检测到的反向 Shell 会在**下一个数据包**到达时被切断——通常
不到 100 毫秒。

### 可选：`kill_pid_on_critical`

在 `/etc/net-guard/responder.json` 里设置 `"kill_pid_on_critical": true`
可以同时向违规进程发送 `SIGKILL`。**请谨慎启用**——误判时会杀掉合法进程。
建议先在只告警模式跑一段时间确认可信度，再打开这个开关。

---

## 学习模式与基线

### 为什么需要基线

没有基线时，任何进程→端口的外连都会被标为 MEDIUM，噪音很大。基线的作用
是告诉 Net Guard：这台机器的"正常外连"长什么样。

### 启动学习模式

从面板：

> **Services → learn mode → 10 分钟 / 30 分钟 / 1 小时 → Start learn**

或命令行：

```bash
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 3600
```

### 学什么、不学什么

**会学**：
- 非 Shell 进程 → 非 C2 端口连接
- 非回环、非内网目标

**永不学**：
- Shell 解释器（`bash`、`sh`、`python`、`nc` …）
- 连接 C2 端口（`4444`、`31337` …）
- 回环和内网流量

也就是说，**即使学习窗口期间攻击正在进行，其行为也绝不会被学进基线**。

### 把学习结果提升为基线

学习结束后：

```bash
# 1. 审核
sudo cat /etc/net-guard/learned_baseline.json

# 2. 逐条检查 exe 路径是否合法。
#    可疑示例：
#      /tmp/...
#      /dev/shm/...
#      /var/tmp/...
#      任何不在 /usr、/bin、/sbin、/lib、/opt 下的路径

# 3. 合并到基线
sudo cp /etc/net-guard/learned_baseline.json /etc/net-guard/baseline.json
```

监测服务和 Responder 都热重载基线，无需重启。

### 什么时候需要重新学习

- 部署了新应用，产生了新的外连
- 升级了服务，端口有变化
- 操作系统重大升级

**绝不要在正在发生安全事件时重新学习**。

---

## 配置参考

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

| 键 | 类型 | 默认值 | 说明 |
|---|---|---|---|
| `enabled` | bool | `false` | 自动封禁总开关 |
| `backend` | string | `nftables` | `nftables`、`iptables` 或 `firewalld` |
| `ban_seconds` | int | `3600` | 封禁时长，`0` = 永久 |
| `whitelist` | string[] | `[]` | 永不封禁的 IP 或 CIDR |
| `nft_table` | string | `inet filter` | nftables 表（缺失时自动探测） |
| `nft_set` | string | `netguard_blocklist` | nftables set 名称 |
| `ipset_name` | string | `netguard_block` | iptables 后端的 ipset 名称 |
| `firewalld_zone` | string | `""` | firewalld zone（空 = 默认 zone） |
| `only_shell_outbound` | bool | `false` | 只封 `shell_outbound`（不封 `suspicious_port`） |
| `kill_pid_on_critical` | bool | `false` | 同时对违规进程 `SIGKILL` |
| `min_detections` | int | `1` | 窗口内检测几次才封 |
| `detection_window_seconds` | int | `300` | `min_detections` 的统计窗口 |

### `/etc/net-guard/baseline.json`

由 `--learn` 生成。格式：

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

`{}` 表示"没有基线"——只有 CRITICAL/HIGH 生效，MEDIUM 关闭。

### `/etc/net-guard/learned_baseline.json`

学习模式的暂存区。格式与 `baseline.json` 相同。每次学习后人工审核再合并。

---

## 命令参考

### `net_guard.py`

```bash
# 加载审计规则（仅一次）
sudo python3 /usr/bin/net-guard/net_guard.py --setup-audit

# 学习 1 小时
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 3600

# 运行监测（一般由 systemd 管理）
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --monitor \
    --baseline /etc/net-guard/baseline.json \
    --log /var/log/net-guard/alerts.log

# 自检（systemd ExecStartPre 使用）
sudo python3 /usr/bin/net-guard/net_guard.py --self-check
```

### `net_guard_responder.py`

```bash
# 运行（一般由 systemd 管理）
sudo python3 /usr/bin/net-guard/net_guard_responder.py --interval 2

# 单次处理模式（处理一次后退出）
sudo python3 /usr/bin/net-guard/net_guard_responder.py --once
```

### `net_guard_api.py`

```bash
# 运行（一般由 systemd 管理）
sudo python3 /usr/bin/net-guard/api/net_guard_api.py --bind 127.0.0.1 --port 8443
```

### 日常运维命令

```bash
# 实时查看告警
sudo tail -f /var/log/net-guard/alerts.log

# 查看封禁动作
sudo tail -f /var/log/net-guard/bans.log

# 监测服务全部日志
sudo journalctl -u net-guard -f

# API 日志
sudo journalctl -u net-guard-api -f

# Responder 日志
sudo journalctl -u net-guard-responder -f

# 重启所有服务
sudo systemctl restart net-guard net-guard-api net-guard-responder

# 当前 API Token（任何一次重启后）
sudo cat /run/net-guard/api_token

# 手动清空告警
sudo truncate -s 0 /var/log/net-guard/alerts.log
```

---

## API 参考

除 `/api/ping` 外，所有接口都需要 `Authorization: Bearer <token>` 头。

基地址：`http://127.0.0.1:8443`（仅本机回环——服务拒绝绑定到其他地址）。

### `GET /api/ping`

无需认证。返回 `{"ok": true, "service": "net-guard-api"}`。用于健康检查。

### `GET /api/status`

返回服务状态、告警计数、基线大小。

### `GET /api/alerts?limit=N`

返回解析后的告警列表，最新在后。默认 200，最大 2000。

### `GET /api/baseline`

返回当前基线以及待审核的学习基线。

### `GET /api/responder`

返回 Responder 策略和当前封禁列表。

### `POST /api/action/start|stop|restart`

请求体：`{"unit": "net-guard.service"}`。白名单内的单元：
`net-guard.service`、`auditd.service`、`net-guard-learn.service`。

### `POST /api/action/learn`

请求体：`{"duration": 600}`（60–3600 秒）。启动一个瞬态学习单元。

### `POST /api/alerts/clear`

把 `/var/log/net-guard/alerts.log` 截断为 0。

### `POST /api/responder/config`

请求体是 `responder.json` 的任意子集。白名单部分会验证是否为合法 IP/CIDR
字符串列表。

### 示例：通过 API 手动封禁

```bash
TOKEN=$(sudo cat /run/net-guard/api_token)

# 查看策略
curl -s -H "Authorization: Bearer $TOKEN" \
     http://127.0.0.1:8443/api/responder | jq

# 更新策略
curl -s -X POST \
     -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"enabled": true, "ban_seconds": 600, "backend": "nftables"}' \
     http://127.0.0.1:8443/api/responder/config | jq
```

---

## 安全模型

### Net Guard 能防护什么

- ✅ Web 应用远程代码执行
- ✅ Webshell 外连
- ✅ 到 C2 的反向 Shell
- ✅ 新增后门监听端口
- ✅ 已知反弹 Shell 目的端口

### Net Guard **不能**防护什么

- ❌ **本机 root** —— root 可以读 Token、杀 API、改 `audit.log`、卸载审计规则。这是 Unix 的特性，不是本工具的 bug
- ❌ **内核漏洞** —— 内核被攻破，系统调用可以被隐藏
- ❌ **443 上的加密 C2** —— 如果合法 Web 进程访问的是攻击者的 HTTPS API，MEDIUM 规则最终可能把它学进基线。**怀疑有攻击时绝不要运行学习模式**
- ❌ **供应链攻击** —— Python 或 auditd 本身被植入后门，一切检查都会失效

### 内置加固措施

| 攻击面 | 防护手段 |
|---|---|
| **认证** | 256 位 Bearer Token，`secrets.compare_digest`，重启自动换新 |
| **绑定** | 拒绝绑定 `0.0.0.0`，仅允许 `127.0.0.1` / `::1` |
| **CSRF** | Bearer 头（不用 Cookie），POST 强制 `Content-Type: application/json` |
| **XSS** | 无 `innerHTML`，全部走 `textContent`；CSP `script-src 'self'` |
| **路径遍历** | 静态文件解析后限定在 `STATIC_DIR` 内 |
| **命令注入** | 所有 `subprocess.run(..., shell=False)`；所有 IP 经 `ipaddress` 校验 |
| **暴力枚举** | 每个动作键每分钟 10 次 |
| **DoS** | 30 秒套接字超时、50 并发信号量、1 秒状态缓存 |
| **DNS 重绑定** | `Host` 头必须是 `127.0.0.1` / `localhost` / `[::1]` |
| **日志注入** | 所有日志字段过滤控制字符 |
| **提权** | `NoNewPrivileges`、`ProtectSystem=strict`、`MemoryDenyWriteExecute` |

### 远程访问

**绝不**把 8443 暴露到公网。使用 SSH 隧道：

```bash
ssh -N -L 8443:127.0.0.1:8443 user@your-server
```

然后本地打开 `http://127.0.0.1:8443/`。流量由 SSH 加密，SSH 密钥认证，
Token 是第二重因素。

---

## 故障排查

### 登录不上 — 401

**现象**：登录表单拒绝 Token。

**原因**：Token 已轮换（服务重启过）或者复制粘贴出错。

**解决**：

```bash
sudo cat /run/net-guard/api_token
```

复制精确的值。**不要**粘贴整行日志——只粘贴 Token 本身。

### 完全看不到告警

**现象**：面板空白，即使触发可疑活动也没有任何告警。

**诊断步骤**：

```bash
# 1. auditd 在跑吗？
systemctl is-active auditd

# 2. 审计规则加载了吗？
sudo auditctl -l | grep net_guard

# 3. auditd 捕获到 connect 了吗？
sudo ausearch -k net_guard_connect --start recent | tail -20

# 4. net-guard.service 在跑吗？
systemctl is-active net-guard
sudo journalctl -u net-guard -n 20

# 5. alerts.log 存在吗？
ls -la /var/log/net-guard/alerts.log
sudo -u netguard touch /var/log/net-guard/alerts.log
```

**最常见原因**：`/var/log/net-guard` 对 `netguard` 用户不可写。
修复：`sudo chmod 2770 /var/log/net-guard`。

### `nftables set 创建失败: Error: No such file or directory`

**现象**：封禁时 nftables 报错找不到表。

**原因**：默认 `nft_table`（`inet filter`）在你的系统里不存在。很多系统只有
`ip filter`。

**解决**：Responder 会自动探测 `inet filter` 和 `ip filter`。如果仍然失败，
先看有什么表：

```bash
sudo nft list tables
```

然后任选其一：

**方案 A** — 让它自动探测（当前版本已默认）。

**方案 B** — 手动创建缺失的表：

```bash
sudo nft create table inet filter
sudo nft add chain inet filter input '{ type filter hook input priority 0 ; policy accept ; }'
sudo nft add chain inet filter output '{ type filter hook output priority 0 ; policy accept ; }'
```

**方案 C** — 编辑 `responder.json`：

```json
{ "nft_table": "ip filter" }
```

### 已建立的 Shell 连接没有被切断

**现象**：告警触发了，IP 封了，但攻击者会话里的 Shell 提示符还能响应。

**原因**：只有新连接 drop 规则生效了，已建立的会话在超时前一直存活。

**解决**：见[立即切断已建立的连接](#立即切断已建立的连接)。当前 Responder
会在 `OUTPUT` 链插入规则并调用 `conntrack -D`，下一个数据包到达时立即切断。

验证修复是否生效：

```bash
# 应该看到 ip daddr @netguard_blocklist drop
sudo nft list chain ip filter output | grep netguard

# bans.log 里应该有 conntrack 相关日志
sudo grep conntrack /var/log/net-guard/bans.log
```

### 白名单输入框一直被清空

**现象**：你输入一个 IP，看会儿别处，回来发现没了。

**原因**：旧版前端在每次刷新时重建整个面板。

**解决**：新版前端用 `whitelistDirty` 标记保护输入框——你在编辑时不会被
覆盖。如果还看到这个现象，确认 `app.js` 是最新版本（Ctrl+Shift+R 绕过缓存）。

### 重复检测没有延长封禁

**现象**：同一 IP 多次触发 CRITICAL，但计时器不重置。

**原因**：旧版 Responder 用 `nft add element` / `ipset add`，元素已存在时
静默失败。

**解决**：新版先 delete 再 add——超时每次都刷新。查看面板封禁列表里的
`已延长 N 次`，每次重复都应该加一。

### 面板 404

**现象**：`/api/ping` 正常但 `/` 返回 404。

**原因**：`index.html` / `app.js` / `app.css` 不在 `/usr/bin/net-guard/api/` 里。

**解决**：

```bash
ls -la /usr/bin/net-guard/api/
# 应该看到 index.html、app.js、app.css

# 如果缺失：
sudo cp <你的文件> /usr/bin/net-guard/api/
sudo chmod 644 /usr/bin/net-guard/api/*.html /usr/bin/net-guard/api/*.js /usr/bin/net-guard/api/*.css
```

不需要重启服务——API 每次请求都会重读静态文件。

### `Permission denied` 写 alerts.log

**现象**：journal 里有告警，但 `alerts.log` 里没有。

**解决**：

```bash
sudo chown root:netguard /var/log/net-guard
sudo chmod 2770 /var/log/net-guard
sudo touch /var/log/net-guard/alerts.log
sudo chown netguard:netguard /var/log/net-guard/alerts.log
sudo chmod 640 /var/log/net-guard/alerts.log
```

### 告警暴炸 — 误报风暴

**现象**：每分钟几百条告警，Responder 一直在封内网 IP。

**诊断**：

```bash
sudo tail -50 /var/log/net-guard/alerts.log | jq -r '.type' | sort | uniq -c
```

数量最多的类型就是元凶。

**按类型的处理方案**：

| 泛滥类型 | 处理 |
|---|---|
| `shell_exec` | 忙系统上这是正常的（cron、logrotate、各种脚本）。考虑从 `SHELL_COMMS` 移除 `sh`，或直接忽略这个类型 |
| `new_connection` | 在低峰期运行一次学习 |
| `web_outbound` | 把合法端口加到 `net_guard.py` 的 `WEB_LEGIT_OUTBOUND_PORTS` |
| `suspicious_port` | 有业务进程在使用 `4444`/`9001` 等端口。把它的 IP 加入白名单，或修改业务端口 |

**立即止血**：

1. 临时关闭 Responder：面板 → 阻断策略 → 取消勾选"启用自动阻断"
2. 把误报 IP 加入白名单
3. 调查它们是否合法
4. 确认后再重新启用

---

## 常见问题

### 需要额外安装防火墙吗？

不需要。Net Guard 使用你已有的防火墙（nftables、iptables 或 firewalld）。

### 会不会拖慢服务器？

监测服务每 2 秒读一次审计记录，每次迭代处理几百条事件。在每秒 1000 个
连接的服务器上，CPU 占用通常不到一个核的 2%。auditd 本身有额外开销——
这是获取系统调用可见性的代价。

### 能在 Docker 宿主机上运行吗？

可以，但要注意：
- 容器共享宿主机的审计日志和网络命名空间
- 容器进程做外连时，PID 是容器内的 PID，对应的 `/proc/<pid>/exe` 可能不存在
- Responder 在宿主机层面封禁——会连带阻断容器的流量

在 Docker 宿主机上启用 Responder 之前先充分测试。

### 多台服务器能汇聚到同一个面板吗？

开箱不支持。API 和面板都是单机的。如果要管多台机器，需要把 `alerts.log`
集中化（rsyslog、filebeat 等）并改造 API 从共享存储读取。这刻意不在范围内
——Net Guard 定位是单机自包含方案。

### IPv6 支持吗？

检测支持 IPv6（`connect()` 事件解析方式相同）。Responder 使用 nftables 和
ipset 时支持 IPv6 封禁。firewalld 的封禁规则需要 IPv4 格式——如果要对 IPv6
单独封禁，需要扩展 `firewalld_ban` 函数。

### 和 SELinux/AppArmor 兼容吗？

兼容。Net Guard 工作在用户空间和系统调用层——不需要访问敏感文件的特权，
SELinux/AppArmor 规则也不会干扰它。

### 如何卸载？

```bash
# 停止并禁用
sudo systemctl disable --now net-guard net-guard-api net-guard-responder

# 移除审计规则
sudo rm /etc/audit/rules.d/90-net-guard.rules
sudo auditctl -D  # 注意：这会移除所有规则，不只是我们的

# 移除文件
sudo rm -rf /usr/bin/net-guard /etc/net-guard /var/log/net-guard /var/lib/net-guard

# 移除用户
sudo userdel netguard

# 移除 Responder 创建的防火墙元素
sudo nft delete set inet filter netguard_blocklist 2>/dev/null || true
sudo ipset destroy netguard_block 2>/dev/null || true
```

---

## 已知限制

诚实地列出 Net Guard 做不到的事：

- ~~**无法阻止第一条连接** —— 攻击发生 → 我们检测 → 我们封禁。第一次 RCE 或反向 Shell 会成功。我们阻止的是**第二条及以后**的连接，同时切断**已建立**的会话~~
- **无法看到 TLS 内部** —— 443 上的加密 C2 对 Web 进程看起来就是正常的 HTTPS
- **无法检测纯内存的木马** —— 只要没做系统调用，auditd 就看不到
- **不会封内网 IP** —— 刻意设计，避免破坏内部服务
- **无法在没有 auditd 的情况下运行** —— 整个检测管线都建立在审计的系统调用事件上
- **无法抵御本机 root 攻击者** —— root 可以停 auditd、杀 API、或者读 Token

对关键服务器，建议叠加：
- 出方向出口防火墙（服务器默认拒绝出站）
- 主机 IDS（Wazuh、OSSEC）
- 内核模块完整性检查（检测 rootkit）
- 集中化日志（被入侵的主机无法掩盖自己的日志）

---

## 贡献

欢迎提 issue 和 PR。请：

- 保持 API 接口面小且可审计
- 修改检测或阻断逻辑时请加测试用例
- 维持安全边界（见[安全模型](#安全模型)）
- 遵循现有的中文默认 UI 约定

---

## 许可证

GPL3.0 —— 见 `LICENSE` 文件。

---

<p align="center">
  <sub>为那些宁愿早点抓到一个 Shell，也不想事后解释一次入侵的运维人员而建。</sub>
</p>
