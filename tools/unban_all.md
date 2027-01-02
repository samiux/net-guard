要手动解封所有被 Net Guard 拦截的 IP，需要同时清理**防火墙规则**和**Net Guard 的状态记录**，否则后续可能因状态残留而再次封禁。根据你之前确认使用的 `nftables` 后端，以下是完整的操作步骤。

### 🧹 第一步：清空防火墙拦截规则

根据 Responder 设置中选定的后端，执行对应命令。

**nftables 后端（你的情况）**
```bash
# 清空封禁集合中的所有 IP，集合本身保留
sudo nft flush set inet filter netguard_blocklist
```
如果系统使用的是 `ip` 族，则把 `inet` 换成 `ip`：
```bash
sudo nft flush set ip filter netguard_blocklist
```
验证集合是否已空：
```bash
sudo nft list set inet filter netguard_blocklist
```

**iptables + ipset 后端**
```bash
# 清空名为 netguard_block 的 ipset 集合
sudo ipset flush netguard_block
```
验证：
```bash
sudo ipset list netguard_block | head
```

**firewalld 后端**
firewalld 没有“清空集合”的一键命令，需要先列出所有封禁规则，再逐条删除：
```bash
# 查看所有包含 netguard 的 rich rule
sudo firewall-cmd --list-rich-rules | grep netguard

# 逐条删除（示例，请替换实际的 IP 地址）
sudo firewall-cmd --permanent --remove-rich-rule='rule family="ipv4" source address="1.1.1.1" drop'
sudo firewall-cmd --reload
```

### 🗑️ 第二步：清除 Net Guard 的状态记录

Responder 将封禁状态保存在 `/var/lib/net-guard/responder_state.json`。仅清空防火墙规则而不重置此文件，面板中“已封禁 IP”列表仍会显示旧的封禁记录。

**清空状态文件**（推荐）
```bash
# 备份后清空
sudo cp /var/lib/net-guard/responder_state.json /var/lib/net-guard/responder_state.json.bak
sudo sh -c 'echo "{}" > /var/lib/net-guard/responder_state.json'
```
**删除状态文件**（等效，Responder 下次运行时会自动重建）
```bash
sudo rm /var/lib/net-guard/responder_state.json
```

### ✅ 第三步：验证解封效果

```bash
# 1. 确认防火墙集合已空
sudo nft list set inet filter netguard_blocklist | grep -c "1.1.1" || echo "✅ 集合已空"

# 2. 确认状态文件已重置
sudo cat /var/lib/net-guard/responder_state.json | head -c 50
# 应显示 {}

# 3. 刷新面板，确认“已封禁 IP”列表已清空
```

### ⚠️ 注意事项

*   **无需重启 Responder**：它每次循环（约 2 秒）都会重新读取 `responder_state.json`，清空后会自动同步。
*   **仅关开关不解封**：在面板中关闭“启用自动阻断”**不会**解封已存在的 IP，必须按上述步骤手动清理。
*   **保留集合结构**：`nft flush set` 只清空集合内的 IP，**不要**用 `nft delete set` 删除整个集合，否则 Responder 下次封禁时需重新创建，可能因规则顺序问题导致短时失效。
