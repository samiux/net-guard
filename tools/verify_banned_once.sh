# 1. 确认 responder 在跑
systemctl is-active net-guard-responder

# 2. 界面里启用自动阻断，ban_seconds=300（便于观察）
# 3. 触发一条 CRITICAL
bash -c 'exec 3<>/dev/tcp/1.1.1.1/4444; exec 3<&-' 2>/dev/null || true

# 4. 3 秒内看日志
sudo tail -3 /var/log/net-guard/bans.log
# 期望: "[...] 封禁 1.1.1.1 (300s, backend=nftables) 原因=suspicious_port"

# 5. 立即验证防火墙已生效
sudo nft list set ip filter netguard_blocklist | grep 1.1.1.1
# 期望: 一行含 1.1.1.1

# 6. 再触发一次（应看到"延长"而不是"失败"）
bash -c 'exec 3<>/dev/tcp/1.1.1.1/4444; exec 3<&-' 2>/dev/null || true
sleep 3
sudo tail -2 /var/log/net-guard/bans.log
# 期望: "[...] 延长封禁 1.1.1.1 (+300s, 第 1 次延长, ...)"
