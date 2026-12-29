T=$(sudo cat /run/net-guard/api_token)

# 1. 面板能保存这个键了
curl -s -X POST -H "Authorization: Bearer $T" \
     -H "Content-Type: application/json" \
     -d '{"kill_pid_on_critical": true}' \
     http://127.0.0.1:8443/api/responder/config | python3 -m json.tool | grep kill
# 期望: "kill_pid_on_critical": true

# 2. 文件真的落地了
sudo cat /etc/net-guard/responder.json | grep kill_pid_on_critical
# 期望: "kill_pid_on_critical": true

# 3. responder 读到了（重启后能看到新策略）
sudo journalctl -u net-guard-responder -n 5 --no-pager | grep -i "Responder 启动"
# 应该看到策略行

# 4. 触发一次 CRITICAL，观察两条日志
bash -c 'exec 3<>/dev/tcp/1.1.1.1/4444; exec 3<&-' 2>/dev/null || true
sleep 4
sudo tail -5 /var/log/net-guard/bans.log
# 期望两行（顺序可能不同）:
#   已封禁 1.1.1.1 (...) 原因=suspicious_port
#   已 SIGKILL 违规进程 pid=... (ip=1.1.1.1)

# 5. 确认进程确实死了
#    （从上面日志里拿 PID）
PID=$(sudo grep "已 SIGKILL" /var/log/net-guard/bans.log | tail -1 | grep -oP 'pid=\K\d+')
ps -p "$PID" 2>/dev/null || echo "✅ 进程已终止"
