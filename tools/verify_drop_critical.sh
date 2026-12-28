# 1. 手动建立一条到 1.1.1.1:4444 的"长连接"（用 python，持续 30s）
python3 -c "
import socket, time
try:
    s = socket.socket(); s.settimeout(30)
    s.connect(('1.1.1.1', 4444))
    print('connected, sleeping 30s...', flush=True)
    time.sleep(30)
except Exception as e:
    print('connection died:', e, flush=True)
" &
PY=$!

# 2. 记录它连接时的 conntrack 条目
sleep 2
sudo conntrack -L -d 1.1.1.1 2>/dev/null | grep 4444

# 3. 触发 responder（此时 responder 会检测到这条 CRITICAL 并封禁）
#    注意：python3 在 SHELL_COMMS 里，所以 connect() 会被 net_guard.py 捕到
#    如果上面 python 已经触发了 CRITICAL，responder 已经处理过了；否则手动再触发一次

# 4. 3-5 秒后，验证三件事：
echo "--- conntrack (should be empty) ---"
sudo conntrack -L -d 1.1.1.1 2>/dev/null | grep 4444 || echo "✅ 连接跟踪已清空"

echo "--- python process (should exit with 'connection died') ---"
wait $PY 2>/dev/null || true

echo "--- nft output rule ---"
sudo nft list chain $(sudo nft list tables | awk '/inet filter|ip filter/{print $2, $3; exit}') output 2>/dev/null | grep netguard_blocklist
