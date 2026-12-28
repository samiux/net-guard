# 1. Enable responder in UI, set ban_seconds=300 for a quick test, backend=nftables
# 2. Trigger the same IP twice in a row:
python3 -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',4444)); s.listen(1); time.sleep(30)" &
L=$!; sleep 1

# First trigger
bash -c 'exec 3<>/dev/tcp/1.1.1.1/4444; exec 3<&-' 2>/dev/null || true
sleep 3
# Second trigger (should extend, not fail)
bash -c 'exec 3<>/dev/tcp/1.1.1.1/4444; exec 3<&-' 2>/dev/null || true
sleep 3

# Check ban log — should show both lines
sudo tail -5 /var/log/net-guard/bans.log
# expect:
#   封禁 1.1.1.1 (300s, ...)
#   延长封禁 1.1.1.1 (+300s, 第 1 次延长, ...)

# Check firewall — element present
sudo nft list set inet filter netguard_blocklist 2>/dev/null | grep 1.1.1.1
# or: sudo ipset list netguard_block | grep 1.1.1.1

# Check state file — extension_count should be >= 1
sudo cat /var/lib/net-guard/responder_state.json | grep -A6 1.1.1.1
# expect: "extension_count": 1 or higher

kill $L 2>/dev/null
