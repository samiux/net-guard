# 1. Trigger a fresh CRITICAL
bash -c 'exec 3<>/dev/tcp/203.0.113.1/4444; exec 3<&-' 2>/dev/null || true

# 2. Wait for processing (2s poll)
sleep 3

# 3. Watch bans.log
sudo tail -3 /var/log/net-guard/bans.log
# Expected:
# [2027-01-02 ...] 封禁 203.0.113.1 (3600s, backend=nftables) 原因=shell_outbound

# 4. Verify in nftables (adjust table family: ip or inet)
sudo nft list set ip filter netguard_blocklist 2>/dev/null | grep 203.0.113.1
# or
sudo nft list set inet filter netguard_blocklist 2>/dev/null | grep 203.0.113.1

# 5. Check conntrack entries were cleaned
sudo conntrack -L -d 203.0.113.1 2>/dev/null || echo "no conntrack entries (expected)"
