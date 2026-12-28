# 1. Is auditd running?
systemctl is-active auditd

# 2. Are the rules loaded?
sudo auditctl -l | grep net_guard
# expect 4 lines: 2 for connect, 2 for execve

# 3. If missing, load them
sudo python3 /opt/net-guard/net_guard.py --setup-audit
sudo systemctl restart auditd

# 4. Confirm auditd's log path
sudo grep ^log_file /etc/audit/auditd.conf

# 5. Watch for events while you trigger one
sudo tail -f /var/log/audit/audit.log &
TAILPID=$!
sleep 1
bash -c 'exec 3<>/dev/tcp/1.1.1.1/80' 2>/dev/null || true
sleep 2
sudo kill $TAILPID
# You should see SYSCALL+SOCKADDR lines with key="net_guard_connect"
