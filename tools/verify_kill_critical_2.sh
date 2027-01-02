python3 -c 'import socket; s=socket.socket(); s.settimeout(1); s.connect_ex(("203.0.113.99", 4444))'
sleep 3

# 4. Check alerts.log
sudo tail -10 /var/log/net-guard/alerts.log
echo ""
sudo tail -10 /var/log/net-guard/bans.log
echo ""
sudo cat /var/lib/net-guard/responder_state.json

