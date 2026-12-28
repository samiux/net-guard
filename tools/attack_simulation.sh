# ==== simulate a webshell calling home ====
# 1. Fake the "C2" — just a listener
python3 -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',4444)); s.listen(1); time.sleep(30)" &
C2=$!; sleep 1

# 2. Open the dashboard in a browser. Wait until it shows "connected".

# 3. Trigger (this is the only step an attacker does; the rest happens automatically)
bash -c 'exec 3<>/dev/tcp/127.0.0.1/4444; exec 3<&-' 2>/dev/null || true

# 4. Within ~3 s, the browser should show:
#    - red pulsing banner
#    - CRITICAL stat card = 1
#    - alert row in the list with the bash process details

# 5. Check the audit trail
sudo tail -5 /var/log/net-guard/alerts.log
sudo tail -5 /var/log/net-guard/api_actions.log   # should have no entries — this is automated detection, not manual action

kill $C2 2>/dev/null
