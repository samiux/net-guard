# 1. Directories + user
which auditd || sudo apt install auditd -y
which conntrack || sudo apt install conntrack -y

sudo useradd --system --no-create-home --shell /usr/sbin/nologin netguard 2>/dev/null || true
sudo mkdir -p /usr/bin/net-guard/api /etc/net-guard /var/log/net-guard
sudo chmod 750 /etc/net-guard
sudo chown root:netguard /etc/net-guard /var/log/net-guard
sudo chmod 2770 /var/log/net-guard

sudo touch /var/log/net-guard/alerts.log
sudo touch /var/log/net-guard/api_actions.log
sudo chown netguard:netguard /var/log/net-guard/alerts.log
sudo chown root:netguard /var/log/net-guard/api_actions.log
sudo chmod 640 /var/log/net-guard/alerts.log
sudo chmod 640 /var/log/net-guard/api_actions.log

sudo touch /var/log/net-guard/learn.log
sudo chown root:netguard /var/log/net-guard/learn.log
sudo chmod 640 /var/log/net-guard/learn.log

# 2. Put files in place (copy from above)
sudo cp net_guard_api.py /usr/bin/net-guard/api/net_guard_api.py
sudo cp index.html /usr/bin/net-guard/api/index.html
sudo cp app.js /usr/bin/net-guard/api/app.js
sudo cp app.css /usr/bin/net-guard/api/app.css
sudo cp net_guard.py /usr/bin/net-guard/net_guard.py
sudo cp net-guard-api.service /etc/systemd/system/net-guard-api.service
sudo cp net-guard.service /etc/systemd/system/net-guard.service

sudo cp net_guard_responder.py /usr/bin/net-guard/
sudo chmod 755 /usr/bin/net-guard/net_guard_responder.py
sudo chown root:root /usr/bin/net-guard/net_guard_responder.py /usr/bin/net-guard/api/net_guard_api.py /usr/bin/net-guard/api/app.js

sudo mkdir -p /var/lib/net-guard
sudo chown root:root /var/lib/net-guard
sudo chmod 700 /var/lib/net-guard

sudo cp net-guard /etc/logrotate.d/

sudo cp net-guard-responder.service /etc/systemd/system/

# 3. Permissions
sudo chmod 755 /usr/bin/net-guard /usr/bin/net-guard/api
sudo chmod 644 /usr/bin/net-guard/api/*.html /usr/bin/net-guard/api/*.js /usr/bin/net-guard/api/*.css
sudo chmod 755 /usr/bin/net-guard/api/net_guard_api.py /usr/bin/net-guard/net_guard.py
sudo chown root:root /usr/bin/net-guard/api/*

# 4. audit rules + initial baseline (first-time only)
sudo rm /etc/net-guard/learned_baseline.json
sudo touch /etc/net-guard/learned_baseline.json
echo "{}" | sudo tee -a /etc/net-guard/learned_baseline.json
sudo chown netguard:netguard /etc/net-guard/learned_baseline.json

sudo rm /var/lib/net-guard/responder_state.json
sudo touch /var/lib/net-guard/responder_state.json
echo "{}" | sudo tee -a /var/lib/net-guard/responder_state.json
sudo chown root:root /var/lib/net-guard/responder_state.json

sudo python3 /usr/bin/net-guard/net_guard.py --setup-audit
#sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 1800
sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 60

# 5. Start services
sudo systemctl daemon-reload
sudo systemctl enable --now auditd
sudo systemctl enable --now net-guard.service
sudo systemctl enable --now net-guard-api.service
sudo systemctl enable --now net-guard-responder.service

sudo systemctl restart net-guard.service
sudo systemctl restart net-guard-api.service

# 6. Get the token and open the dashboard
sleep 5

echo "API TOKEN: "
sudo cat /run/net-guard/api_token
echo ""
echo "→ copy the value; open http://127.0.0.1:8443/ and paste it"
echo ""
echo "Remote : ssh -L 8443:127.0.0.1:8443 user@server"
echo "then, http://127.0.0.1:8443"
echo "" 
