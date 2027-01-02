#!/bin/bash
#set -euo pipefail

# Parse flags
FORCE_RESET=0
for arg in "$@"; do
  case "$arg" in
    --force-reset) FORCE_RESET=1 ;;
    *) ;;
  esac
done

# 0. Initial
sudo systemctl daemon-reload
sudo systemctl stop net-guard.service
sudo systemctl stop net-guard-api.serivce
sudo systemctl stop net-guard-responder.service

sudo systemctl disable net-guard.service
sudo systemctl disable net-guard-api.serivce
sudo systemctl disable net-guard-responder.service

sudo rm -f /etc/net-guard/.responder.json.tmp /etc/net-guard/.learned_baseline.json.tmp

# 1. Directories + user
which auditd || sudo apt install auditd -y
which conntrack || sudo apt install conntrack -y

sudo useradd --system --no-create-home --shell /usr/sbin/nologin netguard 2>/dev/null || true
sudo mkdir -p /usr/bin/net-guard/api /etc/net-guard /var/log/net-guard
sudo chmod 770 /etc/net-guard
sudo chown root:netguard /etc/net-guard

# Directory: root:netguard 2770 → netguard can create/delete files
sudo chown root:netguard /var/log/net-guard
sudo chmod 2770 /var/log/net-guard

# Files the netguard user must write:
for f in alerts.log bans.log api_actions.log learn.log; do
    sudo touch /var/log/net-guard/$f
    sudo chown netguard:netguard /var/log/net-guard/$f
    sudo chmod 640 /var/log/net-guard/$f
done

# 2. Put files in place
sudo cp net_guard_api.py /usr/bin/net-guard/api/net_guard_api.py
sudo cp index.html /usr/bin/net-guard/api/index.html
sudo cp app.js /usr/bin/net-guard/api/app.js
sudo cp app.css /usr/bin/net-guard/api/app.css
sudo cp net_guard.py /usr/bin/net-guard/net_guard.py
sudo cp net-guard-api.service /etc/systemd/system/net-guard-api.service
sudo cp net-guard.service /etc/systemd/system/net-guard.service
sudo cp net-guard-responder.service /etc/systemd/system/

sudo cp net_guard_responder.py /usr/bin/net-guard/
sudo chmod 755 /usr/bin/net-guard/net_guard_responder.py
sudo chown root:root /usr/bin/net-guard/net_guard_responder.py \
                    /usr/bin/net-guard/api/net_guard_api.py \
                    /usr/bin/net-guard/api/app.js

sudo mkdir -p /var/lib/net-guard
sudo chown netguard:netguard /var/lib/net-guard
sudo chmod 700 /var/lib/net-guard

sudo cp net-guard /etc/logrotate.d/

# 3. Permissions
sudo chmod 755 /usr/bin/net-guard /usr/bin/net-guard/api
sudo chmod 644 /usr/bin/net-guard/api/*.html /usr/bin/net-guard/api/*.js /usr/bin/net-guard/api/*.css
sudo chmod 755 /usr/bin/net-guard/api/net_guard_api.py /usr/bin/net-guard/net_guard.py
sudo chown root:root /usr/bin/net-guard/api/*

# 4. audit rules + initial baseline
if [ "$FORCE_RESET" = "1" ]; then
  echo "→ --force-reset: wiping learned_baseline.json and responder_state.json"
  sudo rm -f /etc/net-guard/learned_baseline.json
  sudo rm -f /var/lib/net-guard/responder_state.json
fi

# Create the baseline only if missing (never clobber existing data)
if [ ! -f /etc/net-guard/baseline.json ]; then
  echo "{}" | sudo tee /etc/net-guard/baseline.json > /dev/null
fi
sudo chown root:netguard /etc/net-guard/baseline.json

# Create the learned baseline only if missing (never clobber existing data)
if [ ! -f /etc/net-guard/learned_baseline.json ]; then
  echo "{}" | sudo tee /etc/net-guard/learned_baseline.json > /dev/null
fi
sudo chown netguard:netguard /etc/net-guard/learned_baseline.json

# Create the responder state only if missing
if [ ! -f /var/lib/net-guard/responder_state.json ]; then
  echo "{}" | sudo tee /var/lib/net-guard/responder_state.json > /dev/null
fi
sudo chown netguard:netguard /var/lib/net-guard/responder_state.json
sudo chmod 640 /var/lib/net-guard/responder_state.json

sudo cp 50-net-guard.rules /etc/polkit-1/rules.d/50-net-guard.rules
sudo chmod 644 /etc/polkit-1/rules.d/50-net-guard.rules

sudo python3 /usr/bin/net-guard/net_guard.py --setup-audit
# Initial learn pass (only if the learned baseline is empty, so re-runs
# don't wipe previously-learned data)
if [ "$(sudo cat /etc/net-guard/learned_baseline.json)" = "{}" ]; then
  sudo -u netguard python3 /usr/bin/net-guard/net_guard.py --learn --duration 60
fi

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

if [ -f /run/net-guard/api_token ]; then
  echo "API TOKEN:"
  sudo cat /run/net-guard/api_token
  echo ""
else
  echo "WARNING: /run/net-guard/api_token not found."
  echo "         Check: sudo systemctl status net-guard-api"
  echo "         Then:  sudo journalctl -u net-guard-api -n 50"
fi

echo ""
echo "→ copy the value; open http://127.0.0.1:8443/ and paste it"
echo ""
echo "Remote : ssh -L 8443:127.0.0.1:8443 user@server"
echo "then,   http://127.0.0.1:8443"
echo ""
