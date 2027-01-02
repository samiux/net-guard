#!/usr/bin/bash

echo "Restarting net-guard services ...."
sudo systemctl daemon-reload

sudo systemctl stop net-guard.service
sudo systemctl stop net-guard-api.service
sudo systemctl stop net-guard-responder.service

sudo systemctl restart net-guard.service
sudo systemctl restart net-guard-api.service
sudo systemctl restart net-guard-responder.service

sleep 5
echo "API TOKEN: http://127.0.0.1:8443"
sudo cat /run/net-guard/api_token
echo ""
