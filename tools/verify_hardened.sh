# Verify hardening in one shot
sudo bash -c '
T=$(cat /run/net-guard/api_token)
echo "--- ping (no auth) ---";  curl -s -m 3 http://127.0.0.1:8443/api/ping; echo
echo "--- status (auth) ---";   curl -s -o /dev/null -w "HTTP=%{http_code}\n" -H "Authorization: Bearer $T" http://127.0.0.1:8443/api/status
echo "--- wrong host (should be 403) ---"
curl -s -o /dev/null -w "HTTP=%{http_code}\n" -H "Host: attacker.example" -H "Authorization: Bearer $T" http://127.0.0.1:8443/api/status
echo "--- wrong content-type (should be 415) ---"
curl -s -o /dev/null -w "HTTP=%{http_code}\n" -X POST -H "Authorization: Bearer $T" \
    -H "Content-Type: text/plain" -d "{}" http://127.0.0.1:8443/api/action/stop
echo "--- huge auth header (should be 401) ---"
curl -s -o /dev/null -w "HTTP=%{http_code}\n" -H "Authorization: $(python3 -c "print(\"Bearer \" + \"x\"*500)")" \
    http://127.0.0.1:8443/api/status
echo "--- security headers ---"
curl -sI http://127.0.0.1:8443/ | grep -Ei "content-security|x-frame|x-content|referrer|cross-origin|server:"
'
