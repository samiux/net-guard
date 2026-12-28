#!/bin/bash
set -u

PASS=0; FAIL=0
ok()   { echo "  ✅ $*"; PASS=$((PASS+1)); }
bad()  { echo "  ❌ $*"; FAIL=$((FAIL+1)); }

echo "=== 1. Services ==="
for u in auditd net-guard net-guard-api; do
  if systemctl is-active --quiet "$u"; then ok "$u active"
  else bad "$u NOT active — run: sudo systemctl restart $u"; fi
done

echo
echo "=== 2. Static files ==="
D=/usr/bin/net-guard/api
for f in index.html app.js app.css; do
  if [ -r "$D/$f" ]; then
    sz=$(stat -c%s "$D/$f")
    ok "$D/$f readable, $sz bytes"
  else
    bad "$D/$f MISSING or not readable — copy files here"
  fi
done

echo
echo "=== 3. API ping (no auth) ==="
if curl -s -m 3 http://127.0.0.1:8443/api/ping | grep -q '"ok": true'; then
  ok "/api/ping responds"
else
  bad "/api/ping does not respond — service down or wrong port"
fi

echo
echo "=== 4. Static serving ==="
CODE=$(curl -s -o /dev/null -w '%{http_code}' -m 3 http://127.0.0.1:8443/)
if [ "$CODE" = "200" ]; then
  ok "/ returns 200"
else
  bad "/ returns HTTP $CODE — files missing or service running old code"
fi

echo
echo "=== 5. Token + authenticated API ==="
if [ -r /run/net-guard/api_token ]; then
  TOKEN=$(cat /run/net-guard/api_token)
  ok "token readable, ${#TOKEN} chars"
  CODE=$(curl -s -o /dev/null -w '%{http_code}' -m 3 \
    -H "Authorization: Bearer $TOKEN" \
    http://127.0.0.1:8443/api/status)
  if [ "$CODE" = "200" ]; then
    ok "/api/status returns 200"
  else
    bad "/api/status returns HTTP $CODE — restart service and re-read token"
  fi
else
  bad "/run/net-guard/api_token not found — service never started"
fi

echo
echo "=== 6. Recent API logs ==="
journalctl -u net-guard-api --no-pager -n 10 --output=cat 2>/dev/null || echo "(no journal access)"

echo
echo "========== SUMMARY: $PASS passed, $FAIL failed =========="
[ "$FAIL" -eq 0 ]
