# Get the most recent CRITICAL alert
ALERT=$(grep '"severity":"CRITICAL"' /var/log/net-guard/alerts.log | tail -1)
echo "=== Last CRITICAL alert ==="
echo "$ALERT" | python3 -m json.tool

# Trace extract_ips_from_alert step by step
echo "$ALERT" | python3 - <<'PY'
import sys, json, ipaddress
obj = json.loads(sys.stdin.read().strip())

checks = []
atype = obj.get("type", "")
sev = obj.get("severity", "")
data = obj.get("data", obj)

checks.append(("severity is CRITICAL", sev == "CRITICAL", f"got: {sev!r}"))
checks.append(("type recognized",
               atype in ("shell_outbound", "suspicious_port", "forward_suspicious_port"),
               f"got: {atype!r}"))

rip = data.get("remote_ip", "")
checks.append(("remote_ip non-empty", bool(rip) and rip != "?", f"got: {rip!r}"))

try:
    addr = ipaddress.ip_address(rip)
    valid_ip = True
except ValueError as e:
    valid_ip = False
    addr = None
checks.append(("remote_ip valid", valid_ip, f"got: {e if not valid_ip else 'ok'}"))

if valid_ip:
    checks.append(("not filtered by do-not-ban logic",
                   not any(addr in ipaddress.ip_network(c, strict=False)
                           for c in [
                               "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
                               "192.168.0.0/16", "169.254.0.0/16",
                               "100.64.0.0/10", "224.0.0.0/4",
                               "240.0.0.0/4", "0.0.0.0/8",
                           ]),
                   f"is_global={addr.is_global} is_private={addr.is_private}"))

print()
for name, passed, detail in checks:
    print(f"  {'✅' if passed else '❌'} {name}: {detail}")

if all(p for _, p, _ in checks):
    print()
    print("  ✅ all checks pass — extract_ips_from_alert WILL return the IP")
    print("     If bans.log still empty → issue is elsewhere (enabled? running? backend?)")
else:
    print()
    print("  ❌ a check failed — this is why the responder returns []")
    print("     Fix the failing check, then restart net-guard-responder")
PY
