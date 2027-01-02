python3 - <<'PY'
import sys
sys.path.insert(0, "/usr/bin/net-guard")
import net_guard_responder as r
import ipaddress

tests = {
    "203.0.113.1": True,    # TEST-NET-3 → bannable
    "198.51.100.1": True,   # TEST-NET-2 → bannable
    "192.0.2.1": True,      # TEST-NET-1 → bannable
    "1.1.1.1": True,        # Cloudflare → bannable
    "8.8.8.8": True,        # Google → bannable
    "192.168.1.1": False,   # RFC 1918 → not bannable
    "10.0.0.1": False,      # RFC 1918 → not bannable
    "127.0.0.1": False,     # loopback → not bannable
    "169.254.1.1": False,   # link-local → not bannable
    "100.64.0.1": False,    # CGN → not bannable
    "224.0.0.1": False,     # multicast → not bannable
}

ok = True
for ip, expect_bannable in tests.items():
    addr = ipaddress.ip_address(ip)
    got_bannable = not r.is_do_not_ban_ip(addr)
    status = "✅" if got_bannable == expect_bannable else "❌"
    print(f"{status} {ip}: bannable={got_bannable} (expected {expect_bannable})")
    if got_bannable != expect_bannable:
        ok = False

sys.exit(0 if ok else 1)
PY
