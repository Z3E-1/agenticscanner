#!/usr/bin/env python3
"""
Deep CORS Verification — Tripadvisor
Verify the CORS misconfiguration and identify exploitable endpoints.
"""
import paramiko, json

KALI = "192.168.1.77"

def ssh_cmd(cmd, timeout=30):
    try:
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(KALI, 22, "kali", "kali", timeout=10)
        stdin, stdout, stderr = c.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode(errors='replace').strip()
        c.close()
        return out
    except Exception as e:
        return f"[ERROR] {e}"

print("=" * 70)
print("  CORS VULNERABILITY DEEP VERIFICATION — www.tripadvisor.com")
print("=" * 70)

# 1. Confirm reflected origin with credentials
print("\n[1] Confirm CORS reflection with evil.com + credentials")
r = ssh_cmd(
    "curl -sk -D- -o /dev/null -H 'Origin: https://evil.com' "
    "'https://www.tripadvisor.com/' 2>/dev/null | grep -i 'access-control\\|set-cookie'",
    timeout=20
)
print(f"    {r}")

# 2. Test with different HTTP methods
print("\n[2] Test CORS on POST/PUT/DELETE/OPTIONS")
for method in ["POST", "PUT", "DELETE", "OPTIONS", "PATCH"]:
    r = ssh_cmd(
        f"curl -sk -X {method} -D- -o /dev/null "
        f"-H 'Origin: https://evil.com' "
        f"-H 'Access-Control-Request-Method: {method}' "
        f"'https://www.tripadvisor.com/' 2>/dev/null | "
        f"grep -i 'access-control' | head -5",
        timeout=15
    )
    if r:
        print(f"    {method}: {r[:200]}")

# 3. Test CORS on sensitive API endpoints that might leak user data
print("\n[3] Test CORS on sensitive endpoints for authenticated data leakage")
sensitive_endpoints = [
    "/data/1.0/location/60745",
    "/Profile",
    "/MemberOverlay",
    "/Settings",
    "/MemberProfile",
    "/data/1.0/session",
    "/data/1.0/user/me",
    "/Trips",
    "/ajax/SavedItems",
    "/ajax/Notifications",
    "/ajax/UserReviews",
    "/api/internal/1.0/session",
    "/api/internal/1.0/user",
]

for ep in sensitive_endpoints:
    r = ssh_cmd(
        f"curl -sk -D- -o /dev/null "
        f"-H 'Origin: https://evil.com' "
        f"'https://www.tripadvisor.com{ep}' 2>/dev/null | "
        f"grep -i 'access-control\\|x-set-cookie\\|set-cookie' | head -5",
        timeout=15
    )
    if r and "access-control" in r.lower():
        # Also get the response code and body size
        r2 = ssh_cmd(
            f"curl -sk -o /dev/null -w '%{{http_code}} %{{size_download}}' "
            f"-H 'Origin: https://evil.com' "
            f"'https://www.tripadvisor.com{ep}' 2>/dev/null",
            timeout=15
        )
        print(f"    {ep}: CORS present! Status/Size: {r2}")
        print(f"      Headers: {r[:200]}")
    else:
        r2 = ssh_cmd(
            f"curl -sk -o /dev/null -w '%{{http_code}}' "
            f"'https://www.tripadvisor.com{ep}' 2>/dev/null",
            timeout=15
        )
        print(f"    {ep}: No CORS ({r2})")

# 4. Test on Tripadvisor subdomains
print("\n[4] CORS on Tripadvisor subdomains")
subdomains = [
    "service.platform.tripadvisor.com",
    "gwapi.tripadvisor.com",
    "api.content.tripadvisor.com",
    "static.tacdn.com",
]
for sd in subdomains:
    r = ssh_cmd(
        f"curl -sk -D- -o /dev/null "
        f"-H 'Origin: https://evil.com' "
        f"'https://{sd}/' 2>/dev/null | "
        f"grep -i 'access-control' | head -5",
        timeout=15
    )
    if r and "access-control" in r.lower():
        print(f"    {sd}: {r[:200]}")

# 5. Verify what x-set-cookie header exposes
print("\n[5] Deep inspection of x-set-cookie header")
r = ssh_cmd(
    "curl -sk -D- "
    "-H 'Origin: https://evil.com' "
    "'https://www.tripadvisor.com/' 2>/dev/null | "
    "grep -i 'x-set-cookie\\|set-cookie' | head -10",
    timeout=20
)
print(f"    {r}")

# 6. Test if CORS allows reading full HTML (which may contain CSRF tokens, user data)
print("\n[6] Test response body accessibility via CORS")
r = ssh_cmd(
    "curl -sk "
    "-H 'Origin: https://evil.com' "
    "'https://www.tripadvisor.com/' 2>/dev/null | "
    "grep -oiE '(csrf|token|user[_-]?id|session|nonce|email|phone|name)[\"\\x27]?\\s*[:=]\\s*[\"\\x27][^\"\\x27]{3,50}' | head -20",
    timeout=20
)
print(f"    Tokens/user data in response:\n    {r}")

# 7. Verify auth.sky.it CORS — check if it truly uses wildcard or reflects
print("\n[7] auth.sky.it CORS — wildcard vs reflection check")
r = ssh_cmd(
    "curl -sk -D- -o /dev/null "
    "-H 'Origin: https://evil.com' "
    "'https://auth.sky.it/' 2>/dev/null | "
    "grep -i 'access-control' | head -5",
    timeout=15
)
print(f"    With evil.com: {r}")

r = ssh_cmd(
    "curl -sk -D- -o /dev/null "
    "-H 'Origin: https://sky.it' "
    "'https://auth.sky.it/' 2>/dev/null | "
    "grep -i 'access-control' | head -5",
    timeout=15
)
print(f"    With sky.it: {r}")

# Check if credentials are allowed with wildcard
r = ssh_cmd(
    "curl -sk -D- -o /dev/null "
    "-H 'Origin: https://evil.com' "
    "'https://auth.sky.it/' 2>/dev/null | "
    "grep -i 'access-control-allow-credentials' | head -3",
    timeout=15
)
if r:
    print(f"    Credentials header: {r}")
else:
    print(f"    No credentials header (wildcard * without credentials = lower severity)")

# 8. Test auth.sky.it open redirect post-auth behavior
print("\n[8] auth.sky.it open redirect — deep verification")
# Check if the login page JS uses the returnUrl parameter
r = ssh_cmd(
    "curl -sk 'https://auth.sky.it/login/?returnUrl=https://evil.com' 2>/dev/null | "
    "grep -oiE 'returnUrl|redirect|next|location\\.href|window\\.location' | sort -u | head -10",
    timeout=15
)
print(f"    JS references on login page: {r}")

# Check if page contains the evil URL in any form
r = ssh_cmd(
    "curl -sk 'https://auth.sky.it/login/?returnUrl=https://evil.com' 2>/dev/null | "
    "grep -i 'evil.com' | head -5",
    timeout=15
)
if r:
    print(f"    evil.com reflected in page: {r[:200]}")
else:
    print(f"    evil.com NOT reflected in page body")

# 9. Check nuclei results one more time
print("\n[9] Final Nuclei check")
r = ssh_cmd("wc -l /tmp/nuclei_results.txt 2>/dev/null; echo '---'; cat /tmp/nuclei_results.txt 2>/dev/null | head -50", timeout=15)
print(f"    {r}")

# 10. Check the tripadvisor CORS specifically for the landing page cookies
print("\n[10] Tripadvisor session cookie analysis")
r = ssh_cmd(
    "curl -sk -c- "
    "-H 'Origin: https://evil.com' "
    "'https://www.tripadvisor.com/' 2>/dev/null | head -20",
    timeout=20
)
print(f"    Cookies set:\n    {r}")

print("\n" + "=" * 70)
print("  VERIFICATION COMPLETE")
print("=" * 70)
