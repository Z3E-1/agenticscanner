#!/usr/bin/env python3
"""Quick parallel recon while main scans are running."""
import paramiko

def ssh(cmd, timeout=60):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect('192.168.1.77', 22, 'kali', 'kali', timeout=10)
    _, o, e = c.exec_command(cmd, timeout=timeout)
    out = o.read().decode(errors='replace')
    err = e.read().decode(errors='replace')
    c.close()
    return out + err

print("=== SKY ITALY QUICK RECON ===\n")

# WAF detection
print("[*] WAF Detection: www.sky.it")
r = ssh("wafw00f https://www.sky.it 2>/dev/null")
print(r[:400])

# Quick httpx on key sky.it domains
print("\n[*] Quick httpx on key sky.it domains...")
domains = "www.sky.it\\nlogin.sky.it\\napi.sky.it\\nmy.sky.it\\nskygo.sky.it\\nstore.sky.it\\nauth.sky.it\\nsso.sky.it\\naccounts.sky.it\\ndev.sky.it\\nstaging.sky.it\\ngraphql.sky.it"
r = ssh(f"echo -e '{domains}' | httpx -silent -status-code -title -H 'X-Bug-Bounty:agenticscanner' -timeout 10 2>/dev/null")
print(r[:600])

# Security headers
print("\n[*] Security headers: www.sky.it")
r = ssh("curl -sI -H 'X-Bug-Bounty:agenticscanner' https://www.sky.it 2>/dev/null | head -25")
print(r[:500])

print("\n\n=== TRIPADVISOR QUICK RECON ===\n")

# WAF detection
print("[*] WAF Detection: www.tripadvisor.com")
r = ssh("wafw00f https://www.tripadvisor.com 2>/dev/null")
print(r[:400])

# Check API doc endpoint
print("\n[*] Tripadvisor API doc with key...")
r = ssh("curl -s -H 'User-Agent: bugcrowd-agenticscanner' 'http://api.tripadvisor.com/api/partner/2.0/doc?key=adf6d1b8-0aca-4b0c-a492-50530aadd7aa' 2>/dev/null | head -30")
print(r[:600])

# tamg.cloud subdomain enum
print("\n[*] subfinder -d tamg.cloud...")
r = ssh("subfinder -d tamg.cloud -silent -timeout 60 2>/dev/null | sort -u | head -40", timeout=90)
print(r[:1000])

# tripadvisor.com subdomain enum
print("\n[*] subfinder -d tripadvisor.com (top 40)...")
r = ssh("subfinder -d tripadvisor.com -silent -timeout 60 2>/dev/null | sort -u | head -40", timeout=90)
print(r[:1000])

# Quick GraphQL check on tripadvisor
print("\n[*] GraphQL discovery on tripadvisor.com...")
for path in ['/graphql', '/gql', '/api/graphql', '/v1/graphql']:
    url = f"https://www.tripadvisor.com{path}"
    r = ssh(f"curl -s -o /dev/null -w '%{{http_code}}' -H 'User-Agent: bugcrowd-agenticscanner' -H 'Content-Type: application/json' -d '{{\"query\":\"{{__typename}}\"}}' '{url}' 2>/dev/null")
    code = r.strip()
    if code and code not in ['000', '404']:
        body = ssh(f"curl -s -H 'User-Agent: bugcrowd-agenticscanner' -H 'Content-Type: application/json' -d '{{\"query\":\"{{__typename}}\"}}' '{url}' 2>/dev/null | head -5")
        print(f"    {url} -> {code}: {body[:200]}")

# Quick check on payment endpoints
print("\n[*] Tier1 payment endpoint check...")
for host in ['partnerapi.tapayments.com', 'walletproxy.tapayments.com']:
    for scheme in ['https', 'http']:
        url = f"{scheme}://{host}"
        r = ssh(f"curl -s -o /dev/null -w '%{{http_code}}' -H 'User-Agent: bugcrowd-agenticscanner' --connect-timeout 10 '{url}' 2>/dev/null")
        code = r.strip()
        if code and code != '000':
            print(f"    {url} -> {code}")

print("\n[*] Done with quick recon!")
