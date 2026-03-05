#!/usr/bin/env python3
"""Targeted deep testing on high-value findings from quick recon."""
import paramiko
import json
import time

def ssh(cmd, timeout=60):
    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect('192.168.1.77', 22, 'kali', 'kali', timeout=10)
    _, o, e = c.exec_command(cmd, timeout=timeout)
    out = o.read().decode(errors='replace')
    err = e.read().decode(errors='replace')
    c.close()
    return out + err

UA = "Mozilla/5.0 (bugcrowd-agenticscanner/1.0; +security-research)"
findings = []

def log_finding(severity, ftype, url, evidence, tier=""):
    f = {"severity": severity, "type": ftype, "url": url, "evidence": evidence[:500], "tier": tier}
    findings.append(f)
    print(f"  [{'!!' if severity in ('critical','high') else '!'}] [{severity.upper()}] {ftype}: {url}")

# ═══════════════════════════════════════════════════════════
# PART 1: TAMG.CLOUD PAYMENT INFRASTRUCTURE (Tier 1 — $5000)
# ═══════════════════════════════════════════════════════════

print("\n" + "="*60)
print("  TAMG.CLOUD PAYMENT INFRASTRUCTURE DEEP TESTING")
print("="*60)

# Get more tamg.cloud subs focused on payments
print("\n[*] Enumerating payment-related tamg.cloud subdomains...")
payment_subs = ssh(
    "subfinder -d tamg.cloud -silent -timeout 60 2>/dev/null | grep -i 'payment' | sort -u",
    timeout=90
)
print(f"  Payment subdomains found:\n{payment_subs[:1000]}")

# Check alive payment endpoints
payment_hosts = [s.strip() for s in payment_subs.strip().split('\n') if s.strip()]
print(f"\n[*] Checking {len(payment_hosts)} payment hosts alive...")
for host in payment_hosts[:30]:
    for scheme in ['https', 'http']:
        url = f"{scheme}://{host}"
        r = ssh(
            f"curl -s -o /dev/null -w '%{{http_code}}' -H 'User-Agent: {UA}' "
            f"--connect-timeout 8 '{url}' 2>/dev/null",
            timeout=15
        )
        code = r.strip()
        if code and code not in ('000', ''):
            print(f"    {url} -> {code}")
            if code in ('200', '201'):
                # Get body
                body = ssh(f"curl -s -H 'User-Agent: {UA}' '{url}' 2>/dev/null | head -30", timeout=15)
                print(f"      Body: {body[:200]}")
                
                # Check for exposed endpoints
                for path in ['/health', '/status', '/metrics', '/env', '/actuator', '/actuator/env',
                             '/swagger', '/swagger-ui.html', '/api-docs', '/debug', '/.env',
                             '/admin', '/internal', '/api', '/graphql']:
                    ep = f"{url}{path}"
                    r2 = ssh(f"curl -s -o /dev/null -w '%{{http_code}}' -H 'User-Agent: {UA}' '{ep}' 2>/dev/null", timeout=10)
                    c2 = r2.strip()
                    if c2 in ('200', '201'):
                        body2 = ssh(f"curl -s -H 'User-Agent: {UA}' '{ep}' 2>/dev/null | head -20", timeout=10)
                        if any(kw in body2.lower() for kw in ['swagger', 'openapi', 'actuator', 'spring', 
                               'password', 'secret', 'token', 'database', 'redis', 'jdbc']):
                            log_finding('high', 'info_disclosure', ep, body2, 'Tier1')
                        elif len(body2.strip()) > 20:
                            log_finding('medium', 'exposed_endpoint', ep, body2, 'Tier1')

# ═══════════════════════════════════════════════════════════
# PART 2: DEV/STAGING/INTERNAL TRIPADVISOR ENDPOINTS (Tier 2-3)
# ═══════════════════════════════════════════════════════════

print("\n" + "="*60)
print("  TRIPADVISOR DEV/STAGING ENDPOINT TESTING")
print("="*60)

interesting_ta = [
    'backup-api.tripadvisor.com',
    'api-test.tripadvisor.com',
    'api.content.tripadvisor.com',
    'api.ext.tripadvisor.com',
    'b2b.tripadvisor.com',
    'affiliates.tripadvisor.com',
    'activate.stg.tripadvisor.com',
    'beta.subs.tripadvisor.com',
    'api.b.tripadvisor.com',
    'api.w.tripadvisor.com',
]

for host in interesting_ta:
    print(f"\n[*] Testing: {host}")
    for scheme in ['https', 'http']:
        url = f"{scheme}://{host}"
        r = ssh(
            f"curl -s -o /dev/null -w '%{{http_code}}' -H 'User-Agent: {UA}' "
            f"--connect-timeout 8 '{url}' 2>/dev/null",
            timeout=15
        )
        code = r.strip()
        if code and code not in ('000', ''):
            print(f"    {url} -> {code}")
            if code in ('200', '201', '301', '302'):
                headers = ssh(f"curl -sI -H 'User-Agent: {UA}' '{url}' 2>/dev/null | head -20", timeout=15)
                print(f"    Headers: {headers[:300]}")
            
            # Test common paths
            for path in ['/api', '/v1', '/v2', '/graphql', '/health', '/status',
                         '/swagger', '/swagger-ui.html', '/api-docs', '/debug',
                         '/.env', '/.git/config', '/robots.txt', '/sitemap.xml',
                         '/admin', '/console', '/internal']:
                ep = f"{url}{path}"
                r2 = ssh(f"curl -s -o /dev/null -w '%{{http_code}}' -H 'User-Agent: {UA}' '{ep}' 2>/dev/null", timeout=10)
                c2 = r2.strip()
                if c2 in ('200', '201'):
                    body = ssh(f"curl -s -H 'User-Agent: {UA}' '{ep}' 2>/dev/null | head -20", timeout=10)
                    if '.git' in path and ('[core]' in body or 'repositoryformatversion' in body):
                        log_finding('critical', 'git_exposure', ep, body, 'Tier3')
                    elif '.env' in path and ('=' in body and any(kw in body.lower() for kw in ['key', 'secret', 'password', 'token'])):
                        log_finding('critical', 'env_exposure', ep, body, 'Tier3')
                    elif 'swagger' in path or 'api-docs' in path:
                        log_finding('medium', 'api_docs_exposed', ep, body[:300], 'Tier3')

# ═══════════════════════════════════════════════════════════
# PART 3: SKY ITALY AUTH & SSO TESTING
# ═══════════════════════════════════════════════════════════

print("\n" + "="*60)
print("  SKY ITALY AUTH/SSO DEEP TESTING")
print("="*60)

print("\n[*] auth.sky.it deep scan...")
# Check auth mechanism
auth_headers = ssh("curl -sI -H 'X-Bug-Bounty:agenticscanner' https://auth.sky.it 2>/dev/null")
print(f"  Headers:\n{auth_headers[:500]}")

# Common auth paths
auth_paths = [
    '/login', '/register', '/forgot-password', '/reset-password',
    '/oauth', '/oauth/authorize', '/oauth/token', '/oauth/callback',
    '/.well-known/openid-configuration', '/.well-known/jwks.json',
    '/api/auth', '/api/user', '/api/session', '/api/token',
    '/saml', '/sso', '/oidc', '/connect/token',
    '/graphql', '/api/graphql',
    '/.env', '/.git/config', '/debug', '/health',
    '/admin', '/console', '/actuator',
]

for path in auth_paths:
    url = f"https://auth.sky.it{path}"
    r = ssh(
        f"curl -s -o /dev/null -w '%{{http_code}}' -H 'X-Bug-Bounty:agenticscanner' "
        f"'{url}' 2>/dev/null",
        timeout=10
    )
    code = r.strip()
    if code and code in ('200', '201', '301', '302', '401', '405'):
        body = ssh(f"curl -s -H 'X-Bug-Bounty:agenticscanner' '{url}' 2>/dev/null | head -15", timeout=10)
        print(f"    {path} -> {code}")
        if any(kw in body.lower() for kw in ['jwks', 'openid', 'issuer', 'authorization_endpoint']):
            log_finding('medium', 'oidc_config_exposed', url, body, 'Sky')
        if '.git' in path and '[core]' in body:
            log_finding('critical', 'git_exposure', url, body, 'Sky')
        if '.env' in path and '=' in body:
            log_finding('critical', 'env_exposure', url, body, 'Sky')

# skygo.sky.it testing
print("\n[*] skygo.sky.it deep scan...")
skygo_paths = [
    '/api', '/api/v1', '/graphql', '/gql', '/health', '/status',
    '/.well-known/openid-configuration', '/oauth/token',
    '/webapp', '/config', '/version', '/debug',
]
for path in skygo_paths:
    url = f"https://skygo.sky.it{path}"
    r = ssh(
        f"curl -s -o /dev/null -w '%{{http_code}}' -H 'X-Bug-Bounty:agenticscanner' "
        f"'{url}' 2>/dev/null",
        timeout=10
    )
    code = r.strip()
    if code and code in ('200', '201', '301', '302', '401', '405'):
        body = ssh(f"curl -s -H 'X-Bug-Bounty:agenticscanner' '{url}' 2>/dev/null | head -10", timeout=10)
        print(f"    {path} -> {code}: {body[:150]}")

# ═══════════════════════════════════════════════════════════
# PART 4: TAMG.CLOUD ANALYTICS & REDIS ENDPOINTS
# ═══════════════════════════════════════════════════════════

print("\n" + "="*60)
print("  TAMG.CLOUD ANALYTICS/REDIS/DEV TESTING")
print("="*60)

# Get analytics and other interesting tamg.cloud subs
print("\n[*] Enumerating analytics/dev tamg.cloud subdomains...")
analytics_subs = ssh(
    "subfinder -d tamg.cloud -silent -timeout 60 2>/dev/null | grep -iE 'analytics|redis|dev|admin|internal|debug|staging|dashboard|grafana|kibana|elastic|jenkins|ci|cd' | sort -u | head -40",
    timeout=90
)
print(f"  Found:\n{analytics_subs[:800]}")

for host in [h.strip() for h in analytics_subs.strip().split('\n') if h.strip()][:25]:
    url = f"https://{host}"
    r = ssh(
        f"curl -s -o /dev/null -w '%{{http_code}}' -H 'User-Agent: {UA}' "
        f"--connect-timeout 8 '{url}' 2>/dev/null",
        timeout=12
    )
    code = r.strip()
    if code and code in ('200', '201', '301', '302', '401', '403'):
        body = ssh(f"curl -s -H 'User-Agent: {UA}' '{url}' 2>/dev/null | head -15", timeout=10)
        print(f"    {host} -> {code}: {body[:150]}")
        if any(kw in body.lower() for kw in ['grafana', 'kibana', 'elastic', 'jenkins', 'dashboard',
               'redis', 'admin', 'login', 'password', 'username']):
            sev = 'high' if any(kw in body.lower() for kw in ['password', 'redis', 'elastic', 'jenkins']) else 'medium'
            log_finding(sev, 'exposed_service', url, body, 'Tier3')

# ═══════════════════════════════════════════════════════════
# PART 5: LAUNCH BURP ON MOST INTERESTING TARGETS
# ═══════════════════════════════════════════════════════════

print("\n" + "="*60)
print("  BURP SUITE SCANS ON KEY TARGETS")
print("="*60)

burp_targets = [
    'https://auth.sky.it',
    'https://skygo.sky.it',
    'https://www.tripadvisor.com',
    'https://api.tripadvisor.com',
]

burp_tasks = []
for target in burp_targets:
    scan_config = json.dumps({
        "urls": [target],
        "scan_configurations": [
            {"type": "NamedConfiguration", "name": "Audit checks - all except time-based detection methods"}
        ]
    })
    print(f"  [BURP] Launching: {target}")
    r = ssh(
        f"curl -s -X POST 'http://127.0.0.1:1337/v0.1/scan' "
        f"-H 'Content-Type: application/json' "
        f"-d '{scan_config}' -w '\\n%{{http_code}}' 2>&1",
        timeout=15
    )
    print(f"    Response: {r.strip()[:200]}")
    burp_tasks.append({"target": target, "response": r.strip()[:200]})
    time.sleep(1)

# ═══════════════════════════════════════════════════════════
# SUMMARY
# ═══════════════════════════════════════════════════════════

print("\n" + "="*60)
print(f"  DEEP RECON COMPLETE — {len(findings)} findings")
print("="*60)

for sev in ['critical', 'high', 'medium']:
    sev_list = [f for f in findings if f['severity'] == sev]
    if sev_list:
        print(f"\n  {sev.upper()} ({len(sev_list)}):")
        for f in sev_list:
            print(f"    [{f.get('tier','?')}] {f['type']}: {f['url'][:80]}")
            print(f"          Evidence: {f['evidence'][:150]}")

import os
os.makedirs('./reports/deep_recon', exist_ok=True)
with open('./reports/deep_recon/findings.json', 'w') as fp:
    json.dump(findings, fp, indent=2)
with open('./reports/deep_recon/burp_tasks.json', 'w') as fp:
    json.dump(burp_tasks, fp, indent=2)
print(f"\n  Saved to reports/deep_recon/")
