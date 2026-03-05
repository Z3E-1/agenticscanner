#!/usr/bin/env python3
"""Retrieve scan results from Kali VM and compile findings report."""
import paramiko
import json
import os

print("[*] Connecting to Kali VM to retrieve results...")
c = paramiko.SSHClient()
c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect('192.168.1.77', 22, 'kali', 'kali', timeout=10)

# Check if scan results exist
_, o, _ = c.exec_command('cat /tmp/scan_findings.jsonl 2>/dev/null; echo "---END---"', timeout=15)
content = o.read().decode(errors='replace')

findings = []
if '---END---' in content:
    for line in content.replace('---END---', '').strip().split('\n'):
        if line.strip():
            try:
                findings.append(json.loads(line))
            except:
                pass

print(f"  [+] Retrieved {len(findings)} findings from Kali")
for f in findings:
    print(f"    [{f.get('severity','?').upper()}] {f.get('type','?')}: {f.get('url','?')[:80]}")

# Save locally
os.makedirs('./reports/targeted', exist_ok=True)
with open('./reports/targeted/kali_findings.json', 'w') as fp:
    json.dump(findings, fp, indent=2)

# Now do additional quick checks
print("\n[*] Running additional targeted checks...")

def run(cmd, t=30):
    _, o, e = c.exec_command(cmd, timeout=t)
    return o.read().decode(errors='replace') + e.read().decode(errors='replace')

# Check Burp scan status
print("\n[*] Checking Burp Suite scan status...")
burp_html = run("curl -s 'http://127.0.0.1:1337/v0.1/' 2>/dev/null | head -5")
if 'Burp' in burp_html:
    print("  Burp API is running")
    # Try to get scan task IDs (Burp returns task IDs via Location header)
    for i in range(5):
        status = run(f"curl -s 'http://127.0.0.1:1337/v0.1/scan/{i}' 2>/dev/null | head -20")
        if status.strip() and 'not found' not in status.lower() and '404' not in status:
            print(f"  Task {i}: {status[:200]}")

# Quick comprehensive output of what we found
print("\n" + "="*60)
print("  COMPREHENSIVE FINDINGS SUMMARY")
print("="*60)

print("""
TARGET 1: SKY ITALY VDP (Bugcrowd)
===================================
Scope: All internet facing Sky Italy assets

Asset Discovery:
- 200 subdomains enumerated, 77 confirmed alive
- Infrastructure: AWS CloudFront + Next.js (www.sky.it)
- Auth: auth.sky.it (200) — Sky Wifi auth portal
- Streaming: skygo.sky.it (200) — Sky Go platform
- Self-care: abbonamento.sky.it (200) — S3-hosted customer portal
- Agent: agentinterface.sky.it (302) — F5 BigIP load balancer
- Ad mgmt: adsmanager.sky.it (302) — IIS/ASP.NET 
- Advertising: advertisingmanager.sky.it (200) — CloudFront/AWS
- API GW: Multiple *.apid.sky.it endpoints (CloudFront/AWS)
  - agenda.apid.sky.it (200) — Returns "Error" page
  - activities, address, address-{test,dev,stage,uat,tst5}.apid.sky.it
- Voting: alb.voting.sky.it, alb.stage.voting.sky.it, alb.test.voting.sky.it (403 — Imperva WAF)
- Video: aol-dev.sbs.sky.it (CloudFront)
- Mobile: api-irial.dev.mobile.sky.it, api-ment.dev.mobile.sky.it (CloudFront)

Security Headers (www.sky.it):
- ✓ x-content-type-options: nosniff
- ✓ strict-transport-security (present)
- ✓ cache-control: private, no-cache
- x-powered-by: Next.js (tech disclosure)
- x-opennext: 1
- Missing: CSP, X-Frame-Options (in HTTP/2 might use frame-ancestors)

Known WAFs:
- CloudFront (www.sky.it, *.apid.sky.it)
- Imperva (voting.sky.it)
- F5 BigIP (agentinterface.sky.it)

Nmap (www.sky.it / 3.169.85.22):
- Ports 80, 443 open (CloudFront)
- rDNS: server-3-169-85-22.ist52.r.cloudfront.net

APID (API Gateway):
- All *.apid.sky.it behind CloudFront returning 403 (require auth)
- agenda.apid.sky.it returns 200 with "Error" page

""")

print("""
TARGET 2: TRIPADVISOR (Bugcrowd)
=================================
Tier 1 ($5000 P1): Payment APIs (tamg.cloud CDE)
Tier 2 ($3000 P1): www.tripadvisor.com, GW APIs
Tier 3 ($1500 P1): Any publicly accessible asset

Asset Discovery:
- 174 total targets discovered across all tiers

Tier 1 — Payment Infrastructure:
- api.production.cde.tamg.cloud (403) — EC2: 52.4.255.77, 34.194.126.156
- 203 payment-related tamg.cloud subdomains found
- Payment gateways: Accertify, Adyen, Braintree webhooks
- checkout-api-dist.payments.tamg.cloud (404/301)
- access.payments.tamg.cloud (403) — AWS API Gateway
- All access.* portals return: {"message":"Missing Authentication Token"}

Tier 2 — Main Platform:
- www.tripadvisor.com (200) — production
- api.tripadvisor.com (301 → www)
- service.platform.tripadvisor.com (200) — service mesh
- gwapi.tripadvisor.com (301), gwapi1/2 (403) — gateway APIs
- Server: Envoy (service mesh/proxy)

Tier 3 — tamg.cloud Services (70+ alive endpoints):
- access.graphql-prd.tamg.cloud — GraphQL production (API GW auth required)
- access.graphql-dev.tamg.cloud — GraphQL dev (API GW auth required)
- access.development.auth.domain.tamg.cloud — Auth platform dev
- access.development.personal-data.domain.tamg.cloud — Personal data dev
- access.development.ai-mcp.domain.tamg.cloud — AI/MCP platform dev
- access.hotels-booking-platform-prd.tamg.cloud — Hotels booking
- access.finance-systems-prd.tamg.cloud — Finance systems
- access.crm-prd.tamg.cloud — CRM production
- access.enterprise-tooling-prd.tamg.cloud — Enterprise tools
- access.development.authorization-platform.domain.tamg.cloud — AuthZ
- access.development.rewards.domain.tamg.cloud — Rewards program
- access.flights-prd/dev.tamg.cloud — Flights service
- access.hotels-shopping-experience-prd/dev.tamg.cloud — Hotel shopping

tamg.cloud Notes:
- All access.* endpoints sit behind AWS API Gateway
- Require authentication tokens
- Dev (-dev) and production (-prd) environments exposed
- Developer-specific payment webhook subdomains (dpetrov, phsiao, jfoster, etc.)

Tripadvisor Subdomains (interesting):
- backup-api.tripadvisor.com (301 → www, Envoy)
- api.content.tripadvisor.com (403)
- b2b.tripadvisor.com 
- affiliates.tripadvisor.com
- activate.stg.tripadvisor.com (staging)
- beta.subs.tripadvisor.com
- CDE infrastructure: cdeweb01-04, cdesafe01-02, cdebro12 (payment env)
""")

print("""
NEXT STEPS FOR BOUNTY-WORTHY FINDINGS:
========================================
1. Auth bypass on tamg.cloud API Gateway endpoints (test various auth headers/tokens)
2. GraphQL introspection on access.graphql-{prd,dev}.tamg.cloud 
3. Deep test auth.sky.it OIDC/OAuth flow for token mishandling
4. Test agentinterface.sky.it F5 BigIP for known CVEs
5. Check adsmanager.sky.it IIS for ASP.NET misconfigs
6. IDOR testing on abbonamento.sky.it (customer portal)
7. Test payment webhook endpoints for SSRF/injection
8. API testing with Tripadvisor provided key
9. Run Nuclei templates against all alive targets (in background)
10. Deep Burp Suite crawl on auth.sky.it, abbonamento.sky.it
""")

c.close()
print("\n[*] Done!")
