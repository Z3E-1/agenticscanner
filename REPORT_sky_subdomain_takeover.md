# Sky Italy VDP — Dangling CNAME / Subdomain Takeover: store.sky.it

## Summary

`store.sky.it` has a CNAME DNS record pointing to `store.sky.it.cdn.cloudflare.net.` however the Cloudflare zone has been decommissioned and the CNAME target no longer resolves to any IP address. This is a classic **dangling CNAME** vulnerability that may allow an attacker to claim the subdomain via Cloudflare's custom hostname feature, enabling them to serve arbitrary content under `store.sky.it`.

## Severity

**P3 — Medium** (Subdomain Takeover via Dangling CNAME)

## Steps to Reproduce

1. Query the DNS records for `store.sky.it`:
```bash
dig store.sky.it CNAME +short
# Returns: store.sky.it.cdn.cloudflare.net.
```

2. Verify the CNAME target does NOT resolve:
```bash
dig store.sky.it.cdn.cloudflare.net A +short
# Returns: (empty — no A record)

dig store.sky.it.cdn.cloudflare.net AAAA +short
# Returns: (empty — no AAAA record)
```

3. Confirm the domain is completely unreachable:
```bash
curl -v http://store.sky.it/
# curl: (6) Could not resolve host: store.sky.it

curl -v https://store.sky.it/
# curl: (6) Could not resolve host: store.sky.it

nmap -Pn -p 80,443 store.sky.it
# Host seems down
```

4. Verify via nslookup:
```bash
nslookup store.sky.it
# Non-authoritative answer:
# store.sky.it canonical name = store.sky.it.cdn.cloudflare.net.
# ** server can't find store.sky.it.cdn.cloudflare.net: NXDOMAIN
```

## Impact

An attacker could potentially:

1. **Claim the subdomain** by registering it on a Cloudflare account using the custom hostname / CNAME setup feature
2. **Serve malicious content** under `store.sky.it` — a legitimate Sky Italy subdomain
3. **Phishing attacks** — since `store.sky.it` appears to be a legitimate e-commerce subdomain, users and employees would trust content served from it
4. **Cookie theft** — if Sky Italy sets cookies on `.sky.it` domain scope, the attacker's controlled subdomain can read/write these cookies
5. **Bypass CSP / CORS** — if any Sky Italy application trusts `*.sky.it`, the attacker's controlled subdomain would be trusted

## DNS Evidence

```
store.sky.it.   10  IN  CNAME   store.sky.it.cdn.cloudflare.net.
```

- The CNAME target `store.sky.it.cdn.cloudflare.net.` returns no A or AAAA records
- The authoritative nameserver for `sky.it` (a8-65.akam.net / Akamai) still serves the CNAME
- This indicates the Cloudflare CDN zone was removed but the DNS record was never cleaned up

## Remediation

1. **Remove the dangling CNAME** record for `store.sky.it` from the sky.it DNS zone
2. If the store functionality is still needed, reconfigure with the current CDN/hosting provider
3. Audit all subdomains for similar dangling CNAME records

## Classification

- **CWE-284**: Improper Access Control
- **OWASP**: A05:2021 — Security Misconfiguration
- **Type**: Subdomain Takeover via Dangling CNAME
