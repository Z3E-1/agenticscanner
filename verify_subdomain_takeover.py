#!/usr/bin/env python3
"""
Deep verification of store.sky.it subdomain takeover possibility
"""
import paramiko, time

KALI = ("192.168.1.77", 22, "kali", "kali")

def ssh_cmd(cmd, timeout=30):
    try:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(KALI[0], KALI[1], KALI[2], KALI[3], timeout=10)
        stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        out = stdout.read().decode(errors='replace').strip()
        err = stderr.read().decode(errors='replace').strip()
        client.close()
        return out if out else err
    except Exception as e:
        return f"ERROR: {e}"

print("=" * 65)
print("  STORE.SKY.IT SUBDOMAIN TAKEOVER DEEP ANALYSIS")
print("=" * 65)

# 1. Full DNS chain
print("\n[1] Full DNS resolution chain:")
print(ssh_cmd("dig store.sky.it ANY +noall +answer"))

print("\n[2] CNAME trace:")
print(ssh_cmd("dig +trace store.sky.it CNAME 2>&1 | tail -20"))

print("\n[3] Check if cloudflare resolves the CNAME target:")
print(ssh_cmd("dig +short store.sky.it.cdn.cloudflare.net"))

print("\n[4] nslookup for store.sky.it:")
print(ssh_cmd("nslookup store.sky.it"))

# 2. HTTP/HTTPS connectivity
print("\n[5] HTTP connection attempt (verbose):")
print(ssh_cmd("curl -vsk 'http://store.sky.it/' --max-time 10 2>&1 | head -30"))

print("\n[6] HTTPS connection attempt (verbose):")
print(ssh_cmd("curl -vsk 'https://store.sky.it/' --max-time 10 2>&1 | head -30"))

# 3. Check SSL certificate (if any)
print("\n[7] SSL certificate check:")
print(ssh_cmd("echo | openssl s_client -connect store.sky.it:443 -servername store.sky.it 2>&1 | head -20"))

# 4. Port scan
print("\n[8] Quick port scan:")
print(ssh_cmd("nmap -Pn -p 80,443,8080,8443 store.sky.it --max-retries 1 -T4 2>&1 | grep -E 'PORT|tcp'"))

# 5. Check for Cloudflare error pages
print("\n[9] Check HTTP with Host header:")
ip = ssh_cmd("dig +short store.sky.it.cdn.cloudflare.net | head -1")
print(f"  Resolved IP: {ip}")
if ip and not ip.startswith("ERROR"):
    print(ssh_cmd(f"curl -sk 'http://{ip}/' -H 'Host: store.sky.it' --max-time 10 2>&1 | head -20"))

# 6. Check whois for the cloudflare CNAME
print("\n[10] Is store.sky.it.cdn.cloudflare.net a valid Cloudflare zone?")
print(ssh_cmd("dig +short store.sky.it.cdn.cloudflare.net A"))
print(ssh_cmd("dig +short store.sky.it.cdn.cloudflare.net AAAA"))

# 7. Check if this is a known Cloudflare takeover pattern
print("\n[11] Cloudflare takeover indicators:")
print("  - CNAME to *.cdn.cloudflare.net that doesn't resolve → POTENTIAL TAKEOVER")
print("  - Cloudflare 'Error 1001' or 'Error 1000' → DNS resolution error → TAKEOVER possible")
print("  - Connection refused/reset → domain not configured in Cloudflare")

# 8. httpx scan
print("\n[12] httpx probe:")
print(ssh_cmd("echo 'store.sky.it' | httpx -silent -status-code -content-length -title -follow-redirects 2>&1"))

print("\n[13] Check with different protocols:")
for proto in ['http', 'https']:
    result = ssh_cmd(f"curl -sk -w '\\nHTTP_CODE:%{{http_code}}\\nSIZE:%{{size_download}}\\n' '{proto}://store.sky.it/' --max-time 15 2>&1 | tail -5")
    print(f"  {proto}: {result}")

print("\n" + "=" * 65)
print("  ANALYSIS COMPLETE")
print("=" * 65)
