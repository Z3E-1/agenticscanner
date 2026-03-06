#!/usr/bin/env python3
"""
Kruidvat / Trekpleister / Prijsmepper Bug Bounty Scanner
=========================================================
Scope: intigriti.com program assets
Focus: Tier 1 targets first, then Tier 4

Supports two modes:
  - SSH mode: Uses Kali VM tools (nmap, nuclei, etc.)
  - Local mode: Uses Python httpx when Kali is unavailable

Usage:
    python scan_kruidvat.py                    # Full scan
    python scan_kruidvat.py --recon-only       # Passive recon only
    python scan_kruidvat.py --target kruidvat.nl  # Single target
"""
import asyncio
import json
import os
import re
import socket
import ssl
import sys
import time
import argparse
from pathlib import Path
from datetime import datetime
from urllib.parse import urlparse

# UTF-8 output on Windows
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, str(Path(__file__).parent))
os.chdir(Path(__file__).parent)

from dotenv import load_dotenv
load_dotenv()

import httpx

# ── Colors ──
GREEN  = "\033[92m"
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
MAGENTA = "\033[95m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

def banner(msg):
    print(f"\n{BOLD}{MAGENTA}{'='*70}")
    print(f"  {msg}")
    print(f"{'='*70}{RESET}")

def section(msg):
    print(f"\n{BOLD}{CYAN}--- {msg} ---{RESET}")

def ok(msg):    print(f"  {GREEN}[+]{RESET} {msg}")
def warn(msg):  print(f"  {YELLOW}[!]{RESET} {msg}")
def info(msg):  print(f"  {CYAN}[i]{RESET} {msg}")
def vuln(msg):  print(f"  {RED}[VULN]{RESET} {msg}")
def dim(msg):   print(f"  {DIM}{msg}{RESET}")


# ── Target Definitions ──
TIER1_TARGETS = [
    {"domain": "www.kruidvat.nl",      "url": "https://www.kruidvat.nl",      "api": "https://www.kruidvat.nl/api/v2/api-docs",      "desc": "Kruidvat NL - Dutch online Pharmacy"},
    {"domain": "www.kruidvat.be",      "url": "https://www.kruidvat.be",      "api": "https://www.kruidvat.be/api/v2/api-docs",      "desc": "Kruidvat BE - Belgian online Pharmacy"},
    {"domain": "www.trekpleister.nl",  "url": "https://www.trekpleister.nl",  "api": "https://www.trekpleister.nl/api/v2/api-docs",  "desc": "Trekpleister NL - Dutch online Pharmacy"},
]

TIER4_TARGETS = [
    # Marketing / Folder
    "speelgoedfolder.kruidvat.nl", "depliantdejouets.kruidvat.be",
    "folder.kruidvat.be", "folder.kruidvat.nl", "speelgoedfolder.kruidvat.be",
    "folder.trekpleister.nl",
    # E-commerce static
    "ecom-static.kruidvat.be", "ecom-static.kruidvat.nl",
    "ecom-data.kruidvat.be", "ecom-data.kruidvat.nl",
    "ecom-data.trekpleister.nl",
    # Campaign (Adobe)
    "campaign.kruidvat.nl", "campaign.kruidvat.be",
    "campaign-uat.kruidvat.nl", "campaign-uat.kruidvat.be",
    "campaign.trekpleister.nl", "campaign-uat.trekpleister.nl",
    # CEWE foto
    "cewe.kruidvat.nl", "cewe.kruidvat.be",
    "cewetest.kruidvat.nl", "cewetest.kruidvat.be",
    # Foto service
    "foto.kruidvat.be", "foto.kruidvat.nl",
    "fotoservice.kruidvat.nl", "fotoservice.kruidvat.be",
    "photo.kruidvat.be",
    # Digital / Magazine
    "digital.kruidvat.be", "digital.kruidvat.nl",
    "magazine.kruidvat.be",
    # Service
    "service.kruidvat.be", "service.kruidvat.nl",
    "servicefr.kruidvat.be", "service.trekpleister.nl",
    # Kids
    "www.kruidvatkids.nl",
    # Prijsmepper
    "www.prijsmepper.nl",
]


# ── SSH Setup ──
SSH_AVAILABLE = False

def setup_ssh():
    """Configure SSH executor from AppConfig. Returns None if unavailable."""
    global SSH_AVAILABLE
    try:
        from agenticscanner.config import AppConfig
        from agenticscanner.tools.ssh_executor import ssh_executor, SSHConfig as SSHCfg
        
        cfg = AppConfig()
        if not cfg.ssh.enabled or not cfg.ssh.host:
            warn("SSH not configured in .env")
            return None
        
        ssh_cfg = SSHCfg(
            enabled=cfg.ssh.enabled, host=cfg.ssh.host, port=cfg.ssh.port,
            username=cfg.ssh.username, password=cfg.ssh.password,
            key_file=cfg.ssh.key_file, timeout=cfg.ssh.timeout,
        )
        ssh_executor.configure(ssh_cfg)
        connected = ssh_executor.connect()
        if connected:
            SSH_AVAILABLE = True
            return ssh_executor
        else:
            warn("SSH connection to Kali VM failed - falling back to local mode")
            return None
    except Exception as e:
        warn(f"SSH setup error: {e} - falling back to local mode")
        return None


def ssh_run(ssh, cmd, timeout=60):
    """Run command on Kali, return stdout."""
    if ssh is None:
        return ""
    out, err, code = ssh.execute(cmd, timeout=timeout)
    return out


# ── HTTP client for local mode ──
def get_client():
    """Create an httpx client with common settings."""
    return httpx.Client(
        timeout=15.0,
        follow_redirects=True,
        verify=False,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
    )


# ══════════════════════════════════════════════════════════════
# PHASE 1: PASSIVE RECON
# ══════════════════════════════════════════════════════════════
def passive_recon(ssh, domain):
    """Passive reconnaissance - no direct interaction with target."""
    section(f"Passive Recon: {domain}")
    results = {"domain": domain, "subdomains": [], "certs": [], "dns": [], "headers": {}}
    root_domain = domain.replace("www.", "") if domain.startswith("www.") else domain
    
    # 1a. Subfinder - subdomain enumeration
    if SSH_AVAILABLE:
        info(f"Subfinder subdomain enumeration ({root_domain})...")
        out = ssh_run(ssh, f"subfinder -d {root_domain} -silent -t 5 -timeout 30 2>/dev/null | sort -u | head -50")
        subs = [l.strip() for l in out.splitlines() if l.strip() and root_domain in l]
    else:
        info(f"Subdomain enumeration via crt.sh ({root_domain})...")
        subs = []
    
    # 1b. Certificate Transparency (works locally via httpx)
    info("Certificate Transparency log search...")
    try:
        with get_client() as client:
            resp = client.get(f"https://crt.sh/?q=%25.{root_domain}&output=json", timeout=20)
            if resp.status_code == 200:
                ct_data = resp.json()
                names = set()
                for entry in ct_data:
                    name = entry.get("name_value", "")
                    for n in name.split("\n"):
                        n = n.strip()
                        if n and root_domain in n:
                            names.add(n)
                            if n not in subs and "*" not in n:
                                subs.append(n)
                results["certs"] = sorted(names)
                ok(f"CT logs: {len(names)} unique names")
                for c in sorted(names)[:10]:
                    dim(f"  {c}")
                if len(names) > 10:
                    dim(f"  ... and {len(names)-10} more")
    except Exception as e:
        warn(f"CT log search failed: {e}")
    
    results["subdomains"] = sorted(set(subs))
    if subs:
        ok(f"Total subdomains found: {len(results['subdomains'])}")
        for s in results["subdomains"][:10]:
            dim(f"  {s}")
        if len(results["subdomains"]) > 10:
            dim(f"  ... and {len(results['subdomains'])-10} more")
    
    # 1c. DNS records
    info("DNS enumeration...")
    if SSH_AVAILABLE:
        for rtype in ["A", "AAAA", "MX", "TXT", "CNAME", "NS"]:
            out = ssh_run(ssh, f"dig +short {root_domain} {rtype} 2>/dev/null | head -5")
            records = [l.strip() for l in out.splitlines() if l.strip()]
            if records:
                results["dns"].append({"type": rtype, "records": records})
                dim(f"  {rtype}: {', '.join(records[:3])}")
    else:
        # Local DNS resolution
        try:
            ips = socket.getaddrinfo(root_domain, None)
            unique_ips = sorted(set(addr[4][0] for addr in ips))
            if unique_ips:
                results["dns"].append({"type": "A/AAAA", "records": unique_ips})
                dim(f"  A/AAAA: {', '.join(unique_ips[:5])}")
        except socket.gaierror as e:
            warn(f"DNS resolution failed: {e}")
    
    # 1d. WHOIS (SSH only)
    if SSH_AVAILABLE:
        info("WHOIS lookup...")
        out = ssh_run(ssh, f"whois {root_domain} 2>/dev/null | grep -iE '(registrar|creation|expir|name.server|org)' | head -10")
        if out.strip():
            for line in out.strip().splitlines()[:5]:
                dim(f"  {line.strip()}")
    
    return results


# ══════════════════════════════════════════════════════════════
# PHASE 2: ACTIVE FINGERPRINTING
# ══════════════════════════════════════════════════════════════
def active_fingerprint(ssh, url, domain):
    """Active fingerprinting - direct but non-intrusive interactions."""
    section(f"Active Fingerprinting: {url}")
    results = {"url": url, "tech": [], "headers": {}, "server": "", "waf": ""}
    
    # 2a. HTTP headers
    info("HTTP response headers...")
    out = ssh_run(ssh, f"curl -skIL {url} 2>&1 | head -30")
    security_headers = {
        "strict-transport-security": False,
        "content-security-policy": False,
        "x-frame-options": False,
        "x-content-type-options": False,
        "x-xss-protection": False,
        "referrer-policy": False,
        "permissions-policy": False,
    }
    
    for line in out.splitlines():
        line_lower = line.lower().strip()
        if line_lower.startswith("server:"):
            results["server"] = line.split(":", 1)[1].strip()
            ok(f"Server: {results['server']}")
        if line_lower.startswith("x-powered-by:"):
            tech = line.split(":", 1)[1].strip()
            results["tech"].append(tech)
            ok(f"X-Powered-By: {tech}")
        if line_lower.startswith("set-cookie:"):
            cookie = line.split(":", 1)[1].strip()[:80]
            dim(f"  Cookie: {cookie}")
        for h in security_headers:
            if line_lower.startswith(h + ":"):
                security_headers[h] = True
    
    results["headers"] = security_headers
    missing = [h for h, v in security_headers.items() if not v]
    present = [h for h, v in security_headers.items() if v]
    if present:
        ok(f"Security headers present: {', '.join(present)}")
    if missing:
        warn(f"Missing security headers: {', '.join(missing)}")
    
    # 2b. WhatWeb technology fingerprint
    info("WhatWeb technology detection...")
    out = ssh_run(ssh, f"whatweb -a 1 --color=never {url} 2>&1 | head -5")
    if out.strip():
        for line in out.strip().splitlines()[:3]:
            dim(f"  {line.strip()[:120]}")
    
    # 2c. WAF detection
    info("WAF detection (wafw00f)...")
    out = ssh_run(ssh, f"wafw00f {url} 2>/dev/null | grep -i 'behind\\|detected\\|waf' | head -5")
    if out.strip():
        results["waf"] = out.strip().splitlines()[0] if out.strip() else ""
        ok(f"WAF: {results['waf'][:100]}")
    else:
        dim("  No WAF detected or wafw00f not available")
    
    # 2d. SSL/TLS check
    info("SSL/TLS analysis...")
    out = ssh_run(ssh, f"echo | timeout 10 openssl s_client -connect {domain}:443 -servername {domain} 2>/dev/null | openssl x509 -noout -subject -dates -issuer 2>/dev/null")
    if out.strip():
        for line in out.strip().splitlines():
            dim(f"  {line.strip()}")
    
    return results


# ══════════════════════════════════════════════════════════════
# PHASE 3: API ANALYSIS (Tier 1 specific)
# ══════════════════════════════════════════════════════════════
def api_analysis(ssh, api_url, base_url):
    """Analyze the API spec and test for common issues."""
    section(f"API Analysis: {api_url}")
    results = {"api_url": api_url, "spec_found": False, "endpoints": [], "issues": []}
    
    # 3a. Fetch API spec
    info("Fetching API spec...")
    out = ssh_run(ssh, f'curl -sk {api_url} 2>/dev/null | head -100')
    if out.strip() and ("{" in out or "openapi" in out.lower() or "swagger" in out.lower()):
        results["spec_found"] = True
        ok("API spec found!")
        # Try to parse and count endpoints  
        out_full = ssh_run(ssh, f'curl -sk {api_url} 2>/dev/null | python3 -c "import sys,json; d=json.load(sys.stdin); paths=d.get(\'paths\',d.get(\'apis\',{{}})); print(len(paths)); [print(p) for p in list(paths.keys())[:20]]" 2>/dev/null')
        lines = out_full.strip().splitlines()
        if lines:
            try:
                count = int(lines[0])
                ok(f"Found {count} API endpoints")
                results["endpoints"] = lines[1:]
                for ep in lines[1:11]:
                    dim(f"  {ep}")
                if count > 10:
                    dim(f"  ... and {count-10} more endpoints")
            except ValueError:
                dim(f"  {out_full[:200]}")
    else:
        warn("API spec not accessible or different format")
        dim(f"  Response: {out[:150]}")
    
    # 3b. Common API paths
    info("Probing common API paths...")
    api_paths = [
        "/api/v2/products", "/api/v2/users", "/api/v2/cart",
        "/api/v2/orders", "/api/v2/categories", "/api/v2/search",
        "/api/v2/stores", "/api/v2/promotions", "/api/v2/loyalty",
        "/api/v1/health", "/api/v2/config", "/api/v2/countries",
        "/api/v2/languages", "/api/v2/currencies",
        "/actuator", "/actuator/health", "/actuator/info", "/actuator/env",
        "/swagger-ui.html", "/swagger-ui/index.html",
    ]
    for path in api_paths:
        full = f"{base_url}{path}"
        out = ssh_run(ssh, f'curl -sk -o /dev/null -w "%{{http_code}}:%{{size_download}}" {full} 2>/dev/null')
        parts = out.strip().split(":")
        if len(parts) >= 2:
            code, size = parts[0], parts[1]
            if code in ("200", "401", "403"):
                status_color = GREEN if code == "200" else YELLOW
                print(f"  {status_color}[{code}]{RESET} {path} ({size} bytes)")
                results["endpoints"].append({"path": path, "status": int(code), "size": int(size)})
                if code == "200" and "actuator" in path:
                    vuln(f"Spring Actuator exposed: {path}")
                    results["issues"].append({"type": "info_disclosure", "path": path, "detail": "Spring Actuator endpoint exposed"})
    
    # 3c. CORS check
    info("CORS misconfiguration check...")
    out = ssh_run(ssh, f'curl -sk -H "Origin: https://evil.com" -I {base_url}/api/v2/products 2>/dev/null | grep -i "access-control"')
    if out.strip():
        if "evil.com" in out:
            vuln(f"CORS accepts arbitrary origin!")
            results["issues"].append({"type": "cors", "detail": "Accepts arbitrary origin"})
        else:
            dim(f"  {out.strip()[:100]}")
    else:
        ok("No CORS headers reflected for evil origin")
    
    # 3d. HTTP method testing
    info("HTTP method testing on API...")
    for method in ["OPTIONS", "TRACE", "PUT", "DELETE", "PATCH"]:
        out = ssh_run(ssh, f'curl -sk -X {method} -o /dev/null -w "%{{http_code}}" {base_url}/api/v2/products 2>/dev/null')
        code = out.strip()
        if code in ("200", "405"):
            dim(f"  {method}: {code}")
        elif code in ("401", "403"):
            dim(f"  {method}: {code} (auth required)")
    
    return results


# ══════════════════════════════════════════════════════════════
# PHASE 4: VULNERABILITY SCANNING
# ══════════════════════════════════════════════════════════════
def vuln_scan(ssh, url, domain):
    """Run vulnerability scanners - nuclei, nikto."""
    section(f"Vulnerability Scanning: {url}")
    results = {"url": url, "nuclei": [], "nikto": []}
    
    # 4a. Nuclei - focused templates (avoid huge CVE set)
    info("Nuclei scan (misconfiguration, technologies, exposures, ssl)...")
    templates = "http/misconfiguration/,http/technologies/,http/exposures/,ssl/"
    out = ssh_run(ssh, 
        f"timeout 120 nuclei -u {url} -t {templates} -silent -nc -timeout 10 -rate-limit 15 -retries 0 -c 10 2>&1 | head -50",
        timeout=150)
    findings = [l.strip() for l in out.splitlines() if l.strip() and "[" in l]
    results["nuclei"] = findings
    if findings:
        ok(f"Nuclei: {len(findings)} findings")
        for f in findings[:15]:
            sev = "info"
            if "critical" in f.lower():
                sev = "CRITICAL"
            elif "high" in f.lower():
                sev = "HIGH"
            elif "medium" in f.lower():
                sev = "MEDIUM"
            
            if sev in ("CRITICAL", "HIGH"):
                vuln(f)
            elif sev == "MEDIUM":
                warn(f)
            else:
                dim(f"  {f}")
    else:
        dim("  No findings from nuclei")
    
    # 4b. Nikto - quick scan
    info("Nikto scan (tuning=1, max 60s)...")
    out = ssh_run(ssh,
        f"timeout 75 nikto -h {url} -Tuning 1 -maxtime 60 -nointeractive 2>&1 | grep -E '^\\+' | head -20",
        timeout=90)
    nikto_findings = [l.strip() for l in out.splitlines() if l.strip()]
    results["nikto"] = nikto_findings
    if nikto_findings:
        ok(f"Nikto: {len(nikto_findings)} items")
        for f in nikto_findings[:10]:
            dim(f"  {f}")
    
    return results


# ══════════════════════════════════════════════════════════════
# PHASE 5: DIRECTORY/PATH DISCOVERY  
# ══════════════════════════════════════════════════════════════
def directory_scan(ssh, url):
    """Directory brute-force with gobuster."""
    section(f"Directory Discovery: {url}")
    results = {"url": url, "dirs": []}
    
    info("Gobuster directory scan...")
    out = ssh_run(ssh,
        f"timeout 90 gobuster dir -u {url} -w /usr/share/wordlists/dirb/common.txt -t 10 -q --no-error -k --timeout 10s 2>&1 | head -30",
        timeout=120)
    dirs = []
    for line in out.splitlines():
        line = line.strip()
        if line and ("Status:" in line or "(Status:" in line):
            dirs.append(line)
    results["dirs"] = dirs
    if dirs:
        ok(f"Found {len(dirs)} paths")
        for d in dirs[:15]:
            dim(f"  {d}")
    else:
        dim("  No interesting paths found")
    
    return results


# ══════════════════════════════════════════════════════════════
# PHASE 6: TIER 4 QUICK SCAN
# ══════════════════════════════════════════════════════════════
def quick_scan_tier4(ssh, domains):
    """Quick scan of Tier 4 targets - check availability and basic issues."""
    section(f"Tier 4 Quick Scan ({len(domains)} targets)")
    results = []
    
    for domain in domains:
        url = f"https://{domain}"
        out = ssh_run(ssh, f'curl -sk -o /dev/null -w "%{{http_code}}:%{{size_download}}:%{{redirect_url}}" -m 10 {url} 2>/dev/null')
        parts = out.strip().split(":")
        code = parts[0] if parts else "000"
        
        status = {"domain": domain, "code": code, "alive": code not in ("000", ""), "issues": []}
        
        if code in ("200", "301", "302", "403"):
            # Check security headers quickly
            headers_out = ssh_run(ssh, f'curl -skI -m 10 {url} 2>/dev/null | grep -ciE "strict-transport|content-security-policy|x-frame"')
            sec_count = int(headers_out.strip()) if headers_out.strip().isdigit() else 0
            
            status_color = GREEN if code == "200" else YELLOW
            sec_info = f"{sec_count}/3 security headers" if status["alive"] else ""
            print(f"  {status_color}[{code}]{RESET} {domain} {sec_info}")
            
            if sec_count < 2:
                status["issues"].append("missing_security_headers")
        else:
            dim(f"  [{code}] {domain} - unreachable")
        
        results.append(status)
    
    alive = [r for r in results if r["alive"]]
    ok(f"{len(alive)}/{len(domains)} Tier 4 targets alive")
    return results


# ══════════════════════════════════════════════════════════════
# PHASE 7: AI-POWERED DEEP SCAN (Engine)
# ══════════════════════════════════════════════════════════════
def ai_deep_scan(target_url, iterations=15):
    """Run the full AgenticPentest engine against a target."""
    section(f"AI Deep Scan: {target_url} ({iterations} iterations)")
    
    try:
        from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
        from agenticscanner.ai.provider import AIProvider
        from agenticscanner.config import AppConfig
        
        cfg = AppConfig()
        ai = AIProvider(cfg)
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        domain = target_url.replace("https://", "").replace("http://", "").replace("/", "_")
        output_dir = f"./reports/kruidvat_{domain}_{timestamp}"
        
        engine = AgenticPentestEngine(
            target=target_url,
            max_iterations=iterations,
            output_dir=output_dir,
            ai=ai,
            enable_rag=False,
        )
        
        info(f"Starting {iterations}-iteration AI scan...")
        start = time.time()
        result = asyncio.run(engine.run())
        elapsed = time.time() - start
        
        findings = result.get("findings", [])
        iters = result.get("iterations", result.get("iterations_completed", 0))
        
        ok(f"AI scan completed: {elapsed:.1f}s, {iters} iterations, {len(findings)} findings")
        
        for f in findings[:10]:
            sev = f.get("severity", f.get("risk", "info"))
            title = f.get("title", f.get("type", "?"))
            detail = f.get("url", f.get("detail", ""))[:60]
            if sev in ("critical", "high"):
                vuln(f"[{sev.upper()}] {title}: {detail}")
            elif sev == "medium":
                warn(f"[{sev}] {title}: {detail}")
            else:
                dim(f"  [{sev}] {title}: {detail}")
        
        return {"success": True, "findings": findings, "iterations": iters, "elapsed": elapsed, "output_dir": output_dir}
    
    except Exception as e:
        import traceback
        warn(f"AI scan error: {e}")
        traceback.print_exc()
        return {"success": False, "error": str(e)}


# ══════════════════════════════════════════════════════════════
# MAIN 
# ══════════════════════════════════════════════════════════════
def main():
    parser = argparse.ArgumentParser(description="Kruidvat Bug Bounty Scanner")
    parser.add_argument("--recon-only", action="store_true", help="Passive recon only")
    parser.add_argument("--target", type=str, help="Scan specific domain only")
    parser.add_argument("--skip-ai", action="store_true", help="Skip AI deep scan")
    parser.add_argument("--tier4", action="store_true", help="Include Tier 4 targets")
    parser.add_argument("--iterations", type=int, default=15, help="AI scan iterations per target")
    args = parser.parse_args()
    
    banner("Kruidvat / Trekpleister / Prijsmepper")
    print(f"  Bug Bounty Scanner - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Scope: Tier 1 ({len(TIER1_TARGETS)} targets) + Tier 4 ({len(TIER4_TARGETS)} targets)")
    if args.recon_only:
        print(f"  Mode: PASSIVE RECON ONLY")
    if args.target:
        print(f"  Filter: {args.target}")
    
    # Setup
    ssh = setup_ssh()
    if SSH_AVAILABLE:
        ok("SSH to Kali VM connected")
        tools_check = ssh_run(ssh, "which nmap nuclei subfinder whatweb nikto gobuster wafw00f dig curl 2>/dev/null | wc -l")
        ok(f"Kali tools available: {tools_check.strip()} found")
    else:
        warn("Running in LOCAL mode (no Kali tools)")
    
    all_results = {
        "scan_time": datetime.now().isoformat(),
        "tier1": [],
        "tier4": [],
        "ai_scans": [],
    }
    
    # ── Filter targets ──
    targets = TIER1_TARGETS
    if args.target:
        targets = [t for t in TIER1_TARGETS if args.target in t["domain"]]
        if not targets:
            warn(f"No Tier 1 target matching '{args.target}'. Scanning as custom target.")
            targets = [{"domain": args.target, "url": f"https://{args.target}", "api": None, "desc": "Custom target"}]
    
    # ══════════════════════════════════════════════
    # TIER 1 SCANNING
    # ══════════════════════════════════════════════
    for target in targets:
        banner(f"TIER 1: {target['desc']}")
        print(f"  URL: {target['url']}")
        if target.get("api"):
            print(f"  API: {target['api']}")
        
        target_results = {"target": target}
        
        # Phase 1: Passive Recon
        target_results["recon"] = passive_recon(ssh, target["domain"])
        
        if args.recon_only:
            all_results["tier1"].append(target_results)
            continue
        
        # Phase 2: Active Fingerprinting
        target_results["fingerprint"] = active_fingerprint(ssh, target["url"], target["domain"])
        
        # Phase 3: API Analysis (Tier 1 has API specs)
        if target.get("api"):
            target_results["api"] = api_analysis(ssh, target["api"], target["url"])
        
        # Phase 4: Vulnerability Scanning
        target_results["vulns"] = vuln_scan(ssh, target["url"], target["domain"])
        
        # Phase 5: Directory Discovery
        target_results["dirs"] = directory_scan(ssh, target["url"])
        
        # Phase 7: AI Deep Scan
        if not args.skip_ai:
            target_results["ai_scan"] = ai_deep_scan(target["url"], args.iterations)
            all_results["ai_scans"].append(target_results.get("ai_scan", {}))
        
        all_results["tier1"].append(target_results)
    
    # ══════════════════════════════════════════════
    # TIER 4 QUICK SCAN
    # ══════════════════════════════════════════════
    if args.tier4 and not args.recon_only:
        banner("TIER 4: Quick Scan")
        all_results["tier4"] = quick_scan_tier4(ssh, TIER4_TARGETS)
    
    # ══════════════════════════════════════════════
    # SUMMARY
    # ══════════════════════════════════════════════
    banner("SCAN SUMMARY")
    
    total_findings = 0
    for t1 in all_results["tier1"]:
        domain = t1["target"]["domain"]
        
        recon_subs = len(t1.get("recon", {}).get("subdomains", []))
        recon_certs = len(t1.get("recon", {}).get("certs", []))
        
        # Count all finding types
        nuclei_count = len(t1.get("vulns", {}).get("nuclei", []))
        nikto_count = len(t1.get("vulns", {}).get("nikto", []))
        api_issues = len(t1.get("api", {}).get("issues", []))
        ai_findings = len(t1.get("ai_scan", {}).get("findings", []))
        
        # Missing security headers count as findings
        fp_headers = t1.get("fingerprint", {}).get("headers", {})
        missing_headers = len([h for h, v in fp_headers.items() if not v]) if isinstance(fp_headers, dict) else 0
        
        # Directory findings
        dir_count = len(t1.get("dirs", {}).get("dirs", []))
        
        target_total = nuclei_count + nikto_count + api_issues + ai_findings + missing_headers + dir_count
        total_findings += target_total
        
        print(f"\n  {BOLD}{domain}{RESET}")
        print(f"    Subdomains: {recon_subs} | CT certs: {recon_certs}")
        if not args.recon_only:
            print(f"    Missing headers: {missing_headers} | Nuclei: {nuclei_count} | Nikto: {nikto_count}")
            print(f"    API issues: {api_issues} | Dirs: {dir_count} | AI findings: {ai_findings}")
            print(f"    Total: {target_total} findings")
    
    if all_results["tier4"]:
        alive = len([t for t in all_results["tier4"] if t.get("alive")])
        print(f"\n  Tier 4: {alive}/{len(all_results['tier4'])} alive")
    
    print(f"\n  {BOLD}Total findings: {total_findings}{RESET}")
    
    # Save results
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    report_dir = Path("reports/kruidvat")
    report_dir.mkdir(parents=True, exist_ok=True)
    report_file = report_dir / f"scan_results_{timestamp}.json"
    
    # Clean results for JSON serialization
    def clean_for_json(obj):
        if isinstance(obj, dict):
            return {k: clean_for_json(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [clean_for_json(i) for i in obj]
        elif isinstance(obj, (str, int, float, bool, type(None))):
            return obj
        else:
            return str(obj)
    
    with open(report_file, "w", encoding="utf-8") as f:
        json.dump(clean_for_json(all_results), f, indent=2, ensure_ascii=False)
    
    ok(f"Results saved to {report_file}")
    print()


if __name__ == "__main__":
    main()
