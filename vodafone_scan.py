"""
Vodafone Bug Bounty - Automated Scan Orchestrator
Passive & Active recon across Vodafone scope domains.
Uses Kali VM tools via SSH + AI analysis.
"""
import asyncio
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path

# Add project to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agenticscanner.tools.ssh_executor import SSHExecutor, SSHConfig
from agenticscanner.ai.provider import AIProvider
from agenticscanner.config import AppConfig

# === TARGET DOMAINS (Vodafone Bug Bounty Scope - sorted by report count) ===
TARGETS = {
    "high_priority": [
        "vodafone.com",        # 129 reports (19%)
        "vodacom.co.za",       # 29 reports (4%)
        "vodafone.pt",         # 25 reports (4%)
        "vodafone.it",         # 23 reports (3%)
        "vodafone.de",         # 15 reports (2%)
        "vodafone.es",         # 14 reports (2%)
        "vodafone.co.uk",      # 12 reports (2%)
    ],
    "medium_priority": [
        "vodafone.gr",         # 8 reports
        "vodafoneempresa.es",  # 8 reports
        "vodafone.ro",         # 7 reports
        "vodafone.com.tr",     # 3 reports
        "vodafone.cz",         # 3 reports
        "vodacom.co.tz",       # 3 reports
        "voxi.co.uk",          # 3 reports
        "vodafone-ip.de",      # 3 reports
        "lowi.es",             # 4 reports
        "abcom.al",            # 4 reports
    ],
    "low_priority": [
        "vodafonepay.com.tr",
        "vodafonepark.com.tr",
        "vodafonemail.de",
        "vodafoneinnovus.com",
        "vodafonehosting.gr",
        "vodafonecu.gr",
        "vodafoneaws.co.uk",
        "vodafoneadsl.it",
        "vodafone.ie",
        "vodafone.al",
        "vodacom.co.ls",
        "voda.it",
        "vantagetowers.com",
        "unitymedia.de",
        "m-pesa.com",
        "m-pesa.co.tz",
        "safaricom.co.ke",
    ],
}

ALL_DOMAINS = TARGETS["high_priority"] + TARGETS["medium_priority"] + TARGETS["low_priority"]


class VodafoneBBScanner:
    """Orchestrates bug bounty scanning for Vodafone scope."""

    def __init__(self):
        self.config = AppConfig()
        self.ssh = SSHExecutor()
        self.ssh.configure(SSHConfig(
            host=self.config.ssh.host,
            port=self.config.ssh.port,
            username=self.config.ssh.username,
            password=self.config.ssh.password,
            enabled=self.config.ssh.enabled,
        ))
        self.ai = AIProvider(self.config)
        self.results_dir = Path("./reports/vodafone_bb")
        self.results_dir.mkdir(parents=True, exist_ok=True)
        self.scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.findings = {}

    def log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        print(f"[{ts}] {msg}")

    def save_result(self, domain: str, tool: str, data: str):
        """Save raw tool output."""
        safe_domain = domain.replace(".", "_")
        out_dir = self.results_dir / self.scan_id / safe_domain
        out_dir.mkdir(parents=True, exist_ok=True)
        fpath = out_dir / f"{tool}.txt"
        with open(fpath, "w", encoding="utf-8") as f:
            f.write(data)
        return fpath

    def ssh_run(self, cmd: str, timeout: int = 120) -> tuple[str, str, int]:
        """Run command on Kali VM."""
        return self.ssh.execute(cmd, timeout=timeout)

    # ==================== PASSIVE RECON ====================

    def subdomain_enum(self, domain: str) -> list[str]:
        """Enumerate subdomains using multiple tools."""
        self.log(f"  [SUBDOMAINS] {domain}")
        all_subs = set()

        # subfinder
        out, _, code = self.ssh_run(f"subfinder -d {domain} -silent -t 5 -timeout 30 2>/dev/null", timeout=60)
        if code == 0 and out.strip():
            subs = [s.strip() for s in out.strip().split("\n") if s.strip()]
            all_subs.update(subs)
            self.log(f"    subfinder: {len(subs)} subdomains")

        # amass passive
        out, _, code = self.ssh_run(f"amass enum -passive -d {domain} -timeout 2 2>/dev/null | head -200", timeout=90)
        if code == 0 and out.strip():
            subs = [s.strip() for s in out.strip().split("\n") if s.strip()]
            all_subs.update(subs)
            self.log(f"    amass: {len(subs)} subdomains")

        self.save_result(domain, "subdomains", "\n".join(sorted(all_subs)))
        self.log(f"    Total unique: {len(all_subs)} subdomains")
        return sorted(all_subs)

    def dns_recon(self, domain: str) -> str:
        """DNS reconnaissance."""
        self.log(f"  [DNS] {domain}")
        out, _, _ = self.ssh_run(f"dnsrecon -d {domain} -t std,brt -n 8.8.8.8 --lifetime 10 2>/dev/null | head -100", timeout=60)
        self.save_result(domain, "dnsrecon", out)
        return out

    def whois_lookup(self, domain: str) -> str:
        """WHOIS information."""
        self.log(f"  [WHOIS] {domain}")
        out, _, _ = self.ssh_run(f"whois {domain} 2>/dev/null | head -80", timeout=30)
        self.save_result(domain, "whois", out)
        return out

    def wayback_urls(self, domain: str) -> list[str]:
        """Get historical URLs from Wayback Machine."""
        self.log(f"  [WAYBACK] {domain}")
        out, _, code = self.ssh_run(
            f"echo {domain} | waybackurls 2>/dev/null | sort -u | head -500",
            timeout=60
        )
        urls = [u.strip() for u in out.strip().split("\n") if u.strip()] if code == 0 else []
        self.save_result(domain, "wayback_urls", "\n".join(urls))
        self.log(f"    wayback: {len(urls)} URLs")
        return urls

    def theharvester(self, domain: str) -> str:
        """Email and subdomain harvesting."""
        self.log(f"  [HARVESTER] {domain}")
        out, _, _ = self.ssh_run(
            f"theHarvester -d {domain} -b anubis,certspotter,crtsh,hackertarget,rapiddns,urlscan -l 200 2>/dev/null | tail -100",
            timeout=90
        )
        self.save_result(domain, "theharvester", out)
        return out

    # ==================== ACTIVE RECON ====================

    def httpx_probe(self, subdomains: list[str]) -> list[str]:
        """Probe live hosts with httpx."""
        if not subdomains:
            return []
        self.log(f"  [HTTPX] Probing {len(subdomains)} subdomains...")
        # Write subs to temp file on Kali
        subs_str = "\\n".join(subdomains[:200])  # limit
        out, _, code = self.ssh_run(
            f"echo -e '{subs_str}' | httpx -silent -mc 200,301,302,403,401 -timeout 5 -t 10 2>/dev/null",
            timeout=90
        )
        live = [h.strip() for h in out.strip().split("\n") if h.strip()] if code == 0 else []
        self.log(f"    httpx: {len(live)} live hosts")
        return live

    def nmap_scan(self, target: str, scan_type: str = "quick") -> str:
        """Nmap port scan."""
        self.log(f"  [NMAP] {target} ({scan_type})")
        if scan_type == "quick":
            cmd = f"nmap -sV -sC --top-ports 100 -T4 --max-retries 2 --host-timeout 60s {target} 2>/dev/null"
        elif scan_type == "web":
            cmd = f"nmap -sV -p 80,443,8080,8443,8000,3000,9090 -T4 --max-retries 2 {target} 2>/dev/null"
        else:
            cmd = f"nmap -sV --top-ports 1000 -T3 --max-retries 2 --host-timeout 120s {target} 2>/dev/null"
        
        out, _, _ = self.ssh_run(cmd, timeout=180)
        domain = target.replace("https://", "").replace("http://", "").split("/")[0]
        self.save_result(domain, f"nmap_{scan_type}", out)
        return out

    def whatweb_scan(self, url: str) -> str:
        """Technology detection."""
        self.log(f"  [WHATWEB] {url}")
        out, _, _ = self.ssh_run(f"whatweb -a 3 {url} 2>/dev/null", timeout=30)
        return out

    def nuclei_scan(self, targets: list[str]) -> str:
        """Nuclei vulnerability scanner."""
        if not targets:
            return ""
        self.log(f"  [NUCLEI] Scanning {len(targets)} targets...")
        targets_str = "\\n".join(targets[:50])
        out, _, _ = self.ssh_run(
            f"echo -e '{targets_str}' | nuclei -silent -severity low,medium,high,critical -t cves/ -t exposures/ -t misconfiguration/ -c 5 -timeout 10 -rl 10 2>/dev/null | head -200",
            timeout=300
        )
        self.save_result("all", "nuclei", out)
        self.log(f"    nuclei findings: {len(out.strip().split(chr(10))) if out.strip() else 0}")
        return out

    # ==================== AI ANALYSIS ====================

    async def ai_analyze(self, domain: str, data: dict) -> str:
        """Let AI analyze the findings and suggest next steps."""
        prompt = f"""You are an expert bug bounty hunter analyzing reconnaissance data for {domain}.
This is part of the Vodafone Bug Bounty Program (HackerOne).

RECONNAISSANCE DATA:
- Subdomains found: {len(data.get('subdomains', []))}
- Live hosts: {len(data.get('live_hosts', []))}
- Wayback URLs: {len(data.get('wayback_urls', []))}

SUBDOMAINS (first 50):
{chr(10).join(data.get('subdomains', [])[:50])}

LIVE HOSTS:
{chr(10).join(data.get('live_hosts', [])[:30])}

NMAP RESULTS:
{data.get('nmap', 'N/A')[:3000]}

NUCLEI FINDINGS:
{data.get('nuclei', 'N/A')[:2000]}

WAYBACK URLs (interesting ones - params, api, admin):
{chr(10).join([u for u in data.get('wayback_urls', []) if any(k in u.lower() for k in ['api', 'admin', 'login', 'upload', 'token', 'key', 'pass', 'auth', 'config', 'backup', 'debug', '.env', '.git', 'swagger', 'graphql'])][:50])}

WHATWEB:
{data.get('whatweb', 'N/A')[:1000]}

Analyze the data and provide:
1. CRITICAL FINDINGS - any immediate vulnerabilities or exposures
2. INTERESTING TARGETS - subdomains/endpoints worth deeper investigation
3. TECHNOLOGY STACK - identified technologies and potential attack vectors
4. RECOMMENDED NEXT STEPS - specific tests to run
5. POTENTIAL BUG BOUNTY SUBMISSIONS - what could be reported

Be specific, actionable, and focus on realistic bugs.
Respond in Turkish.
"""
        try:
            response = await self.ai.chat(prompt)
            return response
        except Exception as e:
            return f"AI analysis failed: {e}"

    # ==================== ORCHESTRATION ====================

    def scan_domain(self, domain: str, depth: str = "full") -> dict:
        """Full scan pipeline for a single domain."""
        self.log(f"\n{'='*60}")
        self.log(f"SCANNING: {domain} (depth={depth})")
        self.log(f"{'='*60}")

        data = {"domain": domain, "timestamp": datetime.now().isoformat()}

        # Phase 1: Passive Recon
        self.log(f"\n[PHASE 1] Passive Recon - {domain}")
        data["subdomains"] = self.subdomain_enum(domain)
        data["whois"] = self.whois_lookup(domain)
        data["dns"] = self.dns_recon(domain)
        data["wayback_urls"] = self.wayback_urls(domain)
        data["harvester"] = self.theharvester(domain)

        # Phase 2: Active Probing
        if depth in ("full", "active"):
            self.log(f"\n[PHASE 2] Active Probing - {domain}")
            data["live_hosts"] = self.httpx_probe(data["subdomains"])

            # Scan main domain
            data["nmap"] = self.nmap_scan(domain, "web")

            # WhatWeb on live hosts (first 10)
            whatweb_results = []
            for host in data["live_hosts"][:10]:
                result = self.whatweb_scan(host)
                whatweb_results.append(f"{host}: {result}")
            data["whatweb"] = "\n".join(whatweb_results)

        # Phase 3: Vulnerability Scanning
        if depth == "full" and data.get("live_hosts"):
            self.log(f"\n[PHASE 3] Vulnerability Scanning - {domain}")
            data["nuclei"] = self.nuclei_scan(data["live_hosts"][:30])

        return data

    async def run_full_scan(self, priority: str = "high"):
        """Run the complete bug bounty scan."""
        self.log("=" * 60)
        self.log("VODAFONE BUG BOUNTY SCANNER")
        self.log(f"Scan ID: {self.scan_id}")
        self.log(f"Priority: {priority}")
        self.log("=" * 60)

        # Select targets
        if priority == "high":
            domains = TARGETS["high_priority"][:3]  # Start with top 3
        elif priority == "medium":
            domains = TARGETS["high_priority"] + TARGETS["medium_priority"][:5]
        else:
            domains = ALL_DOMAINS

        self.log(f"\nTargets: {len(domains)} domains")
        for d in domains:
            self.log(f"  - {d}")

        # Verify Kali connection
        if not self.ssh.connect():
            self.log("[ERROR] Cannot connect to Kali VM!")
            return

        self.log(f"\n[OK] Connected to Kali VM at {self.config.ssh.host}")

        # Scan each domain
        all_data = {}
        for domain in domains:
            try:
                data = self.scan_domain(domain, depth="full")
                all_data[domain] = data
                self.findings[domain] = data

                # AI Analysis after each domain
                self.log(f"\n[AI] Analyzing {domain}...")
                analysis = await self.ai_analyze(domain, data)
                data["ai_analysis"] = analysis
                self.save_result(domain, "ai_analysis", analysis)
                self.log(f"\n{'='*40}")
                self.log(f"AI ANALYSIS - {domain}")
                self.log(f"{'='*40}")
                print(analysis[:3000])

            except Exception as e:
                self.log(f"[ERROR] {domain}: {e}")
                all_data[domain] = {"error": str(e)}

        # Save full report
        report_path = self.results_dir / self.scan_id / "full_report.json"
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(all_data, f, indent=2, ensure_ascii=False, default=str)

        self.log(f"\n{'='*60}")
        self.log(f"SCAN COMPLETE")
        self.log(f"Results saved to: {report_path}")
        self.log(f"{'='*60}")

        # Final AI summary
        self.log("\n[AI] Generating final summary...")
        summary_prompt = f"""Tüm Vodafone tarama sonuçlarını özetle.
Taranan domainler: {', '.join(domains)}
Toplam subdomain: {sum(len(d.get('subdomains', [])) for d in all_data.values())}
Toplam live host: {sum(len(d.get('live_hosts', [])) for d in all_data.values())}
Nuclei bulguları: {sum(len(d.get('nuclei', '').strip().split(chr(10))) for d in all_data.values() if d.get('nuclei'))}

Her domain için en önemli bulguları listele ve bir sonraki adımları öner.
Bug bounty raporuna yazılabilecek potansiyel bulgular neler?
"""
        final_summary = await self.ai.chat(summary_prompt)
        self.save_result("all", "final_summary", final_summary)
        print(f"\n{'='*60}")
        print("FINAL AI SUMMARY")
        print(f"{'='*60}")
        print(final_summary)

        return all_data


async def main():
    scanner = VodafoneBBScanner()
    await scanner.run_full_scan(priority="high")


if __name__ == "__main__":
    asyncio.run(main())
