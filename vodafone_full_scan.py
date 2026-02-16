"""
Vodafone Bug Bounty - FULL Comprehensive Scan
ALL domains, ALL tests, NOTHING skipped.
Uses Kali VM tools via SSH + AI analysis with proper fallback.
"""
import asyncio
import json
import os
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from agenticscanner.tools.ssh_executor import SSHExecutor, SSHConfig
from agenticscanner.ai.provider import AIProvider
from agenticscanner.config import AppConfig


# ============================================================
# ALL VODAFONE BUG BOUNTY SCOPE DOMAINS (66 domains)
# ============================================================
ALL_DOMAINS = [
    # High priority (most reports)
    "vodafone.com",
    "vodacom.co.za",
    "vodafone.pt",
    "vodafone.it",
    "vodafone.de",
    "vodafone.es",
    "vodafone.co.uk",
    "vodafone.gr",
    "vodafoneempresa.es",
    "vodafone.ro",
    "vodafone.com.tr",
    "vodafone.cz",
    "vodacom.co.tz",
    "voxi.co.uk",
    "vodafone-ip.de",
    "lowi.es",
    "abcom.al",
    "automotive.vodafone.com",
    "oitsimcontrol.safaricom.co.ke",
    # Medium priority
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
    "vnd.it",
    "vm.co.mz",
    "vfpt.pt",
    "vcol.co.uk",
    "vantagetowers.com",
    "upc.hu",
    "upc.cz",
    "unitymedia.de",
    "m-pesa.com",
    "m-pesa.co.tz",
    # Securenet domains
    "securenet.vodafone.it",
    "securenet.vodafone.ie",
    "securenet.vodafone.es",
    "securenet.vodafone.de",
    "securenet.vodafone.com",
    # Other subdomains
    "onenumber.vodafone.com",
    "my.vodafone.al",
    "my.upc.cz",
    "mobile.securenet.vodafone.gr",
    "mobile.securenet.vodafone.es",
    "mobile.securenet.vodafone.com",
    "iotportal.vodafone.com",
    "iot.vodafoneinnovus.com",
    "iot.vodafone.tr",
    "iot.vodafone.swisscom.ch",
    "iot.vodafone.ro",
    "iot.vodafone.gr",
    "iot.vodafone.al",
    "iot.vm.co.mz",
    "dsl.vodafone.de",
    "ayudavodafone.es",
    "automotive.vodafone.it",
    "automotive.vodafone.es",
    "automotive.vodafone.de",
    "automotive.vodafone.co.uk",
]


class FullVodafoneScan:
    """Complete bug bounty scanner - leaves nothing unchecked."""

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
        self.scan_id = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.base_dir = Path(f"./reports/vodafone_full_{self.scan_id}")
        self.base_dir.mkdir(parents=True, exist_ok=True)
        self.all_results = {}
        self.log_file = open(self.base_dir / "scan.log", "w", encoding="utf-8")

    def log(self, msg: str):
        ts = datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        print(line)
        self.log_file.write(line + "\n")
        self.log_file.flush()

    def save(self, domain: str, tool: str, data: str) -> Path:
        safe = domain.replace(".", "_").replace("*", "star")
        d = self.base_dir / safe
        d.mkdir(parents=True, exist_ok=True)
        p = d / f"{tool}.txt"
        p.write_text(data, encoding="utf-8")
        return p

    def ssh_run(self, cmd: str, timeout: int = 120) -> tuple[str, str, int]:
        return self.ssh.execute(cmd, timeout=timeout)

    # ============================================================
    # 1. SUBDOMAIN ENUMERATION
    # ============================================================
    def enum_subdomains(self, domain: str) -> list[str]:
        self.log(f"  [1/10] SUBDOMAIN ENUM: {domain}")
        all_subs = set()

        # subfinder
        out, _, c = self.ssh_run(f"subfinder -d {domain} -silent -t 5 -timeout 30 2>/dev/null", 90)
        if c == 0:
            subs = [s.strip() for s in out.strip().split("\n") if s.strip()]
            all_subs.update(subs)
            self.log(f"         subfinder: {len(subs)}")

        # amass passive
        out, _, c = self.ssh_run(f"amass enum -passive -d {domain} -timeout 2 2>/dev/null | head -500", 120)
        if c == 0:
            subs = [s.strip() for s in out.strip().split("\n") if s.strip()]
            all_subs.update(subs)
            self.log(f"         amass: {len(subs)}")

        self.save(domain, "01_subdomains", "\n".join(sorted(all_subs)))
        self.log(f"         TOTAL: {len(all_subs)} subdomains")
        return sorted(all_subs)

    # ============================================================
    # 2. DNS RECON
    # ============================================================
    def dns_recon(self, domain: str) -> str:
        self.log(f"  [2/10] DNS RECON: {domain}")
        out, _, _ = self.ssh_run(
            f"dnsrecon -d {domain} -t std -n 8.8.8.8 --lifetime 10 2>/dev/null | head -100", 90
        )
        self.save(domain, "02_dnsrecon", out)
        return out

    # ============================================================
    # 3. WHOIS
    # ============================================================
    def whois(self, domain: str) -> str:
        self.log(f"  [3/10] WHOIS: {domain}")
        out, _, _ = self.ssh_run(f"whois {domain} 2>/dev/null | head -100", 30)
        self.save(domain, "03_whois", out)
        return out

    # ============================================================
    # 4. THEHARVESTER
    # ============================================================
    def harvester(self, domain: str) -> str:
        self.log(f"  [4/10] THEHARVESTER: {domain}")
        out, _, _ = self.ssh_run(
            f"theHarvester -d {domain} -b anubis,certspotter,crtsh,hackertarget,rapiddns,urlscan -l 200 2>/dev/null | tail -100",
            120
        )
        self.save(domain, "04_theharvester", out)
        return out

    # ============================================================
    # 5. WAYBACK URLS
    # ============================================================
    def wayback(self, domain: str) -> list[str]:
        self.log(f"  [5/10] WAYBACK URLS: {domain}")
        out, _, c = self.ssh_run(f"echo {domain} | waybackurls 2>/dev/null | sort -u | head -1000", 120)
        urls = [u.strip() for u in out.strip().split("\n") if u.strip()] if c == 0 else []
        self.save(domain, "05_wayback_urls", "\n".join(urls))
        self.log(f"         {len(urls)} URLs")
        return urls

    # ============================================================
    # 6. HTTPX LIVE HOST PROBE
    # ============================================================
    def httpx_probe(self, domain: str, subdomains: list[str]) -> list[str]:
        self.log(f"  [6/10] HTTPX PROBE: {len(subdomains)} subs")
        if not subdomains:
            return []
        # Write subs to temp file on kali
        sub_list = "\n".join(subdomains[:500])
        self.ssh_run(f"cat > /tmp/subs_{domain.replace('.','_')}.txt << 'SUBS_EOF'\n{sub_list}\nSUBS_EOF", 10)
        out, _, c = self.ssh_run(
            f"cat /tmp/subs_{domain.replace('.','_')}.txt | httpx -silent -mc 200,301,302,403,401,500 -timeout 5 -t 15 2>/dev/null",
            120
        )
        live = [h.strip() for h in out.strip().split("\n") if h.strip()] if c == 0 else []
        self.save(domain, "06_live_hosts", "\n".join(live))
        self.log(f"         {len(live)} live hosts")
        return live

    # ============================================================
    # 7. NMAP PORT SCAN
    # ============================================================
    def nmap_scan(self, domain: str) -> str:
        self.log(f"  [7/10] NMAP SCAN: {domain}")
        out, _, _ = self.ssh_run(
            f"nmap -sV -sC -p 21,22,25,53,80,110,143,443,445,993,995,1433,3306,3389,5432,8080,8443,8000,8888,9090,9200,27017 "
            f"-T4 --max-retries 2 --host-timeout 60s {domain} 2>/dev/null",
            120
        )
        self.save(domain, "07_nmap", out)
        return out

    # ============================================================
    # 8. WHATWEB TECH DETECTION
    # ============================================================
    def whatweb(self, domain: str, live_hosts: list[str]) -> str:
        self.log(f"  [8/10] WHATWEB: {domain}")
        results = []
        # Main domain
        out, _, _ = self.ssh_run(f"whatweb -a 3 {domain} 2>/dev/null", 30)
        results.append(f"=== {domain} ===\n{out}")
        # Live hosts (max 15)
        for host in live_hosts[:15]:
            out, _, _ = self.ssh_run(f"whatweb -a 3 {host} 2>/dev/null", 30)
            results.append(f"=== {host} ===\n{out}")
        all_ww = "\n\n".join(results)
        self.save(domain, "08_whatweb", all_ww)
        return all_ww

    # ============================================================
    # 9. NUCLEI VULNERABILITY SCAN
    # ============================================================
    def nuclei_scan(self, domain: str, live_hosts: list[str]) -> str:
        self.log(f"  [9/10] NUCLEI VULN SCAN: {domain}")
        if not live_hosts:
            self.log(f"         No live hosts, scanning main domain only")
            live_hosts = [f"https://{domain}", f"http://{domain}"]

        targets = "\n".join(live_hosts[:50])
        self.ssh_run(f"cat > /tmp/nuclei_{domain.replace('.','_')}.txt << 'NUCLEI_EOF'\n{targets}\nNUCLEI_EOF", 10)
        out, _, _ = self.ssh_run(
            f"nuclei -l /tmp/nuclei_{domain.replace('.','_')}.txt -silent "
            f"-severity low,medium,high,critical "
            f"-t cves/ -t exposures/ -t misconfiguration/ -t technologies/ -t default-logins/ "
            f"-c 5 -timeout 10 -rl 10 2>/dev/null | head -300",
            300
        )
        self.save(domain, "09_nuclei", out)
        findings = len([l for l in out.strip().split("\n") if l.strip()]) if out.strip() else 0
        self.log(f"         {findings} findings")
        return out

    # ============================================================
    # 10. NIKTO WEB SCAN (for live hosts)
    # ============================================================
    def nikto_scan(self, domain: str, live_hosts: list[str]) -> str:
        self.log(f"  [10/10] NIKTO SCAN: {domain}")
        results = []
        # Scan up to 5 live hosts + main domain
        targets = [f"https://{domain}"] + live_hosts[:4]
        for target in targets:
            host = target.replace("https://", "").replace("http://", "").split("/")[0]
            self.log(f"          nikto -> {host}")
            out, _, _ = self.ssh_run(
                f"nikto -h {target} -maxtime 60 -Tuning x6789 -C none 2>/dev/null | head -60",
                90
            )
            results.append(f"=== {target} ===\n{out}")
        all_nikto = "\n\n".join(results)
        self.save(domain, "10_nikto", all_nikto)
        return all_nikto

    # ============================================================
    # AI ANALYSIS
    # ============================================================
    async def ai_analyze(self, domain: str, data: dict) -> str:
        self.log(f"  [AI] Analyzing {domain}...")

        interesting_urls = [u for u in data.get("wayback", []) if any(k in u.lower() for k in [
            'api', 'admin', 'login', 'upload', 'token', 'key', 'pass', 'auth',
            'config', 'backup', 'debug', '.env', '.git', 'swagger', 'graphql',
            'phpinfo', 'wp-admin', 'wp-login', 'cgi-bin', 'actuator', 'console',
            'dashboard', 'panel', 'manage', 'internal', 'staging', 'test',
            'dev', 'secret', 'private', 'download', 'export', 'dump', 'sql'
        ])][:80]

        prompt = f"""Sen uzman bir bug bounty hunter'sın. Vodafone Bug Bounty Program (HackerOne) kapsamında {domain} domain'ini analiz ediyorsun.

RECON VERİLERİ:
- Bulunan subdomain sayısı: {len(data.get('subdomains', []))}
- Canlı host sayısı: {len(data.get('live_hosts', []))}
- Wayback URL sayısı: {len(data.get('wayback', []))}

SUBDOMAIN'LER (ilk 80):
{chr(10).join(data.get('subdomains', [])[:80])}

CANLI HOST'LAR:
{chr(10).join(data.get('live_hosts', [])[:40])}

NMAP SONUÇLARI:
{data.get('nmap', 'N/A')[:3000]}

NUCLEI BULGULARI:
{data.get('nuclei', 'N/A')[:2000]}

NIKTO BULGULARI:
{data.get('nikto', 'N/A')[:2000]}

WHATWEB TEKNOLOJİ:
{data.get('whatweb', 'N/A')[:2000]}

İLGİNÇ WAYBACK URL'LERİ:
{chr(10).join(interesting_urls)}

DNS RECON:
{data.get('dns', 'N/A')[:1000]}

WHOIS:
{data.get('whois_data', 'N/A')[:1000]}

Detaylı analiz yap:
1. KRİTİK BULGULAR - Hemen raporlanabilecek zafiyet/exposure'lar
2. YÜKSEK RİSKLİ HEDEFLER - Derin test gerektiren subdomain/endpoint'ler  
3. TEKNOLOJİ HARİTASI - Tespit edilen teknolojiler ve saldırı vektörleri
4. SQL INJECTION / XSS TEST HEDEFLERİ - Parametre içeren URL'ler
5. IDOR / AUTH BYPASS POTANSİYELİ - API endpoint'leri
6. INFORMATION DISCLOSURE - Açıkta kalmış dosya/config'ler
7. SONRAKİ ADIMLAR - Spesifik testler ve araçlar
8. BUG BOUNTY RAPORU - HackerOne'a gönderilebilecek bulgular

Her bölüm için spesifik, uygulanabilir öneriler ver. Varsayımda bulunma, sadece veride gördüklerini raporla.
Türkçe cevap ver.
"""
        try:
            response = await self.ai.chat(prompt)
            self.save(domain, "11_ai_analysis", response)
            return response
        except Exception as e:
            err = f"AI analysis failed: {e}"
            self.log(f"  [AI] ERROR: {e}")
            self.save(domain, "11_ai_analysis", err)
            return err

    # ============================================================
    # FULL DOMAIN SCAN PIPELINE
    # ============================================================
    async def scan_domain(self, domain: str, index: int, total: int) -> dict:
        self.log(f"\n{'#'*60}")
        self.log(f"# [{index}/{total}] {domain}")
        self.log(f"{'#'*60}")

        data = {"domain": domain, "start": datetime.now().isoformat()}

        try:
            # 1. Subdomain enum
            data["subdomains"] = self.enum_subdomains(domain)

            # 2. DNS
            data["dns"] = self.dns_recon(domain)

            # 3. WHOIS
            data["whois_data"] = self.whois(domain)

            # 4. theHarvester
            data["harvester"] = self.harvester(domain)

            # 5. Wayback
            data["wayback"] = self.wayback(domain)

            # 6. HTTPX probe
            data["live_hosts"] = self.httpx_probe(domain, data["subdomains"])

            # 7. NMAP
            data["nmap"] = self.nmap_scan(domain)

            # 8. WhatWeb
            data["whatweb"] = self.whatweb(domain, data["live_hosts"])

            # 9. Nuclei
            data["nuclei"] = self.nuclei_scan(domain, data["live_hosts"])

            # 10. Nikto
            data["nikto"] = self.nikto_scan(domain, data["live_hosts"])

            # AI Analysis
            data["ai_analysis"] = await self.ai_analyze(domain, data)
            self.log(f"\n--- AI ANALYSIS: {domain} ---")
            print(data["ai_analysis"][:2000])

        except Exception as e:
            self.log(f"  [ERROR] {domain}: {e}")
            data["error"] = str(e)

        data["end"] = datetime.now().isoformat()
        return data

    # ============================================================
    # MAIN ORCHESTRATOR
    # ============================================================
    async def run(self):
        self.log("=" * 60)
        self.log("VODAFONE BUG BOUNTY - FULL COMPREHENSIVE SCAN")
        self.log(f"Scan ID: {self.scan_id}")
        self.log(f"Total domains: {len(ALL_DOMAINS)}")
        self.log(f"Output: {self.base_dir}")
        self.log("=" * 60)

        # Verify Kali
        if not self.ssh.connect():
            self.log("[FATAL] Cannot connect to Kali VM!")
            return
        self.log("[OK] Kali VM connected")

        # Verify tools
        info = self.ssh.test_connection()
        self.log(f"[OK] {info['tools_available']}/{info['tools_total']} tools available")
        self.log(f"[OK] AI providers: {', '.join(self.ai.available_providers)}")
        self.log("")

        # Scan ALL domains
        total = len(ALL_DOMAINS)
        for i, domain in enumerate(ALL_DOMAINS, 1):
            try:
                data = await self.scan_domain(domain, i, total)
                self.all_results[domain] = data

                # Save intermediate results every 5 domains
                if i % 5 == 0:
                    self._save_progress(i, total)

            except Exception as e:
                self.log(f"[CRITICAL ERROR] {domain}: {e}")
                self.all_results[domain] = {"error": str(e)}

        # Final save
        self._save_progress(total, total)

        # Final AI summary
        self.log(f"\n{'='*60}")
        self.log("GENERATING FINAL AI SUMMARY...")
        self.log(f"{'='*60}")

        stats = {
            "domains_scanned": len(self.all_results),
            "total_subdomains": sum(len(d.get("subdomains", [])) for d in self.all_results.values()),
            "total_live_hosts": sum(len(d.get("live_hosts", [])) for d in self.all_results.values()),
            "total_wayback_urls": sum(len(d.get("wayback", [])) for d in self.all_results.values()),
            "domains_with_nuclei_findings": sum(
                1 for d in self.all_results.values()
                if d.get("nuclei", "").strip()
            ),
        }

        domains_summary = []
        for domain, data in self.all_results.items():
            nuclei_count = len([l for l in data.get("nuclei", "").strip().split("\n") if l.strip()]) if data.get("nuclei") else 0
            domains_summary.append(
                f"- {domain}: {len(data.get('subdomains',[]))} sub, "
                f"{len(data.get('live_hosts',[]))} live, "
                f"{nuclei_count} nuclei"
            )

        summary_prompt = f"""Vodafone Bug Bounty tam tarama tamamlandı. Sonuçları özetle:

İSTATİSTİKLER:
{json.dumps(stats, indent=2)}

DOMAIN ÖZETLERİ:
{chr(10).join(domains_summary)}

Her domain için AI analizlerindeki en önemli bulguları derle.
Hangi domain'lerde kritik bulgular var?
HackerOne'a raporlanabilecek bulgular neler?
Bir sonraki adımlar ne olmalı?
Türkçe ve detaylı cevap ver.
"""
        try:
            final = await self.ai.chat(summary_prompt)
            self.save("_FINAL", "summary", final)
            self.log("\n" + "=" * 60)
            self.log("FINAL SUMMARY")
            self.log("=" * 60)
            print(final)
        except Exception as e:
            self.log(f"Final summary failed: {e}")

        self.log(f"\n[DONE] All results saved to: {self.base_dir}")
        self.log_file.close()

    def _save_progress(self, current: int, total: int):
        self.log(f"\n[SAVE] Progress: {current}/{total} domains scanned")
        report = self.base_dir / "full_report.json"
        with open(report, "w", encoding="utf-8") as f:
            json.dump(self.all_results, f, indent=2, ensure_ascii=False, default=str)


async def main():
    scanner = FullVodafoneScan()
    await scanner.run()

if __name__ == "__main__":
    asyncio.run(main())
