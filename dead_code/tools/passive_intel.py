"""
Passive Intelligence Gathering Tool.

Capabilities:
  - Certificate Transparency (CT) log monitoring
  - DNS zone transfer testing
  - SPF/DKIM/DMARC policy analysis
  - GitHub/GitLab secret scanning
  - Shodan & Censys query integration
  - WHOIS enrichment
  - Email harvesting
  - Subdomain enumeration via passive sources
  - Google dorking
  - Wayback Machine URL extraction
"""
import json
import logging
import re
from typing import Optional

from agenticscanner.tools.base import BaseTool, ToolResult

logger = logging.getLogger(__name__)


class PassiveIntelTool(BaseTool):
    """Passive intelligence gathering — no active scanning of target."""

    name = "passive_intel_tool"
    description = "Passive OSINT: CT logs, DNS, email security, secret scanning"
    binary_name = "curl"

    def ct_log_search(self, domain: str) -> ToolResult:
        """
        Search Certificate Transparency logs for subdomains.
        Uses crt.sh API.
        """
        url = f"https://crt.sh/?q=%25.{domain}&output=json"
        cmd = ["curl", "-s", "--max-time", "30", url]
        result = self._run_command(cmd, timeout=35)

        if result.success:
            result.parsed_data = self._parse_ct_logs(result.stdout, domain)

        return result

    def dns_zone_transfer(self, domain: str) -> ToolResult:
        """
        Attempt DNS zone transfer (AXFR).
        """
        # First get nameservers
        ns_cmd = ["dig", "+short", "NS", domain]
        ns_result = self._run_command(ns_cmd, timeout=15)

        nameservers = [
            ns.strip().rstrip(".")
            for ns in ns_result.stdout.strip().split("\n")
            if ns.strip()
        ]

        results = {"nameservers": nameservers, "zone_transfer": []}

        for ns in nameservers[:5]:
            cmd = ["dig", f"@{ns}", domain, "AXFR", "+noall", "+answer"]
            axfr_result = self._run_command(cmd, timeout=20)

            if axfr_result.success and len(axfr_result.stdout.strip()) > 50:
                records = self._parse_dns_records(axfr_result.stdout)
                results["zone_transfer"].append({
                    "nameserver": ns,
                    "successful": True,
                    "records": records,
                    "record_count": len(records),
                })
            else:
                results["zone_transfer"].append({
                    "nameserver": ns,
                    "successful": False,
                })

        results["vulnerable"] = any(
            zt["successful"] for zt in results["zone_transfer"]
        )

        return ToolResult(
            tool_name=self.name,
            command=f"zone_transfer {domain}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def email_security_check(self, domain: str) -> ToolResult:
        """
        Check SPF, DKIM, and DMARC records for email security posture.
        """
        results = {"domain": domain, "findings": []}

        # SPF
        cmd = ["dig", "+short", "TXT", domain]
        spf_result = self._run_command(cmd, timeout=10)
        spf_records = [
            line.strip().strip('"')
            for line in spf_result.stdout.split("\n")
            if "v=spf1" in line.lower()
        ]
        if spf_records:
            spf = spf_records[0]
            results["spf"] = {
                "exists": True,
                "record": spf,
                "all_policy": self._extract_spf_policy(spf),
            }
            if "+all" in spf:
                results["findings"].append({
                    "type": "spf_permissive",
                    "severity": "high",
                    "detail": "SPF uses +all (permits all senders)",
                })
            elif "~all" in spf:
                results["findings"].append({
                    "type": "spf_softfail",
                    "severity": "medium",
                    "detail": "SPF uses ~all (soft fail — emails may still be delivered)",
                })
        else:
            results["spf"] = {"exists": False}
            results["findings"].append({
                "type": "no_spf",
                "severity": "high",
                "detail": "No SPF record found — domain can be spoofed",
            })

        # DMARC
        cmd = ["dig", "+short", "TXT", f"_dmarc.{domain}"]
        dmarc_result = self._run_command(cmd, timeout=10)
        dmarc_records = [
            line.strip().strip('"')
            for line in dmarc_result.stdout.split("\n")
            if "v=dmarc1" in line.lower()
        ]
        if dmarc_records:
            dmarc = dmarc_records[0]
            policy = re.search(r"p=(\w+)", dmarc)
            results["dmarc"] = {
                "exists": True,
                "record": dmarc,
                "policy": policy.group(1) if policy else "unknown",
            }
            if policy and policy.group(1) == "none":
                results["findings"].append({
                    "type": "dmarc_none",
                    "severity": "medium",
                    "detail": "DMARC policy is 'none' — no enforcement",
                })
        else:
            results["dmarc"] = {"exists": False}
            results["findings"].append({
                "type": "no_dmarc",
                "severity": "high",
                "detail": "No DMARC record — email spoofing likely possible",
            })

        # DKIM (check common selectors)
        dkim_selectors = ["default", "google", "selector1", "selector2", "dkim", "mail", "k1"]
        results["dkim"] = {"exists": False, "selectors_found": []}
        for selector in dkim_selectors:
            cmd = ["dig", "+short", "TXT", f"{selector}._domainkey.{domain}"]
            dkim_result = self._run_command(cmd, timeout=5)
            if "v=dkim1" in dkim_result.stdout.lower():
                results["dkim"]["exists"] = True
                results["dkim"]["selectors_found"].append(selector)

        if not results["dkim"]["exists"]:
            results["findings"].append({
                "type": "no_dkim",
                "severity": "medium",
                "detail": "No DKIM records found for common selectors",
            })

        return ToolResult(
            tool_name=self.name,
            command=f"email_security {domain}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def github_secret_scan(self, org_or_user: str,
                           github_token: Optional[str] = None) -> ToolResult:
        """
        Scan GitHub for exposed secrets, API keys, credentials.
        Uses GitHub search API.
        """
        results = {"secrets": [], "repos_checked": []}

        search_queries = [
            f"org:{org_or_user} password",
            f"org:{org_or_user} secret",
            f"org:{org_or_user} api_key",
            f"org:{org_or_user} apikey",
            f"org:{org_or_user} AWS_ACCESS_KEY",
            f"org:{org_or_user} PRIVATE_KEY",
            f"org:{org_or_user} token filename:.env",
            f"org:{org_or_user} password filename:config",
        ]

        for query in search_queries:
            encoded_query = query.replace(" ", "+")
            url = f"https://api.github.com/search/code?q={encoded_query}&per_page=5"
            cmd = [
                "curl", "-s",
                "-H", "Accept: application/vnd.github.v3+json",
            ]
            if github_token:
                cmd.extend(["-H", f"Authorization: token {github_token}"])
            cmd.append(url)

            result = self._run_command(cmd, timeout=15)

            try:
                data = json.loads(result.stdout)
                total = data.get("total_count", 0)
                if total > 0:
                    for item in data.get("items", [])[:3]:
                        results["secrets"].append({
                            "query": query,
                            "repository": item.get("repository", {}).get("full_name", ""),
                            "path": item.get("path", ""),
                            "html_url": item.get("html_url", ""),
                        })
            except json.JSONDecodeError:
                continue

        results["total_secrets_found"] = len(results["secrets"])

        return ToolResult(
            tool_name=self.name,
            command=f"github_secret_scan {org_or_user}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def shodan_lookup(self, target: str,
                      api_key: Optional[str] = None) -> ToolResult:
        """
        Query Shodan for host information.
        """
        if not api_key:
            return ToolResult(
                tool_name=self.name,
                command=f"shodan_lookup {target}",
                stdout='{"error": "No Shodan API key provided"}',
                stderr="",
                return_code=0,
                execution_time=0,
                success=False,
                parsed_data={"error": "No API key"},
            )

        url = f"https://api.shodan.io/shodan/host/{target}?key={api_key}"
        cmd = ["curl", "-s", url]
        result = self._run_command(cmd, timeout=15)

        if result.success:
            try:
                data = json.loads(result.stdout)
                result.parsed_data = {
                    "ip": data.get("ip_str", ""),
                    "os": data.get("os", ""),
                    "ports": data.get("ports", []),
                    "vulns": data.get("vulns", []),
                    "hostnames": data.get("hostnames", []),
                    "org": data.get("org", ""),
                    "isp": data.get("isp", ""),
                    "services": [
                        {
                            "port": s.get("port"),
                            "transport": s.get("transport"),
                            "product": s.get("product", ""),
                            "version": s.get("version", ""),
                        }
                        for s in data.get("data", [])[:20]
                    ],
                }
            except json.JSONDecodeError:
                result.parsed_data = {"raw": result.stdout[:2000]}

        return result

    def google_dork(self, domain: str,
                    custom_dorks: Optional[list[str]] = None) -> ToolResult:
        """
        Generate Google dork queries for the target domain.
        Returns pre-built search URLs (does not actively query Google).
        """
        dorks = custom_dorks or [
            f'site:{domain} filetype:pdf',
            f'site:{domain} filetype:xls OR filetype:xlsx',
            f'site:{domain} filetype:doc OR filetype:docx',
            f'site:{domain} filetype:sql',
            f'site:{domain} filetype:env',
            f'site:{domain} filetype:log',
            f'site:{domain} filetype:bak',
            f'site:{domain} filetype:conf OR filetype:cfg',
            f'site:{domain} inurl:admin',
            f'site:{domain} inurl:login',
            f'site:{domain} inurl:api',
            f'site:{domain} intitle:"index of"',
            f'site:{domain} "password" OR "passwd" OR "credentials"',
            f'site:{domain} "api_key" OR "apikey" OR "api-key"',
            f'site:{domain} inurl:wp-content',
            f'site:{domain} ext:php inurl:?',
            f'"{domain}" password filetype:txt',
            f'"{domain}" inurl:gitlab OR inurl:jenkins',
        ]

        results = []
        for dork in dorks:
            import urllib.parse
            search_url = f"https://www.google.com/search?q={urllib.parse.quote(dork)}"
            results.append({
                "dork": dork,
                "search_url": search_url,
            })

        return ToolResult(
            tool_name=self.name,
            command=f"google_dork {domain}",
            stdout=json.dumps({"dorks": results, "count": len(results)}, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data={"dorks": results},
        )

    def wayback_urls(self, domain: str) -> ToolResult:
        """
        Extract historical URLs from Web Archive (Wayback Machine).
        """
        url = f"https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=500"
        cmd = ["curl", "-s", "--max-time", "30", url]
        result = self._run_command(cmd, timeout=35)

        if result.success:
            result.parsed_data = self._parse_wayback(result.stdout, domain)

        return result

    def whois_lookup(self, domain: str) -> ToolResult:
        """Perform WHOIS lookup for domain registration info."""
        cmd = ["whois", domain]
        result = self._run_command(cmd, timeout=15)

        if result.success:
            result.parsed_data = self._parse_whois(result.stdout)

        return result

    def full_passive_scan(self, domain: str) -> ToolResult:
        """Run all passive intelligence gathering."""
        all_results = {}

        tests = [
            ("ct_logs", lambda: self.ct_log_search(domain)),
            ("zone_transfer", lambda: self.dns_zone_transfer(domain)),
            ("email_security", lambda: self.email_security_check(domain)),
            ("wayback", lambda: self.wayback_urls(domain)),
            ("whois", lambda: self.whois_lookup(domain)),
            ("google_dorks", lambda: self.google_dork(domain)),
        ]

        for name, fn in tests:
            try:
                result = fn()
                all_results[name] = result.parsed_data or {}
            except Exception as e:
                all_results[name] = {"error": str(e)}

        findings = []
        ct_data = all_results.get("ct_logs", {})
        if ct_data.get("subdomains"):
            findings.append(f"{len(ct_data['subdomains'])} subdomains from CT logs")
        if all_results.get("zone_transfer", {}).get("vulnerable"):
            findings.append("DNS Zone Transfer VULNERABLE")
        email = all_results.get("email_security", {})
        if email.get("findings"):
            findings.extend([f["detail"] for f in email["findings"]])

        all_results["summary"] = {
            "findings": findings,
            "finding_count": len(findings),
        }

        return ToolResult(
            tool_name=self.name,
            command=f"full_passive_scan {domain}",
            stdout=json.dumps(all_results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=all_results,
        )

    # ---- Parsers ----

    def _parse_ct_logs(self, stdout: str, domain: str) -> dict:
        """Parse crt.sh JSON response."""
        try:
            data = json.loads(stdout)
            subdomains = set()
            for entry in data:
                name = entry.get("name_value", "")
                for line in name.split("\n"):
                    line = line.strip().lower()
                    if line.endswith(domain.lower()) and "*" not in line:
                        subdomains.add(line)
            return {
                "subdomains": sorted(subdomains),
                "count": len(subdomains),
                "total_certs": len(data),
            }
        except (json.JSONDecodeError, TypeError):
            return {"subdomains": [], "count": 0, "error": "Parse failed"}

    def _parse_dns_records(self, stdout: str) -> list[dict]:
        """Parse DNS zone transfer output."""
        records = []
        for line in stdout.strip().split("\n"):
            parts = line.split()
            if len(parts) >= 5:
                records.append({
                    "name": parts[0],
                    "ttl": parts[1],
                    "class": parts[2],
                    "type": parts[3],
                    "value": " ".join(parts[4:]),
                })
        return records

    def _extract_spf_policy(self, spf: str) -> str:
        """Extract the 'all' policy from SPF record."""
        if "+all" in spf:
            return "pass_all"
        if "~all" in spf:
            return "softfail"
        if "-all" in spf:
            return "hardfail"
        if "?all" in spf:
            return "neutral"
        return "unknown"

    def _parse_wayback(self, stdout: str, domain: str) -> dict:
        """Parse Wayback Machine CDX API response."""
        try:
            data = json.loads(stdout)
            # First row is header
            urls = [row[0] for row in data[1:] if row] if len(data) > 1 else []
            return {
                "urls": urls[:500],
                "count": len(urls),
                "unique_paths": len(set(
                    re.sub(r'[?#].*', '', u) for u in urls
                )),
            }
        except (json.JSONDecodeError, IndexError):
            return {"urls": [], "count": 0}

    def _parse_whois(self, stdout: str) -> dict:
        """Parse WHOIS output for key fields."""
        fields = {}
        patterns = {
            "registrar": r"Registrar:\s*(.+)",
            "creation_date": r"Creation Date:\s*(.+)",
            "expiry_date": r"(?:Registry Expiry|Expiration) Date:\s*(.+)",
            "registrant_org": r"Registrant Organization:\s*(.+)",
            "registrant_country": r"Registrant Country:\s*(.+)",
            "name_servers": r"Name Server:\s*(.+)",
        }
        for key, pattern in patterns.items():
            matches = re.findall(pattern, stdout, re.IGNORECASE)
            if matches:
                fields[key] = matches if key == "name_servers" else matches[0].strip()

        return fields
