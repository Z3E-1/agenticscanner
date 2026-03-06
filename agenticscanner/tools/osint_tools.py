"""
OSINT and Reconnaissance tools - Subfinder, Amass, theHarvester, DNSRecon, Whois.
"""
import json
import shlex
from typing import Optional
from .base import BaseTool, ToolResult


class SubfinderTool(BaseTool):
    name = "subfinder"
    description = "Fast passive subdomain enumeration"
    binary_name = "subfinder"

    def enumerate(self, domain: str, threads: int = 30) -> ToolResult:
        cmd = ["subfinder", "-d", domain, "-t", str(threads), "-silent"]
        result = self._run_command(cmd, timeout=300)
        if result.success:
            subdomains = [s.strip() for s in result.stdout.strip().split("\n") if s.strip()]
            result.parsed_data = {"subdomains": subdomains, "count": len(subdomains)}
        return result

    def recursive(self, domain: str) -> ToolResult:
        cmd = ["subfinder", "-d", domain, "-recursive", "-silent"]
        result = self._run_command(cmd, timeout=600)
        if result.success:
            subdomains = [s.strip() for s in result.stdout.strip().split("\n") if s.strip()]
            result.parsed_data = {"subdomains": subdomains, "count": len(subdomains)}
        return result


class AmassTool(BaseTool):
    name = "amass"
    description = "In-depth DNS enumeration and network mapping"
    binary_name = "amass"

    def enum_passive(self, domain: str) -> ToolResult:
        cmd = ["amass", "enum", "-passive", "-d", domain]
        return self._run_command(cmd, timeout=600)

    def enum_active(self, domain: str) -> ToolResult:
        cmd = ["amass", "enum", "-active", "-d", domain, "-brute"]
        return self._run_command(cmd, timeout=900)


class TheHarvesterTool(BaseTool):
    name = "theharvester"
    description = "Email, subdomain, and name harvester from public sources"
    binary_name = "theHarvester"

    def harvest(
        self,
        domain: str,
        sources: str = "google,bing,duckduckgo,crtsh,rapiddns,subdomainfinder",
        limit: int = 500,
    ) -> ToolResult:
        cmd = [
            "theHarvester",
            "-d", domain,
            "-b", sources,
            "-l", str(limit),
        ]
        return self._run_command(cmd, timeout=300)


class DNSReconTool(BaseTool):
    name = "dnsrecon"
    description = "DNS enumeration and zone transfer testing"
    binary_name = "dnsrecon"

    def standard(self, domain: str) -> ToolResult:
        cmd = ["dnsrecon", "-d", domain, "-t", "std"]
        return self._run_command(cmd, timeout=120)

    def zone_transfer(self, domain: str) -> ToolResult:
        cmd = ["dnsrecon", "-d", domain, "-t", "axfr"]
        return self._run_command(cmd, timeout=60)

    def brute_force(self, domain: str, wordlist: str = "") -> ToolResult:
        cmd = ["dnsrecon", "-d", domain, "-t", "brt"]
        if wordlist:
            cmd.extend(["-D", wordlist])
        return self._run_command(cmd, timeout=300)


class WhoisTool(BaseTool):
    name = "whois"
    description = "Domain/IP WHOIS lookup"
    binary_name = "whois"

    def lookup(self, target: str) -> ToolResult:
        cmd = ["whois", target]
        return self._run_command(cmd, timeout=30)


class WayfindTool(BaseTool):
    name = "waybackurls"
    description = "Fetch URLs from the Wayback Machine"
    binary_name = "waybackurls"

    def fetch(self, domain: str) -> ToolResult:
        # waybackurls reads from stdin normally, but we use echo pipe
        safe_domain = shlex.quote(domain)
        cmd = ["bash", "-c", f"echo {safe_domain} | waybackurls"]
        result = self._run_command(cmd, timeout=120)
        if result.success:
            urls = [u.strip() for u in result.stdout.strip().split("\n") if u.strip()]
            result.parsed_data = {"urls": urls, "count": len(urls)}
        return result


class NucleiTool(BaseTool):
    name = "nuclei"
    description = "Fast vulnerability scanner based on templates"
    binary_name = "nuclei"

    def scan(self, target: str, severity: str = "critical,high,medium") -> ToolResult:
        cmd = [
            "nuclei", "-u", target,
            "-severity", severity,
            "-silent",
        ]
        return self._run_command(cmd, timeout=600)

    def scan_with_templates(self, target: str, templates: str) -> ToolResult:
        cmd = [
            "nuclei", "-u", target,
            "-t", templates,
            "-silent",
        ]
        return self._run_command(cmd, timeout=600)

    def scan_list(self, target_file: str, severity: str = "critical,high") -> ToolResult:
        cmd = [
            "nuclei", "-l", target_file,
            "-severity", severity,
            "-silent",
        ]
        return self._run_command(cmd, timeout=900)


class HttpxTool(BaseTool):
    name = "httpx"
    description = "HTTP probing and technology detection"
    binary_name = "httpx"

    def probe(self, target_file: str) -> ToolResult:
        cmd = [
            "httpx", "-l", target_file,
            "-status-code", "-title", "-tech-detect",
            "-follow-redirects",
            "-silent",
        ]
        return self._run_command(cmd, timeout=300)

    def probe_single(self, target: str) -> ToolResult:
        safe_target = shlex.quote(target)
        cmd = [
            "bash", "-c",
            f"echo {safe_target} | httpx -status-code -title -tech-detect -follow-redirects -silent"
        ]
        return self._run_command(cmd, timeout=60)
