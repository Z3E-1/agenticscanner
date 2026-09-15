"""
Full Reconnaissance Module - Orchestrates all recon phases.
Passive -> Active -> Web -> OSINT
"""
import asyncio
import json
import logging
from typing import Optional
from dataclasses import dataclass, field
from datetime import datetime

logger = logging.getLogger(__name__)


@dataclass
class ReconResult:
    """Structured reconnaissance results."""
    target: str
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    whois_data: dict = field(default_factory=dict)
    dns_records: dict = field(default_factory=dict)
    subdomains: list[str] = field(default_factory=list)
    open_ports: list[dict] = field(default_factory=list)
    services: list[dict] = field(default_factory=list)
    technologies: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    directories: list[dict] = field(default_factory=list)
    security_headers: dict = field(default_factory=dict)
    wayback_urls: list[str] = field(default_factory=list)
    vulnerabilities: list[dict] = field(default_factory=list)
    os_detection: str = ""
    raw_outputs: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "timestamp": self.timestamp,
            "whois_data": self.whois_data,
            "dns_records": self.dns_records,
            "subdomains": self.subdomains,
            "open_ports": self.open_ports,
            "services": self.services,
            "technologies": self.technologies,
            "emails": self.emails,
            "directories": self.directories,
            "security_headers": self.security_headers,
            "wayback_urls": self.wayback_urls[:100],  # Limit
            "vulnerabilities": self.vulnerabilities,
            "os_detection": self.os_detection,
        }

    def summary(self) -> str:
        lines = [
            f"=== Recon Results: {self.target} ===",
            f"Timestamp: {self.timestamp}",
            f"Subdomains found: {len(self.subdomains)}",
            f"Open ports: {len(self.open_ports)}",
            f"Services: {len(self.services)}",
            f"Technologies: {', '.join(self.technologies) if self.technologies else 'N/A'}",
            f"Emails: {len(self.emails)}",
            f"Directories: {len(self.directories)}",
            f"Wayback URLs: {len(self.wayback_urls)}",
            f"Vulnerabilities: {len(self.vulnerabilities)}",
            f"OS Detection: {self.os_detection or 'N/A'}",
        ]
        return "\n".join(lines)


class ReconModule:
    """Orchestrates full reconnaissance workflow."""

    def __init__(self, tool_registry=None, ai_provider=None):
        from agenticscanner.tools.registry import tool_registry as default_registry
        from agenticscanner.ai.provider import ai_provider as default_ai

        self.tools = tool_registry or default_registry
        self.ai = ai_provider or default_ai

    async def full_recon(self, target: str, passive_only: bool = False) -> ReconResult:
        """Run full reconnaissance pipeline."""
        result = ReconResult(target=target)
        logger.info(f"[Recon] Starting full recon on {target}")

        # Phase 1: Passive Recon
        await self._passive_recon(target, result)

        if not passive_only:
            # Phase 2: Active Recon
            await self._active_recon(target, result)

            # Phase 3: Web Recon
            await self._web_recon(target, result)

        # Phase 4: AI Analysis
        await self._ai_analysis(target, result)

        logger.info(f"[Recon] Completed. {result.summary()}")
        return result

    async def _passive_recon(self, target: str, result: ReconResult):
        """Phase 1: Passive reconnaissance."""
        logger.info("[Recon] Phase 1: Passive Recon")

        # WHOIS
        whois_tool = self.tools.get_tool("whois")
        if whois_tool and whois_tool.is_available:
            wr = whois_tool.lookup(target)
            result.raw_outputs["whois"] = wr.stdout
            result.whois_data = {"raw": wr.stdout[:3000]}

        # DNS Recon
        dnsrecon = self.tools.get_tool("dnsrecon")
        if dnsrecon and dnsrecon.is_available:
            dr = dnsrecon.standard(target)
            result.raw_outputs["dnsrecon"] = dr.stdout
            result.dns_records = {"raw": dr.stdout[:3000]}

        # Subdomain Enumeration
        subfinder = self.tools.get_tool("subfinder")
        if subfinder and subfinder.is_available:
            sr = subfinder.enumerate(target)
            if sr.parsed_data:
                result.subdomains.extend(sr.parsed_data.get("subdomains", []))
            result.raw_outputs["subfinder"] = sr.stdout

        # theHarvester
        harvester = self.tools.get_tool("theharvester")
        if harvester and harvester.is_available:
            hr = harvester.harvest(target)
            result.raw_outputs["theharvester"] = hr.stdout
            # Parse emails from output
            import re
            emails = re.findall(r'[\w.+-]+@[\w-]+\.[\w.-]+', hr.stdout)
            result.emails = list(set(emails))

        # Wayback URLs
        wayback = self.tools.get_tool("waybackurls")
        if wayback and wayback.is_available:
            wr = wayback.fetch(target)
            if wr.parsed_data:
                result.wayback_urls = wr.parsed_data.get("urls", [])

        # Security Headers (always available)
        from agenticscanner.tools.research_tool import WebResearchTool
        research = WebResearchTool()
        try:
            headers = await research.get_security_headers(f"https://{target}")
            result.security_headers = headers
        except Exception:
            try:
                headers = await research.get_security_headers(f"http://{target}")
                result.security_headers = headers
            except Exception:
                pass

    async def _active_recon(self, target: str, result: ReconResult):
        """Phase 2: Active reconnaissance."""
        logger.info("[Recon] Phase 2: Active Recon")

        # Nmap scan
        nmap = self.tools.get_tool("nmap")
        if nmap and nmap.is_available:
            # Quick scan first
            quick = nmap.quick_scan(target)
            result.raw_outputs["nmap_quick"] = quick.stdout

            # Parse ports from output
            import re
            port_lines = re.findall(r'(\d+)/(\w+)\s+(\w+)\s+(.*)', quick.stdout)
            for port, proto, state, service in port_lines:
                if state == "open":
                    result.open_ports.append({
                        "port": int(port),
                        "protocol": proto,
                        "state": state,
                        "service": service.strip(),
                    })

            # Service scan on open ports
            if result.open_ports:
                ports_str = ",".join(str(p["port"]) for p in result.open_ports)
                svc = nmap.service_scan(target, ports_str)
                result.raw_outputs["nmap_service"] = svc.stdout

                # Parse detailed service info
                svc_lines = re.findall(
                    r'(\d+)/(\w+)\s+open\s+(\S+)\s*(.*)',
                    svc.stdout
                )
                result.services = [
                    {
                        "port": int(port),
                        "protocol": proto,
                        "service": service,
                        "version": version.strip(),
                    }
                    for port, proto, service, version in svc_lines
                ]

        # Nuclei scan
        nuclei = self.tools.get_tool("nuclei")
        if nuclei and nuclei.is_available:
            nr = nuclei.scan(f"https://{target}")
            if nr.stdout.strip():
                result.raw_outputs["nuclei"] = nr.stdout
                for line in nr.stdout.strip().split("\n"):
                    if line.strip():
                        result.vulnerabilities.append({"source": "nuclei", "detail": line.strip()})

    async def _web_recon(self, target: str, result: ReconResult):
        """Phase 3: Web reconnaissance."""
        logger.info("[Recon] Phase 3: Web Recon")

        # Technology detection
        whatweb = self.tools.get_tool("whatweb")
        if whatweb and whatweb.is_available:
            ww = whatweb.scan(f"http://{target}")
            result.raw_outputs["whatweb"] = ww.stdout
            # Simple tech extraction
            import re
            techs = re.findall(r'\[(\w[\w\s.]+)\]', ww.stdout)
            result.technologies = list(set(techs))

        # Directory brute-forcing
        gobuster = self.tools.get_tool("gobuster")
        if gobuster and gobuster.is_available:
            gb = gobuster.dir_scan(f"http://{target}")
            result.raw_outputs["gobuster"] = gb.stdout
            import re
            dirs = re.findall(r'(/\S+)\s+\(Status:\s*(\d+)\)', gb.stdout)
            result.directories = [{"path": path, "status": code} for path, code in dirs]

        # Nikto scan
        nikto = self.tools.get_tool("nikto")
        if nikto and nikto.is_available:
            nk = nikto.scan(f"http://{target}")
            result.raw_outputs["nikto"] = nk.stdout
            # Parse findings
            import re
            findings = re.findall(r'\+\s+(OSVDB-\d+:|OSV\w+:)?\s*(.*)', nk.stdout)
            for _, finding in findings:
                if finding.strip() and len(finding.strip()) > 10:
                    result.vulnerabilities.append({
                        "source": "nikto",
                        "detail": finding.strip(),
                    })

    async def _ai_analysis(self, target: str, result: ReconResult):
        """Use AI to analyze recon results and identify key findings."""
        logger.info("[Recon] AI Analysis phase")
        try:
            summary_data = result.to_dict()
            prompt = f"""Analyze these reconnaissance results for {target} and provide:
1. Key findings summary
2. Potential attack vectors
3. Recommended next steps for testing
4. Any notable security issues found

Results:
{json.dumps(summary_data, indent=2, default=str)[:8000]}"""

            analysis = await self.ai.chat(
                prompt=prompt,
                system_prompt="You are an expert penetration tester analyzing recon data. Be concise and actionable.",
            )
            result.raw_outputs["ai_analysis"] = analysis
        except Exception as e:
            logger.warning(f"[Recon] AI analysis failed: {e}")
            result.raw_outputs["ai_analysis"] = f"AI analysis unavailable: {e}"
