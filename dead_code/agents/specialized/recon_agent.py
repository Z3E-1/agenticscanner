"""
Recon Agent — Specialized in reconnaissance and target enumeration.

Capabilities:
  - Port scanning (nmap)
  - Subdomain enumeration (subfinder, amass, dnsrecon)
  - Technology fingerprinting (whatweb, httpx)
  - Directory brute-forcing (gobuster, feroxbuster)
  - WAF detection
  - OSINT data gathering (whois, theharvester)
  - Parameter discovery from Wayback Machine

Restrictions:
  - CANNOT run exploits (sqlmap, hydra, etc.)
  - CANNOT submit reports
  - CANNOT modify findings
"""
import asyncio
import json
import logging
import re
import shlex
from typing import Optional

from agenticscanner.agents.base_agent import (
    AgentRole, AgentState, AgentStatus, BaseAgent,
)

logger = logging.getLogger(__name__)

# Tool categories this agent CAN use
RECON_TOOLS = [
    "nmap", "subfinder", "amass", "dnsrecon", "whois",
    "theharvester", "httpx", "whatweb", "gobuster", "feroxbuster",
    "waybackurls", "nuclei", "nikto", "curl",
]

# Tools explicitly denied
EXPLOIT_TOOLS = [
    "sqlmap", "hydra", "john", "hashcat", "metasploit",
    "searchsploit", "ssh_command",
]


class ReconAgent(BaseAgent):
    """
    Reconnaissance specialist agent.
    
    Runs a multi-phase recon pipeline:
      Phase 1: Port scan → service detection
      Phase 2: Subdomain enumeration  
      Phase 3: Technology fingerprinting + WAF detection
      Phase 4: Directory & parameter discovery
      Phase 5: AI-driven target prioritization
    """

    role = AgentRole.RECON
    allowed_tools = RECON_TOOLS
    denied_tools = EXPLOIT_TOOLS
    requires_approval = False
    max_actions_per_run = 50

    async def execute(self, state: AgentState) -> AgentState:
        """Run full reconnaissance pipeline on the target."""
        target = state.target
        if not target:
            state.errors.append("[ReconAgent] No target specified")
            return state

        logger.info(f"[ReconAgent] Starting recon on {target}")
        state.phase = "recon"

        # Phase 1: Port scanning
        await self._phase_port_scan(state, target)

        # Phase 2: Subdomain enumeration (if domain, not raw IP)
        if not self._is_ip(target):
            await self._phase_subdomain_enum(state, target)

        # Phase 3: Technology fingerprinting + WAF
        await self._phase_fingerprint(state, target)

        # Phase 4: Directory discovery
        await self._phase_directory_scan(state, target)

        # Phase 5: Parameter discovery
        await self._phase_parameter_discovery(state, target)

        # Phase 6: AI-driven prioritization
        await self._phase_prioritize(state)

        logger.info(
            f"[ReconAgent] Recon complete: "
            f"{len(state.open_ports)} ports, "
            f"{len(state.subdomains)} subdomains, "
            f"{len(state.technologies)} technologies, "
            f"{len(state.parameters)} parameters"
        )
        return state

    def _is_ip(self, target: str) -> bool:
        """Check if target is an IP address."""
        import ipaddress
        clean = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
        try:
            ipaddress.ip_address(clean)
            return True
        except ValueError:
            return False

    def _extract_domain(self, target: str) -> str:
        """Extract base domain from URL or hostname."""
        clean = target.replace("http://", "").replace("https://", "")
        clean = clean.split("/")[0].split(":")[0]
        return clean

    async def _phase_port_scan(self, state: AgentState, target: str):
        """Phase 1: Port scan with nmap."""
        self._action_count += 1
        domain = self._extract_domain(target)
        safe_target = shlex.quote(domain)

        # Quick SYN scan of top 1000 ports
        stdout, stderr, rc = self._ssh_exec(
            f"nmap -sS -T4 --top-ports 1000 -oN - {safe_target}",
            timeout=180,
        )

        if rc == 0 and stdout:
            ports = self._parse_nmap_ports(stdout)
            state.open_ports = ports
            state.recon_data["nmap_quick"] = stdout[:3000]

            self._log_observation(
                action="port_scan",
                tool_used="nmap",
                result=f"Found {len(ports)} open ports: {ports[:20]}",
                success=True,
                confidence=0.95,
            )

            # Service version detection on discovered ports
            if ports:
                port_str = ",".join(str(p) for p in ports[:50])
                self._action_count += 1
                sv_out, sv_err, sv_rc = self._ssh_exec(
                    f"nmap -sV -sC -p {port_str} {safe_target}",
                    timeout=300,
                )
                if sv_rc == 0:
                    state.recon_data["nmap_services"] = sv_out[:5000]
                    services = self._parse_nmap_services(sv_out)
                    state.recon_data["services"] = services
                    self._log_observation(
                        action="service_detection",
                        tool_used="nmap",
                        result=f"Detected {len(services)} services",
                        success=True,
                    )
        else:
            self._log_observation(
                action="port_scan",
                tool_used="nmap",
                result=f"Scan failed: {stderr[:500]}",
                success=False,
            )

    async def _phase_subdomain_enum(self, state: AgentState, target: str):
        """Phase 2: Subdomain enumeration with multiple tools."""
        domain = self._extract_domain(target)
        # Strip any subdomain prefixes like www.
        parts = domain.split(".")
        if len(parts) > 2:
            base_domain = ".".join(parts[-2:])
        else:
            base_domain = domain

        safe_domain = shlex.quote(base_domain)
        all_subdomains = set()

        # subfinder
        self._action_count += 1
        stdout, _, rc = self._ssh_exec(
            f"subfinder -d {safe_domain} -silent -timeout 60",
            timeout=120,
        )
        if rc == 0 and stdout:
            subs = [s.strip() for s in stdout.strip().splitlines() if s.strip()]
            all_subdomains.update(subs)
            self._log_observation(
                action="subdomain_enum",
                tool_used="subfinder",
                result=f"Found {len(subs)} subdomains",
                success=True,
            )

        # amass passive
        self._action_count += 1
        stdout, _, rc = self._ssh_exec(
            f"amass enum -passive -d {safe_domain} -timeout 3",
            timeout=240,
        )
        if rc == 0 and stdout:
            subs = [s.strip() for s in stdout.strip().splitlines() if s.strip()]
            all_subdomains.update(subs)
            self._log_observation(
                action="subdomain_enum",
                tool_used="amass",
                result=f"Found {len(subs)} subdomains",
                success=True,
            )

        state.subdomains = sorted(all_subdomains)[:500]
        state.recon_data["subdomains"] = state.subdomains

        # Probe alive subdomains with httpx
        if state.subdomains:
            self._action_count += 1
            sub_list = "\n".join(state.subdomains[:200])
            stdout, _, rc = self._ssh_exec(
                f"echo {shlex.quote(sub_list)} | httpx -silent -status-code -title -tech-detect -timeout 10",
                timeout=180,
            )
            if rc == 0 and stdout:
                alive = self._parse_httpx_output(stdout)
                state.recon_data["alive_hosts"] = alive
                self._log_observation(
                    action="subdomain_probe",
                    tool_used="httpx",
                    result=f"{len(alive)} alive hosts from {len(state.subdomains)} subdomains",
                    success=True,
                )

    async def _phase_fingerprint(self, state: AgentState, target: str):
        """Phase 3: Technology fingerprinting and WAF detection."""
        domain = self._extract_domain(target)
        safe_target = shlex.quote(domain)

        # whatweb
        self._action_count += 1
        url = target if target.startswith("http") else f"https://{target}"
        safe_url = shlex.quote(url)
        stdout, _, rc = self._ssh_exec(
            f"whatweb {safe_url} --color=never -a 3",
            timeout=60,
        )
        if rc == 0 and stdout:
            techs = self._parse_whatweb_technologies(stdout)
            state.technologies.extend(techs)
            state.recon_data["whatweb"] = stdout[:2000]
            self._log_observation(
                action="fingerprint",
                tool_used="whatweb",
                result=f"Technologies: {techs[:10]}",
                success=True,
            )

        # WAF detection via simple heuristic headers
        self._action_count += 1
        headers_out, _, _ = self._ssh_exec(
            f"curl -sI -o /dev/null -D - {safe_url}",
            timeout=15,
        )
        waf = self._detect_waf_from_headers(headers_out)
        if waf:
            state.waf_detected = waf
            state.recon_data["waf"] = waf
            self._log_observation(
                action="waf_detection",
                tool_used="curl",
                result=f"WAF detected: {waf}",
                success=True,
                confidence=0.8,
            )

    async def _phase_directory_scan(self, state: AgentState, target: str):
        """Phase 4: Directory brute-forcing."""
        url = target if target.startswith("http") else f"https://{target}"
        safe_url = shlex.quote(url)

        self._action_count += 1
        stdout, _, rc = self._ssh_exec(
            f"gobuster dir -u {safe_url} -w /usr/share/wordlists/dirb/common.txt "
            f"-t 20 -q --no-error -z -o /dev/stdout",
            timeout=300,
        )
        if rc == 0 and stdout:
            dirs = self._parse_gobuster_output(stdout)
            state.recon_data["directories"] = dirs
            self._log_observation(
                action="directory_scan",
                tool_used="gobuster",
                result=f"Found {len(dirs)} directories/files",
                success=True,
            )

    async def _phase_parameter_discovery(self, state: AgentState, target: str):
        """Phase 5: Parameter discovery from Wayback Machine."""
        domain = self._extract_domain(target)
        safe_domain = shlex.quote(domain)

        self._action_count += 1
        stdout, _, rc = self._ssh_exec(
            f"echo {safe_domain} | waybackurls 2>/dev/null | "
            f"grep '=' | sort -u | head -200",
            timeout=120,
        )
        if rc == 0 and stdout:
            params = self._parse_wayback_params(stdout)
            state.parameters = params
            state.recon_data["wayback_params"] = params
            self._log_observation(
                action="param_discovery",
                tool_used="waybackurls",
                result=f"Found {len(params)} parameterized URLs",
                success=True,
            )

    async def _phase_prioritize(self, state: AgentState):
        """Phase 6: AI-driven target prioritization."""
        if not self._ai:
            return

        self._action_count += 1
        summary = json.dumps(state.to_dict(), indent=2, default=str)
        prompt = (
            f"Target recon summary:\n{summary}\n\n"
            f"Open ports: {state.open_ports[:30]}\n"
            f"Technologies: {state.technologies[:20]}\n"
            f"WAF: {state.waf_detected or 'none'}\n"
            f"Subdomains: {len(state.subdomains)}\n"
            f"Parameters found: {len(state.parameters)}\n\n"
            "Based on this reconnaissance data, provide a prioritized attack plan. "
            "List the top 5 attack vectors to try first and why. "
            "Format: numbered list with brief reasoning."
        )
        reasoning = await self._ai_reason(
            prompt,
            system="You are an expert penetration tester analyzing recon data."
        )
        if reasoning:
            # Parse numbered items into plan
            plan_items = []
            for line in reasoning.splitlines():
                line = line.strip()
                if line and (line[0].isdigit() or line.startswith("-")):
                    plan_items.append(line)
            state.plan = plan_items[:10]
            self._log_observation(
                action="ai_prioritization",
                tool_used="ai",
                result=f"Generated {len(plan_items)} attack priorities",
                success=True,
            )

    # ── Parsers ─────────────────────────────────────────

    def _parse_nmap_ports(self, output: str) -> list[int]:
        """Parse open ports from nmap output."""
        ports = []
        for line in output.splitlines():
            match = re.match(r"^(\d+)/(tcp|udp)\s+open\s+", line)
            if match:
                ports.append(int(match.group(1)))
        return sorted(set(ports))

    def _parse_nmap_services(self, output: str) -> list[dict]:
        """Parse service info from nmap -sV output."""
        services = []
        for line in output.splitlines():
            match = re.match(
                r"^(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)",
                line,
            )
            if match:
                services.append({
                    "port": int(match.group(1)),
                    "protocol": match.group(2),
                    "service": match.group(3),
                    "version": match.group(4).strip(),
                })
        return services

    def _parse_httpx_output(self, output: str) -> list[dict]:
        """Parse httpx alive probe output."""
        hosts = []
        for line in output.strip().splitlines():
            parts = line.strip().split()
            if parts:
                hosts.append({
                    "url": parts[0],
                    "status": parts[1] if len(parts) > 1 else "",
                    "title": " ".join(parts[2:]) if len(parts) > 2 else "",
                })
        return hosts

    def _parse_whatweb_technologies(self, output: str) -> list[str]:
        """Extract technology names from whatweb output."""
        techs = set()
        # WhatWeb pattern: TechName[version]
        for match in re.finditer(r"(\w[\w\s.-]+?)\[", output):
            tech = match.group(1).strip()
            if tech and len(tech) > 1:
                techs.add(tech)
        return sorted(techs)

    def _detect_waf_from_headers(self, headers: str) -> str:
        """Detect WAF from HTTP response headers."""
        if not headers:
            return ""
        headers_lower = headers.lower()
        waf_signatures = {
            "cloudflare": ["cf-ray", "cloudflare", "__cfduid"],
            "akamai": ["x-akamai", "akamai-ghost"],
            "aws_waf": ["x-amzn-requestid", "x-amz-waf"],
            "imperva": ["x-cdn", "incap_ses", "visid_incap"],
            "sucuri": ["x-sucuri", "sucuri-id"],
            "f5_bigip": ["x-cnection", "bigipserver"],
            "fortiweb": ["fortiwafsid"],
            "modsecurity": ["mod_security", "modsecurity"],
        }
        for waf_name, sigs in waf_signatures.items():
            if any(sig in headers_lower for sig in sigs):
                return waf_name
        return ""

    def _parse_gobuster_output(self, output: str) -> list[dict]:
        """Parse gobuster directory scan output."""
        dirs = []
        for line in output.strip().splitlines():
            # Pattern: /path (Status: 200) [Size: 1234]
            match = re.match(r"(/\S+)\s+\(Status:\s*(\d+)\)", line)
            if match:
                dirs.append({
                    "path": match.group(1),
                    "status": int(match.group(2)),
                })
        return dirs

    def _parse_wayback_params(self, output: str) -> list[dict]:
        """Parse parameterized URLs from waybackurls output."""
        params = []
        seen = set()
        for line in output.strip().splitlines():
            url = line.strip()
            if "=" in url and url not in seen:
                seen.add(url)
                params.append({
                    "url": url,
                    "params": re.findall(r"[?&](\w+)=", url),
                })
        return params[:200]
