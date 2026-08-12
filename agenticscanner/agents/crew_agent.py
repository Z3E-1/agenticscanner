"""
CrewAI Integration - Multi-agent collaboration for pentesting.
Defines specialized agents that work together as a crew.

.. deprecated::
    This module is part of Architecture 2 (CrewAI) and is NOT wired to the CLI.
    The CLI exclusively uses ``AgenticPentestEngine``.
"""
import asyncio
import logging
import warnings
from typing import Optional

warnings.warn(
    "crew_agent module is Architecture 2 and not wired to CLI. "
    "Use AgenticPentestEngine from agentic_pentest instead.",
    DeprecationWarning,
    stacklevel=2,
)

logger = logging.getLogger(__name__)


class PentestCrew:
    """
    CrewAI-based multi-agent pentesting team.
    
    Agents:
    - Recon Specialist: Gathers intelligence
    - Vulnerability Analyst: Identifies weaknesses
    - Exploit Developer: Researches and creates exploits
    - Report Writer: Documents findings
    
    Uses CrewAI for agent collaboration and task delegation.
    """

    def __init__(self, ai_provider=None, tool_registry=None):
        from agenticscanner.ai.provider import ai_provider as default_ai
        self.ai = ai_provider or default_ai
        self._registry = tool_registry

    def _create_crew(self, target: str, scan_type: str = "full"):
        """Create the CrewAI crew with specialized agents."""
        try:
            from crewai import Agent, Task, Crew, Process

            llm = self.ai.get_langchain_llm()

            # Bind LangChain tools from registry if available
            all_tools = []
            if self._registry:
                try:
                    all_tools = self._registry.get_langchain_tools()
                except Exception as e:
                    logger.warning(f"[CrewAI] Could not load tools from registry: {e}")

            # Partition tools by role based on name prefixes
            recon_tools = [t for t in all_tools if any(k in t.name for k in
                           ("nmap", "subfinder", "amass", "theharvester", "dnsrecon",
                            "whois", "waybackurls", "whatweb", "gobuster", "feroxbuster",
                            "security_headers", "fetch_webpage"))]
            vuln_tools = [t for t in all_tools if any(k in t.name for k in
                          ("nikto", "nuclei", "sqlmap", "wpscan", "cve_lookup",
                           "vulnerability_research"))]
            exploit_tools = [t for t in all_tools if any(k in t.name for k in
                             ("searchsploit", "metasploit", "github_exploit",
                              "hydra", "cve_lookup"))]

            # === Define Agents ===
            recon_agent = Agent(
                role="Reconnaissance Specialist",
                goal=f"Gather comprehensive intelligence about {target}",
                backstory=(
                    "You are an elite OSINT researcher and network analyst. "
                    "You excel at finding subdomains, open ports, services, "
                    "technologies, and any publicly available information about targets."
                ),
                llm=llm,
                verbose=True,
                allow_delegation=True,
                tools=recon_tools,
            )

            vuln_agent = Agent(
                role="Vulnerability Analyst",
                goal=f"Identify all vulnerabilities in {target}",
                backstory=(
                    "You are a senior vulnerability researcher specializing in "
                    "web application security, network security, and infrastructure. "
                    "You know OWASP Top 10, common CVEs, and misconfigurations."
                ),
                llm=llm,
                verbose=True,
                allow_delegation=True,
                tools=vuln_tools,
            )

            exploit_agent = Agent(
                role="Exploit Developer",
                goal=f"Research and develop exploits for vulnerabilities found in {target}",
                backstory=(
                    "You are an expert exploit developer who can find, analyze, "
                    "and create proof-of-concept exploits. You search ExploitDB, "
                    "GitHub, and NVD for known exploits and can write custom ones."
                ),
                llm=llm,
                verbose=True,
                allow_delegation=False,
                tools=exploit_tools,
            )

            report_agent = Agent(
                role="Security Report Writer",
                goal=f"Create a professional penetration testing report for {target}",
                backstory=(
                    "You are a senior security consultant who writes clear, "
                    "professional pentest reports. You know how to communicate "
                    "technical findings to both technical and business audiences."
                ),
                llm=llm,
                verbose=True,
                allow_delegation=False,
            )

            # === Define Tasks ===
            tasks = []

            if scan_type in ["full", "recon", "quick"]:
                recon_task = Task(
                    description=f"""Perform comprehensive reconnaissance on {target}:
1. WHOIS and DNS enumeration
2. Subdomain discovery
3. Port scanning and service detection
4. Technology fingerprinting
5. Email and metadata harvesting
6. Wayback Machine URL collection
7. Security header analysis

Provide structured results with all findings.""",
                    agent=recon_agent,
                    expected_output="Comprehensive recon report with subdomains, ports, services, and technologies found.",
                )
                tasks.append(recon_task)

            if scan_type in ["full", "vuln"]:
                vuln_task = Task(
                    description=f"""Based on the recon results, identify vulnerabilities in {target}:
1. Test for OWASP Top 10 vulnerabilities
2. Check for known CVEs in detected services
3. Test security headers and SSL/TLS configuration
4. Look for misconfigurations
5. Test for injection vulnerabilities
6. Check authentication mechanisms

Provide detailed findings with severity ratings.""",
                    agent=vuln_agent,
                    expected_output="List of vulnerabilities with severity, description, and evidence.",
                )
                tasks.append(vuln_task)

            if scan_type in ["full", "exploit"]:
                exploit_task = Task(
                    description=f"""Research exploits for the vulnerabilities found in {target}:
1. Search ExploitDB for known exploits
2. Search GitHub for PoC code
3. Check NVD for CVE details
4. Analyze exploitability of each finding
5. Write custom PoC if needed
6. Prioritize by impact and ease of exploitation

Provide exploit details with references.""",
                    agent=exploit_agent,
                    expected_output="Exploit research results with PoC code and references.",
                )
                tasks.append(exploit_task)

            report_task = Task(
                description=f"""Create a professional penetration testing report for {target}:
1. Executive summary for management
2. Technical findings with evidence
3. Risk ratings (CVSS where applicable)
4. Remediation recommendations
5. Prioritized action items

Make it professional, clear, and actionable.""",
                agent=report_agent,
                expected_output="Complete professional penetration testing report in markdown format.",
            )
            tasks.append(report_task)

            # === Create Crew ===
            crew = Crew(
                agents=[recon_agent, vuln_agent, exploit_agent, report_agent],
                tasks=tasks,
                process=Process.sequential,
                verbose=True,
            )

            return crew

        except ImportError:
            logger.warning("CrewAI not installed. Install with: pip install crewai")
            return None
        except Exception as e:
            logger.error(f"Failed to create crew: {e}")
            return None

    async def run(self, target: str, scan_type: str = "full") -> dict:
        """Run the CrewAI pentesting workflow."""
        logger.info(f"[CrewAI] Starting {scan_type} scan on {target}")

        crew = self._create_crew(target, scan_type)
        if not crew:
            return {"success": False, "error": "Failed to create CrewAI crew"}

        try:
            # CrewAI is synchronous, run in executor
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(None, crew.kickoff)

            return {
                "success": True,
                "target": target,
                "scan_type": scan_type,
                "result": str(result),
            }
        except Exception as e:
            logger.error(f"[CrewAI] Execution failed: {e}")
            return {"success": False, "error": str(e)}

    def run_sync(self, target: str, scan_type: str = "full") -> dict:
        """Synchronous version of run."""
        return asyncio.run(self.run(target, scan_type))
