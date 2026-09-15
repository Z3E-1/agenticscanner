"""
LangGraph-based Master Agent - Orchestrates the entire pentesting workflow.
Uses a state graph to manage phases: Recon -> Vuln Scan -> Exploit -> Report.

.. deprecated::
    This module is part of Architecture 2 (LangGraph multi-agent) which is NOT
    wired to the CLI.  The CLI exclusively uses ``AgenticPentestEngine``.
    Kept for future integration.
"""
import asyncio
import json
import logging
import operator
import warnings
from typing import TypedDict, Annotated, Sequence, Optional
from datetime import datetime

warnings.warn(
    "master_agent module is Architecture 2 and not wired to CLI. "
    "Use AgenticPentestEngine from agentic_pentest instead.",
    DeprecationWarning,
    stacklevel=2,
)

from langchain_core.messages import BaseMessage, HumanMessage, AIMessage, SystemMessage
from langgraph.graph import StateGraph, END
from langgraph.prebuilt import ToolNode

from agenticscanner.ai.provider import AIProvider, ai_provider
from agenticscanner.ai.prompts import (
    MASTER_AGENT_PROMPT,
    RECON_AGENT_PROMPT,
    EXPLOIT_AGENT_PROMPT,
    VULN_SCANNER_PROMPT,
    REPORT_AGENT_PROMPT,
    RESEARCH_AGENT_PROMPT,
)
from agenticscanner.tools.registry import ToolRegistry, tool_registry
from agenticscanner.modules.recon import ReconModule, ReconResult
from agenticscanner.modules.exploit import ExploitModule
from agenticscanner.modules.report import ReportModule

logger = logging.getLogger(__name__)


class AgentState(TypedDict):
    """State shared across the agent graph."""
    messages: Annotated[Sequence[BaseMessage], operator.add]
    target: str
    scan_type: str  # "full", "recon", "vuln", "exploit", "quick"
    phase: str  # "planning", "recon", "vuln_scan", "exploit", "report", "done"
    recon_result: dict
    exploit_results: list
    vulnerabilities: list
    report_path: str
    findings_summary: str
    error: str


class MasterAgent:
    """
    LangGraph-powered master agent that orchestrates the pentesting workflow.
    
    Workflow:
    1. Planning -> Analyze target and determine approach
    2. Reconnaissance -> Full passive/active recon
    3. Vulnerability Scanning -> Test for known vulns
    4. Exploit Research -> Find and analyze exploits
    5. Report Generation -> Professional report
    """

    def __init__(
        self,
        ai: Optional[AIProvider] = None,
        tools: Optional[ToolRegistry] = None,
    ):
        self.ai = ai or ai_provider
        self.tools = tools or tool_registry
        self.recon = ReconModule(self.tools, self.ai)
        self.exploit = ExploitModule(self.tools, self.ai)
        self.report = ReportModule(self.ai)
        self.graph = self._build_graph()

    def _build_graph(self) -> StateGraph:
        """Build the LangGraph state machine."""
        workflow = StateGraph(AgentState)

        # Add nodes
        workflow.add_node("planner", self._planning_node)
        workflow.add_node("recon", self._recon_node)
        workflow.add_node("vuln_scan", self._vuln_scan_node)
        workflow.add_node("exploit_research", self._exploit_node)
        workflow.add_node("reporter", self._report_node)

        # Set entry point
        workflow.set_entry_point("planner")

        # Add edges with conditional routing
        workflow.add_conditional_edges(
            "planner",
            self._route_after_planning,
            {
                "recon": "recon",
                "vuln_scan": "vuln_scan",
                "exploit_research": "exploit_research",
                "report": "reporter",
                "done": END,
            }
        )

        workflow.add_conditional_edges(
            "recon",
            self._route_after_recon,
            {
                "vuln_scan": "vuln_scan",
                "exploit_research": "exploit_research",
                "report": "reporter",
                "done": END,
            }
        )

        workflow.add_conditional_edges(
            "vuln_scan",
            self._route_after_vuln_scan,
            {
                "exploit_research": "exploit_research",
                "report": "reporter",
                "done": END,
            }
        )

        workflow.add_edge("exploit_research", "reporter")
        workflow.add_edge("reporter", END)

        return workflow.compile()

    # ===== ROUTING FUNCTIONS =====

    def _route_after_planning(self, state: AgentState) -> str:
        scan_type = state.get("scan_type", "full")
        if scan_type == "recon":
            return "recon"
        elif scan_type == "vuln":
            return "vuln_scan"
        elif scan_type == "exploit":
            return "exploit_research"
        elif scan_type == "report":
            return "report"
        else:  # "full" or "quick"
            return "recon"

    def _route_after_recon(self, state: AgentState) -> str:
        scan_type = state.get("scan_type", "full")
        if scan_type == "recon":
            return "report"
        elif scan_type == "quick":
            return "report"
        else:
            return "vuln_scan"

    def _route_after_vuln_scan(self, state: AgentState) -> str:
        scan_type = state.get("scan_type", "full")
        if scan_type == "vuln":
            return "report"
        else:
            return "exploit_research"

    # ===== NODE IMPLEMENTATIONS =====

    async def _planning_node(self, state: AgentState) -> dict:
        """Planning phase - analyze target and determine approach."""
        target = state["target"]
        scan_type = state.get("scan_type", "full")

        logger.info(f"[Agent] Planning phase for {target} (type: {scan_type})")

        try:
            plan = await self.ai.chat(
                prompt=f"""Plan a {scan_type} penetration test for target: {target}

Provide a step-by-step action plan including:
1. What tools to use and in what order
2. What to look for at each stage
3. Any special considerations for this target
4. Risk assessment approach

Available tools: {', '.join(self.tools.list_available())}""",
                system_prompt=MASTER_AGENT_PROMPT,
            )
        except Exception as e:
            plan = f"Standard {scan_type} scan plan (AI planning failed: {e})"

        return {
            "messages": [AIMessage(content=f"[PLAN]\n{plan}")],
            "phase": "planning",
        }

    async def _recon_node(self, state: AgentState) -> dict:
        """Reconnaissance phase - full target enumeration."""
        target = state["target"]
        scan_type = state.get("scan_type", "full")
        passive_only = scan_type == "quick"

        logger.info(f"[Agent] Recon phase for {target}")

        try:
            recon_result = await self.recon.full_recon(target, passive_only=passive_only)
            recon_dict = recon_result.to_dict()
            summary = recon_result.summary()
        except Exception as e:
            logger.error(f"[Agent] Recon failed: {e}")
            recon_dict = {"error": str(e)}
            summary = f"Recon failed: {e}"

        return {
            "messages": [AIMessage(content=f"[RECON COMPLETE]\n{summary}")],
            "phase": "recon",
            "recon_result": recon_dict,
        }

    async def _vuln_scan_node(self, state: AgentState) -> dict:
        """Vulnerability scanning phase."""
        target = state["target"]
        recon = state.get("recon_result") or {}

        logger.info(f"[Agent] Vulnerability scanning phase for {target}")

        vulnerabilities = []
        services = recon.get("services", [])
        technologies = recon.get("technologies", [])
        ports = recon.get("open_ports", [])

        # Use AI to determine which vulnerability tests to run
        try:

            # AI-guided vulnerability assessment
            vuln_plan = await self.ai.chat(
                prompt=f"""Based on these recon results, what specific vulnerability tests should I run?

Services: {json.dumps(services[:10], default=str)}
Technologies: {technologies}
Open Ports: {json.dumps(ports[:20], default=str)}

List specific tests with tool names and parameters.""",
                system_prompt=VULN_SCANNER_PROMPT,
            )

            vulnerabilities.append({
                "source": "ai_analysis",
                "detail": vuln_plan,
            })

        except Exception as e:
            logger.warning(f"[Agent] AI vuln analysis failed: {e}")

        # Run Nuclei if available
        nuclei = self.tools.get_tool("nuclei")
        if nuclei and nuclei.is_available:
            result = nuclei.scan(f"https://{target}")
            if result.stdout.strip():
                for line in result.stdout.strip().split("\n"):
                    if line.strip():
                        vulnerabilities.append({
                            "source": "nuclei",
                            "detail": line.strip(),
                        })

        # Run Nikto if available
        nikto = self.tools.get_tool("nikto")
        if nikto and nikto.is_available:
            result = nikto.scan(target)
            if result.stdout.strip():
                import re
                findings = re.findall(r'\+\s+(.*)', result.stdout)
                for finding in findings:
                    if len(finding.strip()) > 15:
                        vulnerabilities.append({
                            "source": "nikto",
                            "detail": finding.strip(),
                        })

        # Nmap vuln scan
        nmap = self.tools.get_tool("nmap")
        if nmap and nmap.is_available:
            web_ports = [str(p["port"]) for p in ports if p.get("port") in [80, 443, 8080, 8443]]
            if web_ports:
                result = nmap.vuln_scan(target, ",".join(web_ports))
                if "VULNERABLE" in result.stdout:
                    vulnerabilities.append({
                        "source": "nmap_vuln",
                        "detail": result.stdout[:2000],
                    })

        summary = f"Found {len(vulnerabilities)} potential vulnerabilities"
        return {
            "messages": [AIMessage(content=f"[VULN SCAN COMPLETE]\n{summary}")],
            "phase": "vuln_scan",
            "vulnerabilities": vulnerabilities,
        }

    async def _exploit_node(self, state: AgentState) -> dict:
        """Exploit research phase."""
        target = state["target"]
        recon = state.get("recon_result") or {}

        logger.info(f"[Agent] Exploit research phase for {target}")

        services = recon.get("services", [])
        exploit_results = []

        try:
            results = await self.exploit.auto_exploit_pipeline(target, services)
            exploit_results = [r.to_dict() for r in results]
        except Exception as e:
            logger.error(f"[Agent] Exploit research failed: {e}")

        summary = f"Researched exploits for {len(services)} services, found {len(exploit_results)} results"
        return {
            "messages": [AIMessage(content=f"[EXPLOIT RESEARCH COMPLETE]\n{summary}")],
            "phase": "exploit",
            "exploit_results": exploit_results,
        }

    async def _report_node(self, state: AgentState) -> dict:
        """Report generation phase."""
        target = state["target"]

        logger.info(f"[Agent] Report generation phase for {target}")

        # Reconstruct recon result
        recon_dict = state.get("recon_result") or {}
        attrs = dict(recon_dict)
        attrs['to_dict'] = lambda self: recon_dict
        recon_obj = type('ReconResult', (), attrs)()

        exploit_results = state.get("exploit_results", [])

        try:
            report_path = await self.report.generate_report(
                target=target,
                recon_result=recon_obj,
                exploit_results=exploit_results,
            )
        except Exception as e:
            logger.error(f"[Agent] Report generation failed: {e}")
            report_path = f"Report generation failed: {e}"

        return {
            "messages": [AIMessage(content=f"[REPORT GENERATED]\n{report_path}")],
            "phase": "done",
            "report_path": report_path,
        }

    # ===== PUBLIC API =====

    async def run(
        self,
        target: str,
        scan_type: str = "full",
    ) -> dict:
        """Run the full pentesting workflow."""
        logger.info(f"[Agent] Starting {scan_type} scan on {target}")

        initial_state: AgentState = {
            "messages": [HumanMessage(content=f"Pentest target: {target}, type: {scan_type}")],
            "target": target,
            "scan_type": scan_type,
            "phase": "planning",
            "recon_result": None,
            "exploit_results": None,
            "vulnerabilities": None,
            "report_path": None,
            "findings_summary": None,
            "error": None,
        }

        try:
            final_state = await self.graph.ainvoke(initial_state)
            return {
                "success": True,
                "target": target,
                "scan_type": scan_type,
                "report_path": final_state.get("report_path"),
                "recon_result": final_state.get("recon_result"),
                "exploit_results": final_state.get("exploit_results"),
                "vulnerabilities": final_state.get("vulnerabilities"),
                "messages": [m.content for m in final_state.get("messages", [])],
            }
        except Exception as e:
            logger.error(f"[Agent] Scan failed: {e}")
            return {
                "success": False,
                "target": target,
                "error": str(e),
            }

    def run_sync(self, target: str, scan_type: str = "full") -> dict:
        """Synchronous version of run."""
        return asyncio.run(self.run(target, scan_type))
