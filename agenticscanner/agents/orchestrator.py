"""
Multi-Agent Orchestrator — Coordinates specialized agents in a pipeline.

.. deprecated::
    This module is part of Architecture 2 (multi-agent) which is NOT wired to
    the CLI.  The CLI exclusively uses ``AgenticPentestEngine`` from
    ``agentic_pentest.py``.  This code is kept for future integration but
    should not be relied upon for production scans.

Architecture:
  ReconAgent → ExploitAgent → VerificationAgent → ReportAgent
  
  With conditional edges:
    - WAF detected → evasion phase
    - Critical finding → deep exploitation
    - Max iterations → force completion
    - Human approval → pause/resume

Uses LangGraph-style state machine with conditional transitions.
"""
import asyncio
import logging
import time
import warnings
from dataclasses import dataclass, field
from enum import Enum

warnings.warn(
    "orchestrator module is Architecture 2 and not wired to CLI. "
    "Use AgenticPentestEngine from agentic_pentest instead.",
    DeprecationWarning,
    stacklevel=2,
)
from typing import Callable, Optional

from agenticscanner.agents.base_agent import AgentState, AgentStatus
from agenticscanner.agents.specialized.recon_agent import ReconAgent
from agenticscanner.agents.specialized.exploit_agent import ExploitAgent
from agenticscanner.agents.specialized.verification_agent import VerificationAgent
from agenticscanner.agents.specialized.report_agent import ReportAgent

logger = logging.getLogger(__name__)


class OrchestratorPhase(str, Enum):
    """Phases of the multi-agent pipeline."""
    INIT = "init"
    RECON = "recon"
    EXPLOIT = "exploit"
    EVASION = "evasion"
    DEEP_EXPLOIT = "deep_exploit"
    VERIFICATION = "verification"
    REPORTING = "reporting"
    COMPLETE = "complete"
    FAILED = "failed"


@dataclass
class OrchestratorConfig:
    """Configuration for the orchestrator."""
    max_iterations: int = 5
    max_total_time_seconds: float = 3600.0
    enable_evasion: bool = True
    enable_deep_exploit: bool = True
    require_verification: bool = True
    auto_approve: bool = False
    output_dir: str = "./reports"


class MultiAgentOrchestrator:
    """
    Orchestrates the multi-agent pentest pipeline.

    State Machine:
      INIT → RECON → [EVASION?] → EXPLOIT → [DEEP_EXPLOIT?] → VERIFICATION → REPORTING → COMPLETE

    Conditional transitions:
      - If WAF detected during recon → EVASION before EXPLOIT
      - If critical finding found → DEEP_EXPLOIT for chain exploitation
      - If max time exceeded → skip to REPORTING
      - If approval needed → pause and wait
    """

    def __init__(
        self,
        ai_provider=None,
        ssh_executor=None,
        approval_callback: Optional[Callable] = None,
        config: Optional[OrchestratorConfig] = None,
    ):
        self._ai = ai_provider
        self._ssh = ssh_executor
        self._approval_callback = approval_callback
        self._config = config or OrchestratorConfig()
        self._phase = OrchestratorPhase.INIT
        self._iteration = 0
        self._start_time = 0.0

        # Initialize agents
        self._recon = ReconAgent(
            ai_provider=ai_provider,
            ssh_executor=ssh_executor,
        )
        self._exploit = ExploitAgent(
            ai_provider=ai_provider,
            ssh_executor=ssh_executor,
            approval_callback=approval_callback,
        )
        self._verifier = VerificationAgent(
            ai_provider=ai_provider,
            ssh_executor=ssh_executor,
        )
        self._reporter = ReportAgent(
            ai_provider=ai_provider,
            output_dir=self._config.output_dir,
        )

    @property
    def phase(self) -> OrchestratorPhase:
        return self._phase

    async def run(self, target: str) -> AgentState:
        """
        Execute the full multi-agent pipeline on a target.

        Returns the final AgentState with all findings, verified results, and report.
        """
        self._start_time = time.time()
        state = AgentState(
            target=target,
            max_iterations=self._config.max_iterations,
        )

        logger.info(f"[Orchestrator] Starting multi-agent scan on {target}")

        try:
            # Phase 1: Reconnaissance
            self._phase = OrchestratorPhase.RECON
            state = await self._recon.run(state)

            if self._check_time_limit():
                logger.warning("[Orchestrator] Time limit — skipping to report")
                return await self._finalize(state)

            # Conditional: WAF evasion
            if state.waf_detected and self._config.enable_evasion:
                self._phase = OrchestratorPhase.EVASION
                state = await self._run_evasion(state)

            # Phase 2: Exploitation
            self._phase = OrchestratorPhase.EXPLOIT
            state = await self._exploit.run(state)

            if self._check_time_limit():
                return await self._finalize(state)

            # Conditional: Deep exploitation for critical findings
            critical_count = sum(
                1 for f in state.findings
                if f.get("severity") == "critical"
            )
            if critical_count > 0 and self._config.enable_deep_exploit:
                self._phase = OrchestratorPhase.DEEP_EXPLOIT
                state = await self._run_deep_exploit(state)

            # Phase 3: Verification
            if self._config.require_verification:
                self._phase = OrchestratorPhase.VERIFICATION
                state = await self._verifier.run(state)

            # Phase 4: Reporting
            return await self._finalize(state)

        except Exception as e:
            self._phase = OrchestratorPhase.FAILED
            state.errors.append(f"[Orchestrator] Fatal error: {e}")
            logger.error(f"[Orchestrator] Pipeline failed: {e}", exc_info=True)
            # Still try to generate report
            return await self._finalize(state)

    async def _run_evasion(self, state: AgentState) -> AgentState:
        """
        Run WAF evasion strategies before exploitation.
        Modifies state with evasion-aware parameters.
        """
        waf = state.waf_detected
        logger.info(f"[Orchestrator] WAF detected: {waf} — applying evasion strategies")

        evasion_config = self._get_evasion_config(waf)
        state.metadata["evasion_config"] = evasion_config
        state.metadata["waf_evasion_active"] = True

        self._log_to_state(
            state, "evasion",
            f"Applied {waf} evasion: {evasion_config.get('technique', 'generic')}"
        )
        return state

    async def _run_deep_exploit(self, state: AgentState) -> AgentState:
        """
        Deep exploitation for critical findings — execute exploit chains.
        """
        critical = [f for f in state.findings if f.get("severity") == "critical"]
        logger.info(
            f"[Orchestrator] Deep exploit phase: {len(critical)} critical findings"
        )

        try:
            from agenticscanner.core.exploit_chain import ExploitChain
            chain = ExploitChain()
            for finding in critical[:5]:
                chain_results = await chain.execute_chain(finding)
                if chain_results:
                    state.metadata.setdefault("exploit_chains", []).append({
                        "finding": finding.get("title", ""),
                        "category": finding.get("category", ""),
                        "steps_total": len(chain_results),
                        "steps_succeeded": sum(1 for r in chain_results if r.get("success")),
                        "results": chain_results,
                    })
                    # Add chain impact to finding
                    impact_parts = [r.get("impact", "") for r in chain_results if r.get("impact")]
                    if impact_parts:
                        finding["chain_impact"] = "; ".join(impact_parts)
        except Exception as e:
            logger.warning(f"[Orchestrator] Chain exploitation failed: {e}")

        return state

    async def _finalize(self, state: AgentState) -> AgentState:
        """Generate final report and return state."""
        self._phase = OrchestratorPhase.REPORTING
        state = await self._reporter.run(state)
        self._phase = OrchestratorPhase.COMPLETE

        elapsed = time.time() - self._start_time
        logger.info(
            f"[Orchestrator] Pipeline complete in {elapsed:.1f}s: "
            f"{len(state.findings)} findings, "
            f"{len(state.verified_findings)} verified"
        )
        return state

    def _check_time_limit(self) -> bool:
        """Check if we've exceeded the time limit."""
        elapsed = time.time() - self._start_time
        return elapsed > self._config.max_total_time_seconds

    def _get_evasion_config(self, waf: str) -> dict:
        """Get WAF-specific evasion configuration."""
        configs = {
            "cloudflare": {
                "technique": "header_rotation",
                "delay_range": (1.0, 3.0),
                "encoding": "double_url_encode",
                "user_agent_rotation": True,
                "ip_rotation_headers": ["X-Forwarded-For", "X-Real-IP"],
                "payload_transforms": ["case_swap", "unicode_encode", "comment_inject"],
            },
            "akamai": {
                "technique": "slow_scan",
                "delay_range": (2.0, 5.0),
                "encoding": "html_entity_encode",
                "user_agent_rotation": True,
                "payload_transforms": ["null_byte", "tab_inject"],
            },
            "aws_waf": {
                "technique": "header_manipulation",
                "delay_range": (1.0, 2.0),
                "encoding": "base64_chunks",
                "payload_transforms": ["chunked_transfer", "multipart_boundary"],
            },
            "imperva": {
                "technique": "protocol_level",
                "delay_range": (2.0, 4.0),
                "encoding": "utf8_overlong",
                "payload_transforms": ["http_parameter_pollution", "json_content_type"],
            },
            "modsecurity": {
                "technique": "rule_bypass",
                "delay_range": (0.5, 1.5),
                "encoding": "hex_encode",
                "payload_transforms": ["inline_comment", "case_variation"],
            },
        }
        return configs.get(waf, {
            "technique": "generic",
            "delay_range": (1.0, 3.0),
            "encoding": "double_url_encode",
            "user_agent_rotation": True,
            "payload_transforms": ["case_swap"],
        })

    def _log_to_state(self, state: AgentState, action: str, result: str):
        """Log an observation directly from the orchestrator."""
        from agenticscanner.agents.base_agent import AgentObservation
        state.add_observation(AgentObservation(
            agent_role="orchestrator",
            action=action,
            tool_used="orchestrator",
            result=result,
            success=True,
        ))

    def get_status(self) -> dict:
        """Get current orchestrator status."""
        return {
            "phase": self._phase.value,
            "iteration": self._iteration,
            "elapsed": time.time() - self._start_time if self._start_time else 0,
            "agents": {
                "recon": self._recon.get_summary(),
                "exploit": self._exploit.get_summary(),
                "verifier": self._verifier.get_summary(),
                "reporter": self._reporter.get_summary(),
            },
        }
