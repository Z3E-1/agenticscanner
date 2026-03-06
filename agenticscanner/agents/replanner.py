"""
Dynamic Re-Planner — Adapts scan strategy based on observations.

Implements LangGraph-style conditional edges:
  - WAF detected → switch to evasion mode
  - SQLi found → attempt exploit chain (SQLi → data dump)
  - Critical finding → deep exploitation
  - High FP rate → increase verification strictness
  - Tool failure → switch to alternative tool
  - Rate limiting detected → slow down and rotate

The re-planner runs after each phase and decides the next optimal phase.
"""
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from agenticscanner.agents.base_agent import AgentState, AgentObservation

logger = logging.getLogger(__name__)


class ScanDecision(str, Enum):
    """Possible replanning decisions."""
    CONTINUE = "continue"              # Proceed with default pipeline
    EVASION_MODE = "evasion_mode"      # Switch to WAF evasion
    DEEP_EXPLOIT = "deep_exploit"      # Deep-dive into critical finding
    EXPLOIT_CHAIN = "exploit_chain"    # Execute exploit chain
    INCREASE_STRICTNESS = "increase_strictness"  # More verification
    SLOW_DOWN = "slow_down"            # Rate limit detection
    SWITCH_TOOL = "switch_tool"        # Alternative tool for failed one
    SKIP_PHASE = "skip_phase"          # Skip current phase
    ABORT = "abort"                    # Stop scanning
    RECON_EXPAND = "recon_expand"      # Expand reconnaissance scope


@dataclass
class ReplanDecision:
    """A single replanning decision with rationale."""
    decision: ScanDecision
    reason: str
    metadata: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "decision": self.decision.value,
            "reason": self.reason,
            "metadata": self.metadata,
            "timestamp": self.timestamp,
        }


class DynamicRePlanner:
    """
    Analyzes scan state and observations to make adaptive decisions.
    
    Runs between pipeline phases to optimize the attack strategy
    based on what's been discovered so far.
    """

    def __init__(self, ai_provider=None):
        self._ai = ai_provider
        self._decisions: list[ReplanDecision] = []
        self._evasion_active = False
        self._slowdown_factor = 1.0
        self._tool_failures: dict[str, int] = {}
        self._tool_alternatives: dict[str, list[str]] = {
            "gobuster": ["feroxbuster", "dirb"],
            "subfinder": ["amass", "dnsrecon"],
            "sqlmap": ["nuclei"],
            "nikto": ["nuclei", "whatweb"],
            "hydra": ["medusa", "ncrack"],
        }

    def analyze(self, state: AgentState) -> list[ReplanDecision]:
        """
        Analyze current state and return a list of decisions.
        Called between pipeline phases.
        """
        decisions = []

        # Check 1: WAF detection
        if state.waf_detected and not self._evasion_active:
            decisions.append(ReplanDecision(
                decision=ScanDecision.EVASION_MODE,
                reason=f"WAF detected: {state.waf_detected}",
                metadata={"waf": state.waf_detected},
            ))
            self._evasion_active = True

        # Check 2: Critical findings → deep exploitation
        critical_count = sum(
            1 for f in state.findings
            if f.get("severity") == "critical"
        )
        if critical_count > 0 and state.phase == "exploit":
            decisions.append(ReplanDecision(
                decision=ScanDecision.DEEP_EXPLOIT,
                reason=f"{critical_count} critical findings warrant deep exploitation",
                metadata={"critical_count": critical_count},
            ))

        # Check 3: Exploit chain opportunities
        chainable = self._find_chain_opportunities(state)
        if chainable:
            decisions.append(ReplanDecision(
                decision=ScanDecision.EXPLOIT_CHAIN,
                reason=f"Exploit chain opportunity: {chainable[0]['chain']}",
                metadata={"chains": chainable},
            ))

        # Check 4: Rate limiting detection
        if self._detect_rate_limiting(state):
            decisions.append(ReplanDecision(
                decision=ScanDecision.SLOW_DOWN,
                reason="Rate limiting detected in observations",
                metadata={"slowdown_factor": self._slowdown_factor * 2},
            ))
            self._slowdown_factor *= 2

        # Check 5: High false-positive rate
        fp_rate = self._calculate_fp_rate(state)
        if fp_rate > 0.5:
            decisions.append(ReplanDecision(
                decision=ScanDecision.INCREASE_STRICTNESS,
                reason=f"High FP rate ({fp_rate:.0%}) — increasing verification strictness",
                metadata={"fp_rate": fp_rate},
            ))

        # Check 6: Tool failures → switch alternatives
        failed_tools = self._detect_tool_failures(state)
        for tool, alt_tool in failed_tools.items():
            if alt_tool:
                decisions.append(ReplanDecision(
                    decision=ScanDecision.SWITCH_TOOL,
                    reason=f"Tool '{tool}' failed — switching to '{alt_tool}'",
                    metadata={"failed_tool": tool, "alternative": alt_tool},
                ))

        # Check 7: Recon expansion if too few targets found
        if (state.phase == "recon" and
                len(state.parameters) < 5 and
                len(state.subdomains) < 3):
            decisions.append(ReplanDecision(
                decision=ScanDecision.RECON_EXPAND,
                reason="Too few targets discovered — expanding recon scope",
            ))

        # Check 8: Time pressure
        elapsed = state.elapsed_seconds()
        if elapsed > state.max_iterations * 60:
            decisions.append(ReplanDecision(
                decision=ScanDecision.SKIP_PHASE,
                reason=f"Time pressure ({elapsed:.0f}s elapsed) — prioritizing completion",
            ))

        self._decisions.extend(decisions)

        if decisions:
            logger.info(
                f"[RePlanner] {len(decisions)} decisions: "
                + ", ".join(d.decision.value for d in decisions)
            )
        else:
            decisions.append(ReplanDecision(
                decision=ScanDecision.CONTINUE,
                reason="No replanning needed — continuing default pipeline",
            ))

        return decisions

    def _find_chain_opportunities(self, state: AgentState) -> list[dict]:
        """Identify exploit chain opportunities from findings."""
        chains = []
        categories = {f.get("category", "") for f in state.findings}

        chain_patterns = [
            {
                "name": "sqli_to_rce",
                "requires": ["sqli"],
                "description": "SQL injection → OS command execution via SQL",
            },
            {
                "name": "ssrf_to_cloud",
                "requires": ["ssrf"],
                "description": "SSRF → cloud metadata → credential theft",
            },
            {
                "name": "lfi_to_rce",
                "requires": ["lfi"],
                "description": "LFI → log poisoning → remote code execution",
            },
            {
                "name": "xss_to_account_takeover",
                "requires": ["xss"],
                "description": "XSS → session hijacking → account takeover",
            },
            {
                "name": "ssti_to_rce",
                "requires": ["ssti"],
                "description": "SSTI → template sandbox escape → RCE",
            },
            {
                "name": "xxe_to_ssrf",
                "requires": ["xxe"],
                "description": "XXE → internal port scan → SSRF escalation",
            },
        ]

        for pattern in chain_patterns:
            if all(req in categories for req in pattern["requires"]):
                chains.append(pattern)

        return chains

    def _detect_rate_limiting(self, state: AgentState) -> bool:
        """Detect if we're being rate-limited based on observations."""
        recent_obs = state.observations[-20:] if state.observations else []
        rate_limit_indicators = 0

        for obs in recent_obs:
            result = obs.result.lower()
            if any(indicator in result for indicator in [
                "429", "too many requests", "rate limit",
                "blocked", "forbidden", "captcha",
                "slow down", "try again later",
            ]):
                rate_limit_indicators += 1

        return rate_limit_indicators >= 3

    def _calculate_fp_rate(self, state: AgentState) -> float:
        """Calculate false positive rate from verification results."""
        total = len(state.findings)
        if total == 0:
            return 0.0
        verified = sum(1 for f in state.findings if f.get("verified"))
        rejected = sum(1 for f in state.findings if f.get("verified") is False and "confidence" in f)
        if verified + rejected == 0:
            return 0.0
        return rejected / (verified + rejected)

    def _detect_tool_failures(self, state: AgentState) -> dict[str, Optional[str]]:
        """Detect tools that failed and suggest alternatives."""
        failed = {}
        recent_obs = state.observations[-30:] if state.observations else []

        for obs in recent_obs:
            if not obs.success:
                tool = obs.tool_used
                self._tool_failures[tool] = self._tool_failures.get(tool, 0) + 1
                if self._tool_failures[tool] >= 2:
                    alternatives = self._tool_alternatives.get(tool, [])
                    alt = alternatives[0] if alternatives else None
                    failed[tool] = alt

        return failed

    def apply_decisions(self, state: AgentState, decisions: list[ReplanDecision]) -> AgentState:
        """
        Apply replanning decisions to the state.
        Modifies state metadata with updated strategy.
        """
        for decision in decisions:
            if decision.decision == ScanDecision.EVASION_MODE:
                state.metadata["evasion_active"] = True
                state.metadata["waf"] = decision.metadata.get("waf", "")

            elif decision.decision == ScanDecision.SLOW_DOWN:
                state.metadata["scan_delay"] = decision.metadata.get("slowdown_factor", 2.0)

            elif decision.decision == ScanDecision.SWITCH_TOOL:
                state.metadata.setdefault("tool_overrides", {})[
                    decision.metadata["failed_tool"]
                ] = decision.metadata["alternative"]

            elif decision.decision == ScanDecision.INCREASE_STRICTNESS:
                state.metadata["verification_strictness"] = "high"

            elif decision.decision == ScanDecision.EXPLOIT_CHAIN:
                state.metadata["exploit_chains_queued"] = decision.metadata.get("chains", [])

        return state

    def get_history(self) -> list[dict]:
        """Get replanning decision history."""
        return [d.to_dict() for d in self._decisions]

    def get_next_phase(self, current_phase: str, decisions: list[ReplanDecision]) -> str:
        """Determine the next pipeline phase based on decisions."""
        decision_types = {d.decision for d in decisions}

        if ScanDecision.ABORT in decision_types:
            return "reporting"

        if current_phase == "recon":
            if ScanDecision.EVASION_MODE in decision_types:
                return "evasion"
            if ScanDecision.RECON_EXPAND in decision_types:
                return "recon_expanded"
            return "exploit"

        if current_phase in ("exploit", "evasion"):
            if ScanDecision.DEEP_EXPLOIT in decision_types:
                return "deep_exploit"
            if ScanDecision.EXPLOIT_CHAIN in decision_types:
                return "exploit_chain"
            return "verification"

        if current_phase in ("deep_exploit", "exploit_chain"):
            return "verification"

        if current_phase == "verification":
            return "reporting"

        return "reporting"
