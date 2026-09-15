"""
Human-in-the-Loop Approval System — Safety gate for critical operations.

Provides:
  - Interactive CLI approval prompts
  - Approval policies (auto-approve, deny-all, whitelist)
  - Approval logging and audit trail
  - Async callback interface for agent integration
  - Timeout-based auto-denial for unattended runs
"""
import asyncio
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Optional

logger = logging.getLogger(__name__)


class ApprovalPolicy(str, Enum):
    """Approval policy for tool execution."""
    INTERACTIVE = "interactive"       # Ask user every time
    AUTO_APPROVE = "auto_approve"     # Approve everything
    AUTO_DENY = "auto_deny"           # Deny all critical tools
    WHITELIST = "whitelist"           # Only approve whitelisted
    FIRST_ONLY = "first_only"         # Ask once per tool, remember


# Tools classified by risk level
CRITICAL_TOOLS = {
    "sqlmap_dump", "database_dump", "ssh_command",
    "reverse_shell", "metasploit_run", "file_write",
    "delete", "credential_spray", "password_crack",
}

HIGH_RISK_TOOLS = {
    "sqlmap", "hydra", "hydra_bruteforce", "john",
    "hashcat", "metasploit_search", "nuclei",
    "file_upload_test", "xxe_test",
}

MEDIUM_RISK_TOOLS = {
    "xss_test", "ssrf_test", "ssti_test",
    "lfi_test", "idor_test", "cors_test",
}

LOW_RISK_TOOLS = {
    "nmap", "curl", "whatweb", "subfinder",
    "gobuster", "whois", "dnsrecon", "httpx",
}


@dataclass
class ApprovalRecord:
    """Record of an approval decision."""
    tool: str
    args_summary: str
    agent: str
    decision: str   # "approved", "denied", "timeout", "auto"
    reason: str
    timestamp: float = field(default_factory=time.time)
    policy: str = ""

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "args_summary": self.args_summary,
            "agent": self.agent,
            "decision": self.decision,
            "reason": self.reason,
            "timestamp": self.timestamp,
            "policy": self.policy,
        }


class ApprovalManager:
    """
    Manages human-in-the-loop approval for critical tool execution.
    
    Usage:
        manager = ApprovalManager(policy=ApprovalPolicy.INTERACTIVE)
        
        async def approval_callback(agent, tool, args):
            return await manager.request_approval(agent, tool, args)
        
        exploit_agent = ExploitAgent(approval_callback=approval_callback)
    """

    def __init__(
        self,
        policy: ApprovalPolicy = ApprovalPolicy.INTERACTIVE,
        timeout_seconds: float = 60.0,
        whitelist: Optional[set[str]] = None,
        custom_prompt_fn: Optional[Callable] = None,
    ):
        self.policy = policy
        self.timeout = timeout_seconds
        self.whitelist = whitelist or set()
        self._custom_prompt = custom_prompt_fn
        self._history: list[ApprovalRecord] = []
        self._remembered: dict[str, bool] = {}   # For FIRST_ONLY policy
        self._stats = {"approved": 0, "denied": 0, "timeout": 0, "auto": 0}

    async def request_approval(
        self,
        agent: str,
        tool: str,
        args: dict,
    ) -> bool:
        """
        Request approval for a tool execution.
        
        Returns True if approved, False if denied.
        """
        risk_level = self._get_risk_level(tool)
        args_summary = self._summarize_args(args)

        # Policy-based decisions
        if self.policy == ApprovalPolicy.AUTO_APPROVE:
            self._record(tool, args_summary, agent, "approved", "auto_approve policy", "auto_approve")
            self._stats["auto"] += 1
            return True

        if self.policy == ApprovalPolicy.AUTO_DENY:
            if risk_level in ("critical", "high"):
                self._record(tool, args_summary, agent, "denied", "auto_deny policy", "auto_deny")
                self._stats["denied"] += 1
                return False
            # Low/medium tools still allowed
            self._record(tool, args_summary, agent, "approved", "low risk auto-approved", "auto_deny")
            self._stats["auto"] += 1
            return True

        if self.policy == ApprovalPolicy.WHITELIST:
            if tool in self.whitelist:
                self._record(tool, args_summary, agent, "approved", "whitelisted", "whitelist")
                self._stats["auto"] += 1
                return True
            self._record(tool, args_summary, agent, "denied", "not whitelisted", "whitelist")
            self._stats["denied"] += 1
            return False

        if self.policy == ApprovalPolicy.FIRST_ONLY:
            if tool in self._remembered:
                decision = self._remembered[tool]
                self._record(
                    tool, args_summary, agent,
                    "approved" if decision else "denied",
                    "remembered from first prompt",
                    "first_only",
                )
                return decision
            # Fall through to interactive prompt

        # INTERACTIVE or FIRST_ONLY (first time)
        return await self._interactive_prompt(agent, tool, args, args_summary, risk_level)

    async def _interactive_prompt(
        self,
        agent: str,
        tool: str,
        args: dict,
        args_summary: str,
        risk_level: str,
    ) -> bool:
        """Show interactive approval prompt to user."""
        risk_colors = {
            "critical": "🔴 CRITICAL",
            "high": "🟠 HIGH",
            "medium": "🟡 MEDIUM",
            "low": "🟢 LOW",
        }
        risk_display = risk_colors.get(risk_level, "⚪ UNKNOWN")

        prompt = (
            f"\n{'='*60}\n"
            f"⚠️  APPROVAL REQUIRED — {risk_display} RISK\n"
            f"{'='*60}\n"
            f"Agent:   {agent}\n"
            f"Tool:    {tool}\n"
            f"Args:    {args_summary}\n"
            f"Risk:    {risk_level}\n"
            f"{'='*60}\n"
            f"Approve? [y/N/always/never]: "
        )

        if self._custom_prompt:
            # Use custom prompt function (e.g., for web UI)
            try:
                result = await asyncio.wait_for(
                    self._custom_prompt(agent, tool, args),
                    timeout=self.timeout,
                )
                approved = bool(result)
            except asyncio.TimeoutError:
                self._record(tool, args_summary, agent, "timeout", f"Timeout ({self.timeout}s)", "interactive")
                self._stats["timeout"] += 1
                return False
        else:
            # CLI prompt
            try:
                response = await asyncio.wait_for(
                    asyncio.to_thread(input, prompt),
                    timeout=self.timeout,
                )
                response = response.strip().lower()

                if response in ("y", "yes"):
                    approved = True
                elif response == "always":
                    approved = True
                    self._remembered[tool] = True
                elif response == "never":
                    approved = False
                    self._remembered[tool] = False
                else:
                    approved = False
            except asyncio.TimeoutError:
                print(f"\n⏰ Approval timeout ({self.timeout}s) — DENIED")
                self._record(tool, args_summary, agent, "timeout", f"Timeout ({self.timeout}s)", "interactive")
                self._stats["timeout"] += 1
                return False

        decision = "approved" if approved else "denied"
        reason = "user interactive decision"
        self._record(tool, args_summary, agent, decision, reason, "interactive")

        if self.policy == ApprovalPolicy.FIRST_ONLY:
            self._remembered[tool] = approved

        if approved:
            self._stats["approved"] += 1
        else:
            self._stats["denied"] += 1

        return approved

    def _get_risk_level(self, tool: str) -> str:
        """Classify tool risk level."""
        if tool in CRITICAL_TOOLS:
            return "critical"
        if tool in HIGH_RISK_TOOLS:
            return "high"
        if tool in MEDIUM_RISK_TOOLS:
            return "medium"
        return "low"

    def _summarize_args(self, args: dict) -> str:
        """Create a safe summary of tool arguments."""
        if not args:
            return "(no args)"
        parts = []
        for k, v in list(args.items())[:5]:
            v_str = str(v)[:100]
            parts.append(f"{k}={v_str}")
        return ", ".join(parts)

    def _record(
        self, tool: str, args_summary: str, agent: str,
        decision: str, reason: str, policy: str,
    ):
        """Record an approval decision."""
        record = ApprovalRecord(
            tool=tool,
            args_summary=args_summary,
            agent=agent,
            decision=decision,
            reason=reason,
            policy=policy,
        )
        self._history.append(record)
        logger.info(
            f"[Approval] {decision.upper()}: {tool} by {agent} — {reason}"
        )

    def get_history(self) -> list[dict]:
        """Get approval history."""
        return [r.to_dict() for r in self._history]

    def get_stats(self) -> dict:
        """Get approval statistics."""
        return {
            **self._stats,
            "total": sum(self._stats.values()),
            "policy": self.policy.value,
        }

    def reset(self):
        """Reset approval state."""
        self._history.clear()
        self._remembered.clear()
        self._stats = {"approved": 0, "denied": 0, "timeout": 0, "auto": 0}
