"""
Base Agent — Abstract foundation for all specialized agents.

Provides:
  - Role-based permission system (tools each agent can/cannot use)
  - Shared state management via AgentState dataclass
  - Tool execution routing through SSH/local fallback
  - Structured observation logging
  - AI provider integration for reasoning
"""
import asyncio
import logging
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)


class AgentRole(str, Enum):
    """Enumeration of agent roles with strict separation of concerns."""
    RECON = "recon"
    EXPLOIT = "exploit"
    VERIFIER = "verifier"
    REPORTER = "reporter"
    ORCHESTRATOR = "orchestrator"


class AgentStatus(str, Enum):
    """Agent lifecycle status."""
    IDLE = "idle"
    RUNNING = "running"
    WAITING_APPROVAL = "waiting_approval"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass
class AgentObservation:
    """Single observation from an agent action."""
    agent_role: str
    action: str
    tool_used: str
    result: str
    timestamp: float = field(default_factory=time.time)
    success: bool = True
    confidence: float = 0.0
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "agent_role": self.agent_role,
            "action": self.action,
            "tool_used": self.tool_used,
            "result": self.result[:2000],
            "timestamp": self.timestamp,
            "success": self.success,
            "confidence": self.confidence,
            "metadata": self.metadata,
        }


@dataclass
class AgentState:
    """
    Shared state passed between agents in the multi-agent pipeline.
    Each agent reads from and writes to this state.
    """
    target: str = ""
    phase: str = "recon"
    findings: list[dict] = field(default_factory=list)
    verified_findings: list[dict] = field(default_factory=list)
    observations: list[AgentObservation] = field(default_factory=list)
    recon_data: dict = field(default_factory=dict)
    exploit_results: list[dict] = field(default_factory=list)
    report: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    plan: list[str] = field(default_factory=list)
    waf_detected: str = ""
    technologies: list[str] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    subdomains: list[str] = field(default_factory=list)
    parameters: list[dict] = field(default_factory=list)
    credentials: list[dict] = field(default_factory=list)
    iteration: int = 0
    max_iterations: int = 50
    approval_pending: Optional[dict] = None
    scan_start_time: float = field(default_factory=time.time)
    metadata: dict = field(default_factory=dict)

    def add_finding(self, finding: dict):
        """Add a finding with dedup check."""
        fingerprint = f"{finding.get('category', '')}:{finding.get('url', '')}:{finding.get('title', '')}"
        for existing in self.findings:
            existing_fp = f"{existing.get('category', '')}:{existing.get('url', '')}:{existing.get('title', '')}"
            if fingerprint == existing_fp:
                return  # duplicate
        self.findings.append(finding)

    def add_observation(self, obs: AgentObservation):
        self.observations.append(obs)

    def elapsed_seconds(self) -> float:
        return time.time() - self.scan_start_time

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "phase": self.phase,
            "findings_count": len(self.findings),
            "verified_count": len(self.verified_findings),
            "observations_count": len(self.observations),
            "errors": self.errors[-5:],
            "iteration": self.iteration,
            "elapsed": self.elapsed_seconds(),
            "technologies": self.technologies,
            "open_ports": self.open_ports,
            "subdomains_count": len(self.subdomains),
        }


class BaseAgent(ABC):
    """
    Abstract base class for all specialized pentest agents.

    Enforces:
      - Role-based tool access (allowed_tools / denied_tools)
      - requires_approval flag for dangerous operations
      - Structured observation logging
      - AI-driven decision making
    """

    role: AgentRole = AgentRole.RECON
    allowed_tools: list[str] = []
    denied_tools: list[str] = []
    requires_approval: bool = False
    max_actions_per_run: int = 100

    def __init__(
        self,
        ai_provider=None,
        ssh_executor=None,
        approval_callback: Optional[Callable] = None,
    ):
        self._ai = ai_provider
        self._ssh = ssh_executor
        self._approval_callback = approval_callback
        self._status = AgentStatus.IDLE
        self._action_count = 0
        self._observations: list[AgentObservation] = []
        self._start_time: float = 0.0

    @property
    def status(self) -> AgentStatus:
        return self._status

    @property
    def name(self) -> str:
        return f"{self.role.value}_agent"

    def can_use_tool(self, tool_name: str) -> bool:
        """Check if this agent has permission to use a tool."""
        if tool_name in self.denied_tools:
            return False
        if self.allowed_tools and tool_name not in self.allowed_tools:
            return False
        return True

    async def _request_approval(self, tool: str, args: dict) -> bool:
        """Request human approval for dangerous operations."""
        if not self.requires_approval:
            return True
        if self._approval_callback:
            self._status = AgentStatus.WAITING_APPROVAL
            try:
                approved = await self._approval_callback(
                    agent=self.name,
                    tool=tool,
                    args=args,
                )
                return approved
            finally:
                self._status = AgentStatus.RUNNING
        # No callback — auto-approve in non-interactive mode
        logger.warning(f"[{self.name}] Auto-approving {tool} (no approval callback set)")
        return True

    def _log_observation(
        self,
        action: str,
        tool_used: str,
        result: str,
        success: bool = True,
        confidence: float = 0.0,
        metadata: dict = None,
    ) -> AgentObservation:
        """Record an observation from this agent's action."""
        obs = AgentObservation(
            agent_role=self.role.value,
            action=action,
            tool_used=tool_used,
            result=result,
            success=success,
            confidence=confidence,
            metadata=metadata or {},
        )
        self._observations.append(obs)
        return obs

    def _ssh_exec(self, cmd: str, timeout: int = 120) -> tuple[str, str, int]:
        """Execute a command via SSH to Kali VM."""
        if self._ssh:
            return self._ssh.execute(cmd, timeout=timeout)
        return "", "SSH not configured", 1

    async def _ai_reason(self, prompt: str, system: str = "") -> str:
        """Get AI reasoning for a decision."""
        if not self._ai:
            return ""
        try:
            return await asyncio.to_thread(
                self._ai.chat, prompt, system_prompt=system
            )
        except Exception as e:
            logger.warning(f"[{self.name}] AI reasoning failed: {e}")
            return ""

    @abstractmethod
    async def execute(self, state: AgentState) -> AgentState:
        """
        Execute this agent's role on the shared state.
        Must be implemented by each specialized agent.
        Returns modified state.
        """
        ...

    async def run(self, state: AgentState) -> AgentState:
        """
        Run the agent with lifecycle management.
        Wraps execute() with status tracking, error handling, and limits.
        """
        self._status = AgentStatus.RUNNING
        self._start_time = time.time()
        self._action_count = 0

        try:
            logger.info(f"[{self.name}] Starting execution on target={state.target}")
            result_state = await self.execute(state)
            self._status = AgentStatus.COMPLETED
            # Transfer observations to state
            for obs in self._observations:
                result_state.add_observation(obs)
            logger.info(
                f"[{self.name}] Completed in {time.time() - self._start_time:.1f}s, "
                f"{self._action_count} actions, "
                f"{len(self._observations)} observations"
            )
            return result_state
        except Exception as e:
            self._status = AgentStatus.FAILED
            state.errors.append(f"[{self.name}] {e}")
            logger.error(f"[{self.name}] Failed: {e}", exc_info=True)
            return state

    def get_summary(self) -> dict:
        """Return agent execution summary."""
        return {
            "name": self.name,
            "role": self.role.value,
            "status": self._status.value,
            "actions": self._action_count,
            "observations": len(self._observations),
            "elapsed": time.time() - self._start_time if self._start_time else 0,
        }
