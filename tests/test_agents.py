"""
Tests for Multi-Agent Architecture — BaseAgent, Specialized Agents, Orchestrator, Approval, Replanner.
All tests are offline — no SSH, no network calls.
"""
import asyncio
import pytest
from unittest.mock import patch, MagicMock, AsyncMock
from datetime import datetime


# ═══════════ BaseAgent Tests ═══════════

class TestAgentEnums:
    def test_agent_roles(self):
        from agenticscanner.agents.base_agent import AgentRole
        assert AgentRole.RECON.value == "recon"
        assert AgentRole.EXPLOIT.value == "exploit"
        assert AgentRole.VERIFIER.value == "verifier"
        assert AgentRole.REPORTER.value == "reporter"
        assert AgentRole.ORCHESTRATOR.value == "orchestrator"

    def test_agent_status(self):
        from agenticscanner.agents.base_agent import AgentStatus
        assert AgentStatus.IDLE.value == "idle"
        assert AgentStatus.RUNNING.value == "running"
        assert AgentStatus.WAITING_APPROVAL.value == "waiting_approval"
        assert AgentStatus.COMPLETED.value == "completed"
        assert AgentStatus.FAILED.value == "failed"


class TestAgentObservation:
    def test_observation_creation(self):
        from agenticscanner.agents.base_agent import AgentObservation
        obs = AgentObservation(
            agent_role="recon",
            action="port_scan",
            tool_used="nmap",
            result="22/tcp open ssh",
            confidence=0.95,
        )
        assert obs.tool_used == "nmap"
        assert obs.confidence == 0.95
        assert obs.result == "22/tcp open ssh"


class TestAgentState:
    def test_state_creation(self):
        from agenticscanner.agents.base_agent import AgentState
        state = AgentState(target="https://example.com")
        assert state.target == "https://example.com"
        assert state.findings == []
        assert state.observations == []

    def test_add_finding_dedup(self):
        from agenticscanner.agents.base_agent import AgentState
        state = AgentState(target="https://example.com")
        f1 = {"type": "sqli", "url": "http://example.com/login", "param": "user"}
        f2 = {"type": "sqli", "url": "http://example.com/login", "param": "user"}
        f3 = {"type": "xss", "url": "http://example.com/search", "param": "q"}
        state.add_finding(f1)
        state.add_finding(f2)  # duplicate
        state.add_finding(f3)
        assert len(state.findings) == 2

    def test_metadata(self):
        from agenticscanner.agents.base_agent import AgentState
        state = AgentState(target="https://example.com")
        state.metadata["waf"] = "cloudflare"
        assert state.metadata["waf"] == "cloudflare"


class TestBaseAgent:
    def test_cannot_instantiate_directly(self):
        from agenticscanner.agents.base_agent import BaseAgent, AgentRole
        with pytest.raises(TypeError):
            BaseAgent(role=AgentRole.RECON)


# ═══════════ Specialized Agent Tests ═══════════

class TestReconAgent:
    def test_creation(self):
        from agenticscanner.agents.specialized.recon_agent import ReconAgent
        agent = ReconAgent()
        assert agent.role.value == "recon"

    def test_allowed_tools(self):
        from agenticscanner.agents.specialized.recon_agent import ReconAgent
        agent = ReconAgent()
        allowed = agent.allowed_tools
        assert "nmap" in allowed
        assert "subfinder" in allowed

    def test_denied_tools(self):
        from agenticscanner.agents.specialized.recon_agent import ReconAgent
        agent = ReconAgent()
        denied = agent.denied_tools
        assert "sqlmap" in denied

    def test_can_use_tool(self):
        from agenticscanner.agents.specialized.recon_agent import ReconAgent
        agent = ReconAgent()
        assert agent.can_use_tool("nmap") is True
        assert agent.can_use_tool("sqlmap") is False


class TestExploitAgent:
    def test_creation(self):
        from agenticscanner.agents.specialized.exploit_agent import ExploitAgent
        agent = ExploitAgent()
        assert agent.role.value == "exploit"

    def test_critical_tools_defined(self):
        from agenticscanner.agents.specialized.exploit_agent import CRITICAL_TOOLS
        assert len(CRITICAL_TOOLS) > 0

    def test_payloads_defined(self):
        from agenticscanner.agents.specialized.exploit_agent import SSRF_PAYLOADS, SSTI_PAYLOADS, XSS_PAYLOADS
        assert len(SSRF_PAYLOADS) >= 5
        assert len(SSTI_PAYLOADS) >= 5
        assert len(XSS_PAYLOADS) >= 5


class TestVerificationAgent:
    def test_creation(self):
        from agenticscanner.agents.specialized.verification_agent import VerificationAgent
        agent = VerificationAgent()
        assert agent.role.value == "verifier"


class TestReportAgent:
    def test_creation(self):
        from agenticscanner.agents.specialized.report_agent import ReportAgent
        agent = ReportAgent()
        assert agent.role.value == "reporter"

    def test_no_tools_allowed(self):
        from agenticscanner.agents.specialized.report_agent import ReportAgent
        agent = ReportAgent()
        assert agent.allowed_tools == [] or len(agent.allowed_tools) == 0


# ═══════════ Orchestrator Tests ═══════════

class TestOrchestrator:
    def test_creation(self):
        from agenticscanner.agents.orchestrator import MultiAgentOrchestrator
        orch = MultiAgentOrchestrator()
        assert orch is not None

    def test_states_defined(self):
        from agenticscanner.agents.orchestrator import OrchestratorPhase
        assert OrchestratorPhase.INIT.value == "init"
        assert OrchestratorPhase.RECON.value == "recon"
        assert OrchestratorPhase.EXPLOIT.value == "exploit"
        assert OrchestratorPhase.VERIFICATION.value == "verification"
        assert OrchestratorPhase.REPORTING.value == "reporting"
        assert OrchestratorPhase.COMPLETE.value == "complete"

    def test_waf_evasion_method(self):
        from agenticscanner.agents.orchestrator import MultiAgentOrchestrator
        orch = MultiAgentOrchestrator()
        config = orch._get_evasion_config("cloudflare")
        assert isinstance(config, dict)


# ═══════════ Approval Tests ═══════════

class TestApproval:
    def test_policies_exist(self):
        from agenticscanner.agents.approval import ApprovalPolicy
        assert ApprovalPolicy.INTERACTIVE.value == "interactive"
        assert ApprovalPolicy.AUTO_APPROVE.value == "auto_approve"
        assert ApprovalPolicy.AUTO_DENY.value == "auto_deny"
        assert ApprovalPolicy.WHITELIST.value == "whitelist"
        assert ApprovalPolicy.FIRST_ONLY.value == "first_only"

    def test_auto_approve_policy(self):
        import asyncio
        from agenticscanner.agents.approval import ApprovalManager, ApprovalPolicy
        mgr = ApprovalManager(policy=ApprovalPolicy.AUTO_APPROVE)
        result = asyncio.get_event_loop().run_until_complete(
            mgr.request_approval("exploit_agent", "sqlmap", {"target": "example.com"})
        )
        assert result is True

    def test_auto_deny_policy(self):
        import asyncio
        from agenticscanner.agents.approval import ApprovalManager, ApprovalPolicy
        mgr = ApprovalManager(policy=ApprovalPolicy.AUTO_DENY)
        result = asyncio.get_event_loop().run_until_complete(
            mgr.request_approval("exploit_agent", "sqlmap", {"target": "example.com"})
        )
        assert result is False

    def test_whitelist_policy(self):
        import asyncio
        from agenticscanner.agents.approval import ApprovalManager, ApprovalPolicy
        mgr = ApprovalManager(policy=ApprovalPolicy.WHITELIST, whitelist={"nmap", "ffuf"})
        loop = asyncio.get_event_loop()
        assert loop.run_until_complete(mgr.request_approval("recon", "nmap", {})) is True
        assert loop.run_until_complete(mgr.request_approval("exploit", "sqlmap", {})) is False

    def test_risk_classification(self):
        from agenticscanner.agents.approval import CRITICAL_TOOLS, HIGH_RISK_TOOLS
        assert "sqlmap" in HIGH_RISK_TOOLS or "sqlmap_dump" in CRITICAL_TOOLS


# ═══════════ Replanner Tests ═══════════

class TestReplanner:
    def test_creation(self):
        from agenticscanner.agents.replanner import DynamicRePlanner
        rp = DynamicRePlanner()
        assert rp is not None

    def test_tool_alternatives(self):
        from agenticscanner.agents.replanner import DynamicRePlanner
        rp = DynamicRePlanner()
        alts = rp._tool_alternatives
        assert "gobuster" in alts or "sqlmap" in alts
