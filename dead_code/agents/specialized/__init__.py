"""Specialized agents for multi-agent pentesting pipeline.

.. deprecated::
    These agents are part of Architecture 2 (Orchestrator pipeline) and are NOT
    wired to the CLI.  The CLI exclusively uses ``AgenticPentestEngine``.
"""
from agenticscanner.agents.specialized.recon_agent import ReconAgent
from agenticscanner.agents.specialized.exploit_agent import ExploitAgent
from agenticscanner.agents.specialized.verification_agent import VerificationAgent
from agenticscanner.agents.specialized.report_agent import ReportAgent

__all__ = ["ReconAgent", "ExploitAgent", "VerificationAgent", "ReportAgent"]
