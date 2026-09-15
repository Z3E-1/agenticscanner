"""
Report Agent — Specialized in vulnerability report generation.

Capabilities:
  - Converts verified findings to structured reports
  - Generates executive summaries via AI
  - CVSS scoring enrichment via VulnDB
  - Multi-format output (JSON, Markdown, HTML)
  - Platform-specific report formatting (H1, BugCrowd, Intigriti, YesWeHack)
  - Attack narrative generation

Restrictions:
  - CANNOT run any tools (no SSH, no exploit)
  - Read-only access to findings and observations
  - Only output is report data
"""
import json
import logging
import time
from datetime import datetime
from pathlib import Path
from typing import Optional

from agenticscanner.agents.base_agent import (
    AgentRole, AgentState, BaseAgent,
)

logger = logging.getLogger(__name__)


class ReportAgent(BaseAgent):
    """
    Report generation specialist.

    Pipeline:
      1. Collect all verified findings
      2. Enrich with VulnDB data (CVSS, CWE, remediation)
      3. Generate AI-powered executive summary
      4. Build attack narrative from observations
      5. Format and save reports
    """

    role = AgentRole.REPORTER
    allowed_tools = []     # No tools at all
    denied_tools = ["*"]   # Cannot run any tool
    requires_approval = False
    max_actions_per_run = 20

    def __init__(self, *args, output_dir: str = "./reports", **kwargs):
        super().__init__(*args, **kwargs)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    async def execute(self, state: AgentState) -> AgentState:
        """Generate comprehensive report from scan results."""
        logger.info("[ReportAgent] Starting report generation")
        state.phase = "reporting"

        findings = state.verified_findings or state.findings
        if not findings:
            logger.warning("[ReportAgent] No findings to report")
            state.report = {"status": "no_findings", "findings": []}
            return state

        # Step 1: Enrich findings
        enriched = self._enrich_findings(findings)

        # Step 2: Generate executive summary
        exec_summary = await self._generate_executive_summary(state, enriched)

        # Step 3: Build attack narrative
        narrative = self._build_narrative(state.observations)

        # Step 4: Severity breakdown
        severity_breakdown = self._severity_breakdown(enriched)

        # Step 5: Compile report
        report = {
            "title": f"Penetration Test Report — {state.target}",
            "target": state.target,
            "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "scanner": "AgenticScanner v7.2 — Multi-Agent Mode",
            "methodology": "OWASP Testing Guide v4 + AI-Augmented Bug Bounty",
            "executive_summary": exec_summary,
            "severity_breakdown": severity_breakdown,
            "findings": enriched,
            "total_findings": len(enriched),
            "verified_findings": sum(1 for f in enriched if f.get("verified")),
            "attack_narrative": narrative,
            "scan_metadata": {
                "duration_seconds": state.elapsed_seconds(),
                "iterations": state.iteration,
                "tools_used": list({
                    obs.tool_used for obs in state.observations if obs.tool_used
                }),
                "technologies": state.technologies,
                "open_ports": state.open_ports,
                "subdomains_discovered": len(state.subdomains),
                "waf_detected": state.waf_detected,
            },
            "agent_summaries": self._agent_observation_summary(state.observations),
        }

        state.report = report

        # Step 6: Save reports
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._save_json(report, ts)
        self._save_markdown(report, ts)
        self._action_count += 1

        self._log_observation(
            action="report_generation",
            tool_used="reporter",
            result=f"Generated report: {len(enriched)} findings, {severity_breakdown}",
            success=True,
            confidence=1.0,
        )

        logger.info(f"[ReportAgent] Report complete: {len(enriched)} findings")
        return state

    def _enrich_findings(self, findings: list[dict]) -> list[dict]:
        """Enrich findings with VulnDB data."""
        try:
            from agenticscanner.core.vuln_db import enrich_finding
        except ImportError:
            return findings

        enriched = []
        for f in findings:
            ef = dict(f)
            cat = ef.get("category", "info").lower()
            info = enrich_finding(cat)
            ef["cvss_score"] = info.cvss_score if info.cvss_score > 0 else 2.0
            ef["cwe_id"] = info.cwe_id
            ef["cwe_name"] = info.cwe_name
            ef["cwe"] = f"{info.cwe_id}: {info.cwe_name}" if info.cwe_id != "CWE-0" else ""
            ef["remediation"] = ef.get("remediation") or info.remediation
            ef["owasp_category"] = info.owasp_category
            ef["cvss_vector"] = info.cvss_vector
            enriched.append(ef)

        enriched.sort(key=lambda x: x.get("cvss_score", 0), reverse=True)
        return enriched

    async def _generate_executive_summary(
        self, state: AgentState, findings: list[dict]
    ) -> str:
        """Generate AI-powered executive summary."""
        severity_counts = self._severity_breakdown(findings)
        duration = state.elapsed_seconds()

        base_summary = (
            f"Security assessment of {state.target} identified {len(findings)} "
            f"vulnerabilities: "
            f"{severity_counts.get('critical', 0)} Critical, "
            f"{severity_counts.get('high', 0)} High, "
            f"{severity_counts.get('medium', 0)} Medium, "
            f"{severity_counts.get('low', 0)} Low, "
            f"{severity_counts.get('info', 0)} Info. "
            f"Scan duration: {duration:.0f}s using multi-agent architecture. "
            f"Technologies: {', '.join(state.technologies[:5]) or 'N/A'}. "
            f"WAF: {state.waf_detected or 'None detected'}."
        )

        if not self._ai:
            return base_summary

        # AI-enhanced summary
        finding_summaries = "\n".join(
            f"- [{f.get('severity', 'info').upper()}] {f.get('title', '')} "
            f"(CVSS: {f.get('cvss_score', 0)}, verified={f.get('verified', False)})"
            for f in findings[:15]
        )

        prompt = (
            f"Write a professional executive summary for this penetration test report.\n\n"
            f"Target: {state.target}\n"
            f"Duration: {duration:.0f}s\n"
            f"Findings:\n{finding_summaries}\n\n"
            f"Base summary: {base_summary}\n\n"
            "Write 2-3 paragraphs. Include: overall risk level, top concerns, "
            "immediate recommended actions. Professional tone."
        )

        ai_summary = await self._ai_reason(
            prompt,
            system="You are a senior penetration tester writing an executive summary."
        )
        return ai_summary if ai_summary else base_summary

    def _build_narrative(self, observations: list) -> list[dict]:
        """Build attack narrative from agent observations."""
        narrative = []
        for obs in observations:
            narrative.append({
                "timestamp": obs.timestamp,
                "agent": obs.agent_role,
                "action": obs.action,
                "tool": obs.tool_used,
                "result": obs.result[:300],
                "success": obs.success,
            })
        return narrative

    def _severity_breakdown(self, findings: list[dict]) -> dict:
        """Count findings by severity."""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info").lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    def _agent_observation_summary(self, observations: list) -> dict:
        """Summarize observations by agent."""
        summary = {}
        for obs in observations:
            role = obs.agent_role
            if role not in summary:
                summary[role] = {"total": 0, "successful": 0, "tools_used": set()}
            summary[role]["total"] += 1
            if obs.success:
                summary[role]["successful"] += 1
            if obs.tool_used:
                summary[role]["tools_used"].add(obs.tool_used)

        # Convert sets to lists for JSON serialization
        for role in summary:
            summary[role]["tools_used"] = list(summary[role]["tools_used"])
        return summary

    def _save_json(self, report: dict, ts: str):
        """Save report as JSON."""
        path = self.output_dir / f"multi_agent_report_{ts}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False, default=str)
        logger.info(f"[ReportAgent] JSON saved: {path}")

    def _save_markdown(self, report: dict, ts: str):
        """Save report as Markdown."""
        path = self.output_dir / f"multi_agent_report_{ts}.md"
        md = [
            f"# {report['title']}",
            f"\n**Date:** {report['date']}",
            f"**Scanner:** {report['scanner']}",
            f"**Methodology:** {report['methodology']}",
            f"\n## Executive Summary\n\n{report['executive_summary']}",
            f"\n## Severity Breakdown\n",
        ]

        breakdown = report["severity_breakdown"]
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = breakdown.get(sev, 0)
            if count:
                md.append(f"- **{sev.upper()}:** {count}")

        md.append(f"\n## Findings ({report['total_findings']} total, "
                   f"{report['verified_findings']} verified)\n")

        for i, f in enumerate(report["findings"], 1):
            sev = f.get("severity", "info").upper()
            cvss = f.get("cvss_score", 0)
            verified = "✓" if f.get("verified") else "✗"
            md.append(f"### {i}. [{sev}] {f.get('title', 'Unknown')} "
                       f"(CVSS: {cvss}) [{verified}]")
            md.append(f"\n**Category:** {f.get('category', 'N/A')}")
            if f.get("cwe"):
                md.append(f"**CWE:** {f['cwe']}")
            md.append(f"**URL:** `{f.get('url', 'N/A')}`")
            md.append(f"**Verified:** {'Yes' if f.get('verified') else 'No'} "
                       f"(Confidence: {f.get('confidence', 0):.0%})")
            md.append(f"\n**Description:**\n{f.get('description', 'N/A')}")
            if f.get("evidence"):
                md.append(f"\n**Evidence:**\n```\n{f['evidence'][:800]}\n```")
            md.append(f"\n**Remediation:**\n{f.get('remediation', 'N/A')}")
            md.append("---\n")

        # Attack narrative
        if report.get("attack_narrative"):
            md.append("\n## Attack Narrative\n")
            for entry in report["attack_narrative"][:30]:
                status = "✓" if entry.get("success") else "✗"
                md.append(
                    f"- [{status}] **{entry.get('agent', '')}** → "
                    f"{entry.get('action', '')} ({entry.get('tool', '')}): "
                    f"{entry.get('result', '')[:100]}"
                )

        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(md))
        logger.info(f"[ReportAgent] Markdown saved: {path}")
