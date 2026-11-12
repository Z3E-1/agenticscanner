"""
Bug Bounty Report Generator — Creates professional, submission-ready reports.
Supports HTML, Markdown, and JSON output with CVSS scoring.
Uses centralized VulnDB for CVSS, CWE, and remediation data.
"""
import json
import logging
import os
from html import escape
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

from agenticscanner.intel.vuln_db import VULN_DB, enrich_finding
from agenticscanner.reporting.classification import (CLASS_LABELS, CLASS_ORDER,
                                                     annotate_report, classify_finding)

logger = logging.getLogger(__name__)

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def _get_cvss_score(category: str) -> float:
    """Get CVSS score from centralized VulnDB."""
    info = enrich_finding(category)
    return info.cvss_score if info.cvss_score > 0 else 2.0


def _get_cwe(category: str) -> str:
    """Get CWE mapping from centralized VulnDB."""
    info = enrich_finding(category)
    if info.cwe_id and info.cwe_id != "CWE-0":
        return f"{info.cwe_id}: {info.cwe_name}"
    return "CWE-0: Unknown"


def _get_remediation(category: str) -> str:
    """Get remediation from centralized VulnDB."""
    info = enrich_finding(category)
    return info.remediation if info.remediation else "Manuel güvenlik değerlendirmesi yapılmalı."


class BountyReportGenerator:
    """Generates professional bug bounty reports."""

    def __init__(self, output_dir: str = "./reports"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)

    def generate(self, scan_result: dict) -> dict:
        """Generate comprehensive bounty report from scan results."""
        target = scan_result.get("target", "unknown")
        findings = scan_result.get("findings", [])
        start_time = scan_result.get("start_time", "")
        duration = scan_result.get("duration_seconds", 0)

        # Enrich findings
        enriched = []
        for f in findings:
            ef: dict[str, Any] = dict(f) if isinstance(f, dict) else f.to_dict() if hasattr(f, "to_dict") else {"title": str(f)}
            cat = ef.get("category", "info").lower()
            ef["cvss_score"] = ef.get("cvss_score", _get_cvss_score(cat))
            ef["cwe"] = _get_cwe(cat)
            ef["remediation"] = _get_remediation(cat)
            enriched.append(ef)

        # Sort by evidence class (confirmed exploits first), then CVSS score
        _class_rank = {"confirmed_exploit": 0, "active_unconfirmed": 1, "passive_perimeter": 2}
        enriched.sort(key=lambda x: (_class_rank.get(classify_finding(x), 3),
                                     -x.get("cvss_score", 0)))

        report = {
            "title": f"Bug Bounty Report — {target}",
            "target": target,
            "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "scanner": "AgenticScanner v7.2",
            "methodology": "OWASP Testing Guide v4 + Custom Bug Bounty Methodology",
            "executive_summary": "",
            "severity_breakdown": self._severity_breakdown(enriched),
            "findings": enriched,
            "total_findings": len(enriched),
            "verified_findings": sum(f.get("verified") is True for f in enriched),
            "unverified_findings": sum(f.get("verified") is not True for f in enriched),
            "coverage_warnings": list(scan_result.get("coverage_warnings", [])),
            "scan_metadata": {
                "duration_seconds": duration,
                "start_time": start_time,
                "tools_used": list({f.get("tool_used", "") for f in enriched if f.get("tool_used")}),
            },
        }

        # Save all formats
        report = annotate_report(report)
        report["executive_summary"] = self._executive_summary(target, report["findings"], duration)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._save_json(report, ts)
        self._save_markdown(report, ts)
        self._save_html(report, ts)

        return report

    def _executive_summary(self, target: str, findings: list, duration: float) -> str:
        """Generate executive summary from evidence classes, not raw counts."""
        critical = sum(1 for f in findings if f.get("severity") == "critical")
        high = sum(1 for f in findings if f.get("severity") == "high")
        medium = sum(1 for f in findings if f.get("severity") == "medium")
        low = sum(1 for f in findings if f.get("severity") == "low")
        info = sum(1 for f in findings if f.get("severity") == "info")
        confirmed = sum(1 for f in findings if classify_finding(f) == "confirmed_exploit")
        active = sum(1 for f in findings if classify_finding(f) == "active_unconfirmed")
        passive = sum(1 for f in findings if classify_finding(f) == "passive_perimeter")
        highest = "none"
        for finding in findings:
            if classify_finding(finding) == "confirmed_exploit":
                if _SEVERITY_RANK.get(str(finding.get("severity", "info")).lower(), 0) > _SEVERITY_RANK.get(highest, -1):
                    highest = str(finding.get("severity", "info")).lower()

        return (
            f"Security assessment of {target} recorded {len(findings)} findings: "
            f"{critical} Critical, {high} High, {medium} Medium, {low} Low, {info} Info. "
            f"Scan duration: {duration:.0f}s. "
            f"Exploitation was demonstrated for {confirmed} finding(s) (highest confirmed severity: {highest}); "
            f"{active} active observation(s) still require manual confirmation and {passive} are "
            "passive/perimeter observations. Only the confirmed-exploitation findings drive the headline risk; "
            "a verified flag alone is not treated as exploitation proof."
        )

    def _severity_breakdown(self, findings: list) -> dict:
        """Count findings by severity."""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info").lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    def _save_json(self, report: dict, ts: str):
        """Save report as JSON."""
        path = self.output_dir / f"bounty_report_{ts}.json"
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False, default=str)
        logger.info(f"[Report] JSON saved: {path}")

    def _save_markdown(self, report: dict, ts: str):
        """Save report as Markdown."""
        path = self.output_dir / f"bounty_report_{ts}.md"
        md = [
            f"# {report['title']}",
            f"\n**Date:** {report['date']}",
            f"**Scanner:** {report['scanner']}",
            f"**Methodology:** {report['methodology']}",
            f"\n## Executive Summary\n{report['executive_summary']}",
        ]

        breakdown = report["severity_breakdown"]
        if report.get("coverage_warnings"):
            md.extend(["\n## Coverage limitations\n",
                       "Untested areas may contain vulnerabilities; no findings does not establish full coverage.\n"])
            md.extend("- " + escape(str(warning)).replace("\n", " ")
                      for warning in report["coverage_warnings"])

        md.append("\n## Severity Breakdown")
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = breakdown.get(sev, 0)
            if count:
                md.append(f"- **{sev.upper()}:** {count}")

        classes = report.get("finding_class_counts", {})
        headline = report.get("headline", {})
        md.append("\n## Evidence Summary")
        md.append(f"- **Confirmed exploitation:** {classes.get('confirmed_exploit', 0)} "
                  f"(highest confirmed severity: {headline.get('highest_confirmed_severity', 'none')})")
        md.append(f"- **Active, needs confirmation:** {classes.get('active_unconfirmed', 0)}")
        md.append(f"- **Passive / perimeter:** {classes.get('passive_perimeter', 0)}")
        md.append("\nOnly confirmed-exploitation findings determine the headline risk.")

        index = 0
        for finding_class in CLASS_ORDER:
            group = [f for f in report["findings"] if f.get("finding_class") == finding_class]
            if not group:
                continue
            md.append(f"\n## {CLASS_LABELS[finding_class]} ({len(group)})\n")
            for f in group:
                index += 1
                sev = f.get("severity", "info").upper()
                cvss = f.get("cvss_score", 0)
                cwe = f.get("cwe", "")
                md.append(f"### {index}. [{sev}] {f.get('title', 'Unknown')} (CVSS: {cvss})")
                md.append("\n**Status:** " + ("Verified finding" if f.get("verified") is True else "Unverified — needs manual verification"))
                md.append("\n**Evidence class:** " + f["finding_class"])
                if f.get("exploitation_proof"):
                    md.append("\n**Exploitation proof:** " + str(f["exploitation_proof"]))
                md.append(f"\n**Category:** {f.get('category', 'N/A')}")
                if cwe:
                    md.append(f"**CWE:** {cwe}")
                md.append(f"**URL:** `{f.get('url', 'N/A')}`")
                md.append(f"\n**Description:**\n{f.get('description', 'N/A')}")
                if f.get("evidence"):
                    md.append(f"\n**Evidence:**\n```\n{f['evidence'][:500]}\n```")
                md.append(f"\n**Remediation:**\n{f.get('remediation', 'N/A')}")
                md.append("---\n")

        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(md))
        logger.info(f"[Report] Markdown saved: {path}")

    def _save_html(self, report: dict, ts: str):
        """Save report as styled HTML."""
        path = self.output_dir / f"bounty_report_{ts}.html"

        sev_colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#17a2b8",
            "info": "#6c757d",
        }

        findings_html = ""
        index = 0
        for finding_class in CLASS_ORDER:
            group = [f for f in report["findings"] if f.get("finding_class") == finding_class]
            if not group:
                continue
            findings_html += f"<h2 style='margin-top:28px;'>{escape(CLASS_LABELS[finding_class])} ({len(group)})</h2>"
            for f in group:
                index += 1
                sev = f.get("severity", "info")
                color = sev_colors.get(sev, "#6c757d")
                proof = (f"<p><strong>Exploitation proof:</strong> {escape(str(f['exploitation_proof']))}</p>"
                         if f.get("exploitation_proof") else "")
                findings_html += f"""
            <div class="finding" style="border-left: 4px solid {color};">
                <h3>{index}. <span style="color:{color}">[{sev.upper()}]</span> {f.get('title', 'Unknown')}</h3>
                <p><strong>Status:</strong> {"Verified finding" if f.get("verified") is True else "Unverified — needs manual verification"}</p>
                <p><strong>Evidence class:</strong> {f['finding_class']}</p>
                {proof}
                <div class="meta">
                    <span>CVSS: <strong>{f.get('cvss_score', 0)}</strong></span>
                    <span>Category: <strong>{f.get('category', 'N/A')}</strong></span>
                    <span>{f.get('cwe', '')}</span>
                </div>
                <p><strong>URL:</strong> <code>{f.get('url', 'N/A')}</code></p>
                <p><strong>Description:</strong> {f.get('description', 'N/A')}</p>
                {"<pre><strong>Evidence:</strong><br>" + f['evidence'][:500] + "</pre>" if f.get('evidence') else ""}
                <p><strong>Remediation:</strong> {f.get('remediation', 'N/A')}</p>
            </div>"""

        coverage_html = ""
        if report.get("coverage_warnings"):
            items = "".join("<li>" + escape(str(warning)) + "</li>"
                            for warning in report["coverage_warnings"])
            coverage_html = (
                '<section class="summary" aria-label="Coverage limitations">'
                '<h2>Coverage limitations</h2>'
                '<p>Untested areas may contain vulnerabilities; no findings does not establish full coverage.</p>'
                f'<ul>{items}</ul></section>'
            )
        breakdown = report["severity_breakdown"]
        html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{report['title']}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 960px; margin: 0 auto; padding: 20px; background: #f8f9fa; }}
h1 {{ color: #212529; border-bottom: 3px solid #dc3545; padding-bottom: 10px; }}
h2 {{ color: #495057; margin-top: 30px; }}
.finding {{ background: white; padding: 20px; margin: 15px 0; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
.finding h3 {{ margin-top: 0; }}
.meta {{ display: flex; gap: 20px; color: #6c757d; font-size: 0.9em; margin: 8px 0; }}
pre {{ background: #2d2d2d; color: #f8f8f2; padding: 12px; border-radius: 6px; overflow-x: auto; font-size: 0.85em; }}
code {{ background: #e9ecef; padding: 2px 6px; border-radius: 3px; }}
.summary {{ background: white; padding: 20px; border-radius: 8px; margin: 15px 0; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
.badges {{ display: flex; gap: 10px; margin: 15px 0; }}
.badge {{ padding: 8px 16px; border-radius: 20px; color: white; font-weight: bold; }}
</style></head><body>
<h1>🔒 {report['title']}</h1>
<p><em>{report['date']} | {report['scanner']}</em></p>
{coverage_html}

<div class="summary">
<h2>Executive Summary</h2>
<p>{report['executive_summary']}</p>
<div class="badges">
    <span class="badge" style="background:#dc3545">Critical: {breakdown.get('critical', 0)}</span>
    <span class="badge" style="background:#fd7e14">High: {breakdown.get('high', 0)}</span>
    <span class="badge" style="background:#ffc107;color:#212529">Medium: {breakdown.get('medium', 0)}</span>
    <span class="badge" style="background:#17a2b8">Low: {breakdown.get('low', 0)}</span>
    <span class="badge" style="background:#6c757d">Info: {breakdown.get('info', 0)}</span>
    <span class="badge" style="background:#212529">Confirmed exploits: {report.get('finding_class_counts', {}).get('confirmed_exploit', 0)}</span>
</div></div>

<h2>Findings by evidence class ({report['total_findings']})</h2>
{findings_html}

<footer style="text-align:center;color:#adb5bd;margin-top:40px;padding-top:20px;border-top:1px solid #dee2e6">
    Generated by AgenticScanner v7.2 | {report['date']}
</footer>
</body></html>"""

        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
        logger.info(f"[Report] HTML saved: {path}")
