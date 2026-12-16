"""
Bug Bounty Report Generator — Creates professional, submission-ready reports.
Supports HTML, Markdown, and JSON output with CVSS scoring.
Uses centralized VulnDB for CVSS, CWE, and remediation data.
"""
import json
import logging
import os
from datetime import datetime
from html import escape
from pathlib import Path
from typing import Any, Optional

from agenticscanner.intel.vuln_db import VULN_DB, enrich_finding

logger = logging.getLogger(__name__)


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
            cat = str(ef.get("category", "info")).lower()
            # Preserve finding-specific evidence and scoring; category defaults fill gaps only.
            if ef.get("cvss_score") in (None, "", 0):
                ef["cvss_score"] = ef.get("cvss") or _get_cvss_score(cat)
            if not ef.get("cwe"):
                native_cwe = ef.get("cwe_id", "")
                if native_cwe and ef.get("cwe_name"):
                    native_cwe = f"{native_cwe}: {ef['cwe_name']}"
                ef["cwe"] = native_cwe or _get_cwe(cat)
            if not ef.get("remediation"):
                ef["remediation"] = _get_remediation(cat)
            enriched.append(ef)

        # Sort by severity (CVSS score descending)
        enriched.sort(key=lambda x: x.get("cvss_score", 0), reverse=True)

        report = {
            "title": f"Bug Bounty Report — {target}",
            "target": target,
            "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "scanner": "AgenticScanner v7.2",
            "methodology": "OWASP Testing Guide v4 + Custom Bug Bounty Methodology",
            "executive_summary": self._executive_summary(target, enriched, duration),
            "severity_breakdown": self._severity_breakdown(enriched),
            "findings": enriched,
            "total_findings": len(enriched),
            "scan_metadata": {
                "duration_seconds": duration,
                "start_time": start_time,
                "tools_used": list({f.get("tool_used", "") for f in enriched if f.get("tool_used")}),
            },
        }

        if "api_coverage" in scan_result:
            from agenticscanner.reporting.api_coverage import normalize_api_coverage
            try:
                report["api_coverage"] = normalize_api_coverage(scan_result["api_coverage"])
            except (ValueError, TypeError):
                report["api_coverage_error"] = "invalid_metadata"

        # Save all formats
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        self._save_json(report, ts)
        self._save_markdown(report, ts)
        self._save_html(report, ts)

        return report

    def _executive_summary(self, target: str, findings: list, duration: float) -> str:
        """Generate executive summary."""
        critical = sum(1 for f in findings if f.get("severity") == "critical")
        high = sum(1 for f in findings if f.get("severity") == "high")
        medium = sum(1 for f in findings if f.get("severity") == "medium")
        low = sum(1 for f in findings if f.get("severity") == "low")
        info = sum(1 for f in findings if f.get("severity") == "info")

        verified = sum(1 for f in findings if f.get("verified") or f.get("confirmed"))
        return (
            f"Security assessment of {target} recorded {len(findings)} findings: "
            f"{critical} Critical, {high} High, {medium} Medium, {low} Low, {info} Info. "
            f"{verified} findings carry a verified/confirmed flag; review evidence and verification status before submission. "
            f"Scan duration: {duration:.0f}s. "
            f"{'CRITICAL findings require immediate attention.' if critical else ''}"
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
            f"\n## Severity Breakdown",
        ]

        breakdown = report["severity_breakdown"]
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = breakdown.get(sev, 0)
            if count:
                md.append(f"- **{sev.upper()}:** {count}")

        if "api_coverage" in report or report.get("api_coverage_error"):
            from agenticscanner.reporting.api_coverage import render_api_coverage_markdown
            md.append("\n" + render_api_coverage_markdown({} if report.get("api_coverage_error") else report["api_coverage"]))
        md.append(f"\n## Findings ({report['total_findings']} total)\n")

        for i, f in enumerate(report["findings"], 1):
            sev = f.get("severity", "info").upper()
            cvss = f.get("cvss_score", 0)
            cwe = f.get("cwe", "")
            md.append(f"### {i}. [{sev}] {f.get('title', 'Unknown')} (CVSS: {cvss})")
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
        """Save a styled HTML report with every untrusted value escaped."""
        path = self.output_dir / f"bounty_report_{ts}.html"
        e = lambda value: escape(str(value), quote=True)
        sev_colors = {
            "critical": "#dc3545", "high": "#fd7e14", "medium": "#ffc107",
            "low": "#17a2b8", "info": "#6c757d",
        }

        findings_html = ""
        for i, f in enumerate(report["findings"], 1):
            sev = str(f.get("severity", "info")).lower()
            color = sev_colors.get(sev, "#6c757d")
            evidence_html = ""
            if f.get("evidence"):
                evidence_html = "<pre><strong>Evidence:</strong><br>" + e(str(f["evidence"])[:500]) + "</pre>"
            verification = "Verified / confirmed" if f.get("verified") or f.get("confirmed") else "Unverified"
            findings_html += f"""
            <article class="finding" style="border-left: 4px solid {color};">
                <h3>{i}. <span style="color:{color}">[{e(sev.upper())}]</span> {e(f.get('title', 'Unknown'))}</h3>
                <div class="meta">
                    <span>CVSS: <strong>{e(f.get('cvss_score', 0))}</strong></span>
                    <span>Category: <strong>{e(f.get('category', 'N/A'))}</strong></span>
                    <span>{e(f.get('cwe', ''))}</span>
                    <span>Status: <strong>{verification}</strong></span>
                </div>
                <p><strong>URL:</strong> <code>{e(f.get('url', 'N/A'))}</code></p>
                <p><strong>Description:</strong> {e(f.get('description', 'N/A'))}</p>
                {evidence_html}
                <p><strong>Remediation:</strong> {e(f.get('remediation', 'N/A'))}</p>
            </article>"""

        breakdown = report["severity_breakdown"]
        from agenticscanner.reporting.api_coverage import render_api_coverage_html
        api_html = (render_api_coverage_html({} if report.get("api_coverage_error") else report["api_coverage"])
                    if "api_coverage" in report or report.get("api_coverage_error") else "")
        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>{e(report['title'])}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 960px; margin: 0 auto; padding: 20px; background: #f8f9fa; color: #212529; }}
h1 {{ color: #212529; border-bottom: 3px solid #dc3545; padding-bottom: 10px; }}
h2 {{ color: #495057; margin-top: 30px; }}
.finding {{ background: white; padding: 20px; margin: 15px 0; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); overflow-wrap: anywhere; }}
.finding h3 {{ margin-top: 0; }}
.meta {{ display: flex; flex-wrap: wrap; gap: 10px 20px; color: #6c757d; font-size: 0.9em; margin: 8px 0; }}
pre {{ background: #2d2d2d; color: #f8f8f2; padding: 12px; border-radius: 6px; overflow-x: auto; white-space: pre-wrap; overflow-wrap: anywhere; font-size: 0.85em; }}
code {{ background: #e9ecef; padding: 2px 6px; border-radius: 3px; overflow-wrap: anywhere; }}
.summary {{ background: white; padding: 20px; border-radius: 8px; margin: 15px 0; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
.badges {{ display: flex; flex-wrap: wrap; gap: 10px; margin: 15px 0; }}
.badge {{ padding: 8px 16px; border-radius: 20px; color: white; font-weight: bold; }}
@media print {{ body {{ background: white; }} .finding {{ break-inside: avoid; box-shadow: none; border: 1px solid #dee2e6; }} }}
</style></head><body>
<h1>{e(report['title'])}</h1>
<p><em>{e(report['date'])} | {e(report['scanner'])}</em></p>

<section class="summary">
<h2>Executive Summary</h2>
<p>{e(report['executive_summary'])}</p>
<div class="badges">
    <span class="badge" style="background:#dc3545">Critical: {e(breakdown.get('critical', 0))}</span>
    <span class="badge" style="background:#fd7e14">High: {e(breakdown.get('high', 0))}</span>
    <span class="badge" style="background:#ffc107;color:#212529">Medium: {e(breakdown.get('medium', 0))}</span>
    <span class="badge" style="background:#17a2b8">Low: {e(breakdown.get('low', 0))}</span>
    <span class="badge" style="background:#6c757d">Info: {e(breakdown.get('info', 0))}</span>
</div></section>

{api_html}
<h2>Findings ({e(report['total_findings'])})</h2>
{findings_html}

<footer style="text-align:center;color:#6c757d;margin-top:40px;padding-top:20px;border-top:1px solid #dee2e6">
    Generated by AgenticScanner v7.2 | {e(report['date'])}
</footer>
</body></html>"""

        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
        logger.info(f"[Report] HTML saved: {path}")
