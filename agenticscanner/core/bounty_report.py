"""
Bug Bounty Report Generator — Creates professional, submission-ready reports.
Supports HTML, Markdown, and JSON output with CVSS scoring.
"""
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

# CVSS v3.1 base scores by category
CVSS_SCORES = {
    "rce": 9.8,
    "sqli": 8.6,
    "ssrf": 8.2,
    "xxe": 8.0,
    "deserialization": 8.5,
    "auth_bypass": 8.0,
    "idor": 7.5,
    "lfi": 7.5,
    "ssti": 7.5,
    "file_upload": 7.2,
    "xss": 6.1,
    "csrf": 5.4,
    "cors": 5.3,
    "open_redirect": 4.7,
    "clickjacking": 4.3,
    "crlf": 4.3,
    "cache_poison": 5.0,
    "host_header": 4.5,
    "jwt": 7.0,
    "headers": 3.0,
    "info": 2.0,
    "subdomain_takeover": 7.5,
}

# CWE mapping
CWE_MAP = {
    "sqli": "CWE-89: SQL Injection",
    "xss": "CWE-79: Cross-Site Scripting",
    "lfi": "CWE-22: Path Traversal",
    "ssrf": "CWE-918: Server-Side Request Forgery",
    "csrf": "CWE-352: Cross-Site Request Forgery",
    "idor": "CWE-639: Authorization Bypass Through User-Controlled Key",
    "rce": "CWE-78: OS Command Injection",
    "xxe": "CWE-611: XML External Entity",
    "ssti": "CWE-1336: Server-Side Template Injection",
    "open_redirect": "CWE-601: Open Redirect",
    "cors": "CWE-942: CORS Misconfiguration",
    "file_upload": "CWE-434: Unrestricted File Upload",
    "crlf": "CWE-113: CRLF Injection",
    "clickjacking": "CWE-1021: Clickjacking",
    "jwt": "CWE-347: Improper Verification of Cryptographic Signature",
    "headers": "CWE-693: Missing Security Headers",
    "cache_poison": "CWE-444: Web Cache Poisoning",
    "deserialization": "CWE-502: Insecure Deserialization",
}

# Remediation suggestions
REMEDIATION = {
    "sqli": "Use parameterized queries/prepared statements. Never concatenate user input into SQL.",
    "xss": "Sanitize and encode all user input. Use Content-Security-Policy headers.",
    "lfi": "Validate file paths against whitelist. Avoid user input in file operations.",
    "ssrf": "Whitelist allowed URLs/IPs. Block internal/private IP ranges.",
    "csrf": "Implement CSRF tokens on all state-changing forms.",
    "idor": "Implement proper authorization checks. Don't rely on obscurity.",
    "rce": "Never pass user input to system commands. Use safe APIs.",
    "xxe": "Disable external entity processing in XML parsers.",
    "ssti": "Don't allow user-controlled template expressions. Use safe rendering.",
    "cors": "Configure strict CORS headers. Never reflect arbitrary Origins.",
    "open_redirect": "Validate redirect URLs against whitelist.",
    "file_upload": "Validate file type, size, content. Store outside webroot.",
    "jwt": "Use strong secrets (256+ bit). Validate algorithm. Set expiration.",
    "headers": "Add X-Frame-Options, X-Content-Type-Options, CSP, HSTS headers.",
    "clickjacking": "Set X-Frame-Options: DENY and CSP frame-ancestors directive.",
    "crlf": "Sanitize \\r\\n characters in HTTP header values.",
}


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
            ef = dict(f) if isinstance(f, dict) else f.to_dict() if hasattr(f, "to_dict") else {"title": str(f)}
            cat = ef.get("category", "info").lower()
            ef["cvss_score"] = CVSS_SCORES.get(cat, 2.0)
            ef["cwe"] = CWE_MAP.get(cat, "")
            ef["remediation"] = REMEDIATION.get(cat, "Apply security best practices.")
            enriched.append(ef)

        # Sort by severity (CVSS score descending)
        enriched.sort(key=lambda x: x.get("cvss_score", 0), reverse=True)

        report = {
            "title": f"Bug Bounty Report — {target}",
            "target": target,
            "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
            "scanner": "AgenticScanner v6",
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

        return (
            f"Security assessment of {target} identified {len(findings)} vulnerabilities: "
            f"{critical} Critical, {high} High, {medium} Medium, {low} Low, {info} Info. "
            f"Scan duration: {duration:.0f}s. "
            f"{'CRITICAL issues require immediate attention.' if critical else ''}"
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
        for i, f in enumerate(report["findings"], 1):
            sev = f.get("severity", "info")
            color = sev_colors.get(sev, "#6c757d")
            findings_html += f"""
            <div class="finding" style="border-left: 4px solid {color};">
                <h3>{i}. <span style="color:{color}">[{sev.upper()}]</span> {f.get('title', 'Unknown')}</h3>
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

<div class="summary">
<h2>Executive Summary</h2>
<p>{report['executive_summary']}</p>
<div class="badges">
    <span class="badge" style="background:#dc3545">Critical: {breakdown.get('critical', 0)}</span>
    <span class="badge" style="background:#fd7e14">High: {breakdown.get('high', 0)}</span>
    <span class="badge" style="background:#ffc107;color:#212529">Medium: {breakdown.get('medium', 0)}</span>
    <span class="badge" style="background:#17a2b8">Low: {breakdown.get('low', 0)}</span>
    <span class="badge" style="background:#6c757d">Info: {breakdown.get('info', 0)}</span>
</div></div>

<h2>Findings ({report['total_findings']})</h2>
{findings_html}

<footer style="text-align:center;color:#adb5bd;margin-top:40px;padding-top:20px;border-top:1px solid #dee2e6">
    Generated by AgenticScanner v6 | {report['date']}
</footer>
</body></html>"""

        with open(path, "w", encoding="utf-8") as fh:
            fh.write(html)
        logger.info(f"[Report] HTML saved: {path}")
