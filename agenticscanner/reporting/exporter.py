"""
AgenticScanner v7.2 — Export Formats

Supports:
  - SARIF 2.1.0 (GitHub Security / Code Scanning)
  - CSV (spreadsheet-friendly)
  - Markdown (bug bounty report)
"""

import csv
import io
import json
import logging
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any
from agenticscanner.reporting.classification import classify_finding

logger = logging.getLogger(__name__)


def _finding_desc(f: dict) -> str:
    """The finding's descriptive text. The production engine emits Finding.to_dict() with a
    'description' key, but the exporter historically read 'detail' — so SARIF/CSV/Markdown description
    fields came out EMPTY for every real scan. Some legacy tool dicts DO use 'detail'; prefer
    'description', fall back to 'detail', then 'title'."""
    return (f.get("description") or f.get("detail") or f.get("title") or "")


# ---------------------------------------------------------------------------
# SARIF 2.1.0  (Static Analysis Results Interchange Format)
# Spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html
# ---------------------------------------------------------------------------

_SEVERITY_TO_SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

_SEVERITY_TO_SARIF_SCORE = {
    "critical": 9.5,
    "high": 8.0,
    "medium": 5.5,
    "low": 3.0,
    "info": 1.0,
}


def _finding_to_sarif_rule(finding: dict, index: int) -> dict:
    """Convert a finding dict to a SARIF reportingDescriptor (rule)."""
    cat = finding.get("category", "unknown")
    cwe = finding.get("cwe", "")
    rule: dict[str, Any] = {
        "id": f"AS-{cat.upper()}-{index:04d}",
        "name": cat.replace("_", " ").title(),
        "shortDescription": {"text": finding.get("title", cat)},
        "fullDescription": {"text": _finding_desc(finding)[:1000]},
        "defaultConfiguration": {
            "level": _SEVERITY_TO_SARIF_LEVEL.get(finding.get("severity", "info"), "note"),
        },
        "properties": {
            "tags": [cat, finding.get("severity", "info")],
        },
    }
    if cwe:
        cwe_id = cwe.replace("CWE-", "") if cwe.startswith("CWE-") else cwe
        rule["properties"]["tags"].append(f"CWE-{cwe_id}")
        rule["relationships"] = [
            {
                "target": {"id": f"CWE-{cwe_id}", "toolComponent": {"name": "CWE"}},
                "kinds": ["superset"],
            }
        ]
    # CVSS
    cvss = finding.get("cvss_score", finding.get("cvss"))
    if cvss is not None:
        try:
            rule["properties"]["security-severity"] = str(float(cvss))
        except (TypeError, ValueError):
            pass
    else:
        score = _SEVERITY_TO_SARIF_SCORE.get(finding.get("severity", "info"), 1.0)
        rule["properties"]["security-severity"] = str(score)
    return rule


def _finding_to_sarif_result(finding: dict, rule_id: str, target: str) -> dict:
    """Convert a finding dict to a SARIF result."""
    result: dict[str, Any] = {
        "ruleId": rule_id,
        "level": _SEVERITY_TO_SARIF_LEVEL.get(finding.get("severity", "info"), "note"),
        "message": {
            "text": _finding_desc(finding) or "Unknown finding",
        },
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": finding.get("url", target),
                    },
                },
            }
        ],
    }
    # Verification status
    verified = finding.get("verified") is True
    result["properties"] = {
        "verified": verified,
        "finding_class": classify_finding(finding),
        "category": finding.get("category", "unknown"),
        "tool_used": finding.get("tool", ""),
    }
    if finding.get("evidence"):
        result["properties"]["evidence"] = str(finding["evidence"])[:500]
    return result


def export_sarif(report: dict) -> str:
    """
    Convert an AgenticScanner report dict to SARIF 2.1.0 JSON string.
    
    Args:
        report: The scan report from _generate_report()
        
    Returns:
        SARIF JSON string
    """
    target = report.get("target", "unknown")
    if "finding_class_counts" not in report:
        from agenticscanner.reporting.classification import annotate_report
        report = annotate_report(report)
    findings = report.get("findings", [])
    
    rules = []
    results = []
    
    for idx, f in enumerate(findings):
        rule = _finding_to_sarif_rule(f, idx)
        rules.append(rule)
        result = _finding_to_sarif_result(f, rule["id"], target)
        results.append(result)
    
    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "AgenticScanner",
                        "version": "7.0.0",
                        "informationUri": "https://github.com/agenticscanner/agenticscanner",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "endTimeUtc": datetime.now(timezone.utc).isoformat(),
                        "properties": {
                            "target": target,
                            "scan_time": report.get("scan_time", ""),
                            "iterations": report.get("iterations", 0),
                            "engine_version": report.get("engine_version", "v7"),
                            "coverage_warnings": list(report.get("coverage_warnings", [])),
                            "finding_class_counts": report.get("finding_class_counts", {}),
                            "headline": report.get("headline", {}),
                        },
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": str(warning)}}
                            for warning in report.get("coverage_warnings", [])
                        ],
                    }
                ],
                "artifacts": [
                    {
                        "location": {"uri": target},
                        "properties": {
                            "technologies": report.get("knowledge_base", {}).get("technologies", []),
                            "open_ports": report.get("knowledge_base", {}).get("open_ports", []),
                        },
                    }
                ],
            }
        ],
    }
    
    return json.dumps(sarif, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------------------
# CSV Export
# ---------------------------------------------------------------------------

_CSV_COLUMNS = [
    "severity",
    "category",
    "title",
    "url",
    "detail",
    "cwe",
    "cvss",
    "owasp",
    "verified",
    "finding_class",
    "tool",
    "evidence",
    "remediation",
]


def export_csv(report: dict) -> str:
    """
    Convert an AgenticScanner report dict to CSV string.
    
    Args:
        report: The scan report from _generate_report()
        
    Returns:
        CSV string with header row + finding rows
    """
    findings = report.get("findings", [])
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=_CSV_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    
    for f in findings:
        row = {
            "severity": f.get("severity", ""),
            "category": f.get("category", ""),
            "title": f.get("title", ""),
            "url": f.get("url", ""),
            "detail": str(_finding_desc(f))[:500],
            "cwe": f.get("cwe", ""),
            "cvss": f.get("cvss", ""),
            "owasp": f.get("owasp", ""),
            "verified": "YES" if f.get("verified") is True else "NO",
            "finding_class": classify_finding(f),
            "tool": f.get("tool", ""),
            "evidence": str(f.get("evidence", ""))[:200],
            "remediation": str(f.get("remediation", ""))[:300],
        }
        writer.writerow(row)
    
    return output.getvalue()


# ---------------------------------------------------------------------------
# Markdown Export (Bug Bounty-ready)
# ---------------------------------------------------------------------------

_SEVERITY_EMOJI = {
    "critical": "🔴",
    "high": "🟠",
    "medium": "🟡",
    "low": "🔵",
    "info": "⚪",
}


def _render_markdown_finding(lines: list[str], index: int, f: dict) -> None:
    sev = f.get("severity", "info")
    emoji = _SEVERITY_EMOJI.get(sev, "⚪")
    verified = "✅ Verified" if f.get("verified") is True else "⚠️ Unverified"
    cat = f.get("category", "unknown")

    lines.extend([
        f"### {index}. {emoji} [{sev.upper()}] {f.get('title', cat)}",
        "",
        f"- **Category:** {cat}",
        f"- **Severity:** {sev.upper()} {emoji}",
        f"- **Status:** {verified}",
        f"- **Evidence class:** {classify_finding(f)}",
    ])
    if f.get("exploitation_proof"):
        lines.append(f"- **Exploitation proof:** {f['exploitation_proof']}")

    if f.get("url"):
        lines.append(f"- **URL:** `{f['url']}`")
    if f.get("cwe"):
        lines.append(f"- **CWE:** {f['cwe']}")
    if f.get("cvss"):
        lines.append(f"- **CVSS:** {f['cvss']}")
    if f.get("owasp"):
        lines.append(f"- **OWASP:** {f['owasp']}")
    if f.get("tool"):
        lines.append(f"- **Tool:** {f['tool']}")

    lines.append("")

    detail = _finding_desc(f)
    if detail:
        lines.extend(["**Description:**", "", str(detail)[:1000], ""])

    evidence = f.get("evidence", "")
    if evidence:
        lines.extend(["**Evidence:**", "", "```", str(evidence)[:500], "```", ""])

    remediation = f.get("remediation", "")
    if remediation:
        lines.extend(["**Remediation:**", "", str(remediation)[:500], ""])

    lines.extend(["---", ""])


def export_markdown(report: dict) -> str:
    """
    Convert an AgenticScanner report dict to bug bounty-ready Markdown.
    
    Args:
        report: The scan report from _generate_report()
        
    Returns:
        Markdown string
    """
    target = report.get("target", "unknown")
    findings = report.get("findings", [])
    counts = report.get("findings_count", {})

    classes = report.get("finding_class_counts", {})
    headline = report.get("headline", {})
    if not classes:
        from agenticscanner.reporting.classification import annotate_report
        report = annotate_report(report)
        findings = report.get("findings", [])
        classes = report.get("finding_class_counts", {})
        headline = report.get("headline", {})

    lines = [
        f"# Penetration Test Report — {target}",
        "",
        f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"**Engine:** AgenticScanner {report.get('engine_version', 'v7')}",
        f"**Duration:** {report.get('scan_time', 'N/A')}",
        f"**Iterations:** {report.get('iterations', 0)}",
        "",
        "## Summary",
        "",
        f"**Confirmed exploitation:** {classes.get('confirmed_exploit', 0)} finding(s) — "
        f"highest confirmed severity: {headline.get('highest_confirmed_severity', 'none')}",
        f"**Active, unconfirmed:** {classes.get('active_unconfirmed', 0)} | "
        f"**Passive/perimeter:** {classes.get('passive_perimeter', 0)}",
        "",
        f"| Severity | Count |",
        f"|----------|-------|",
        f"| 🔴 Critical | {counts.get('critical', 0)} |",
        f"| 🟠 High | {counts.get('high', 0)} |",
        f"| 🟡 Medium | {counts.get('medium', 0)} |",
        f"| 🔵 Low | {counts.get('low', 0)} |",
        f"| ⚪ Info | {counts.get('info', 0)} |",
        f"| **Total** | **{counts.get('total', len(findings))}** |",
        "",
    ]
    
    warnings = report.get("coverage_warnings", [])
    if warnings:
        from html import escape
        lines.extend(["## Coverage limitations", "",
                      "Untested areas may contain vulnerabilities; no findings does not establish full coverage.", ""])
        lines.extend("- " + escape(str(warning)).replace("\n", " ") for warning in warnings)
        lines.append("")

    # Executive summary from AI
    ai_summary = report.get("ai_executive_summary", "")
    if ai_summary and not ai_summary.startswith("Failed"):
        lines.extend([
            "## Executive Summary",
            "",
            ai_summary,
            "",
        ])
    
    # Technologies
    kb = report.get("knowledge_base", {})
    techs = kb.get("technologies", [])
    if techs:
        lines.extend([
            "## Detected Technologies",
            "",
            ", ".join(f"`{t}`" for t in techs[:30]),
            "",
        ])
    
    # Findings grouped by evidence class, severity-sorted inside each section.
    from agenticscanner.reporting.classification import CLASS_LABELS, CLASS_ORDER
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_findings = sorted(
        findings,
        key=lambda f: (CLASS_ORDER.index(classify_finding(f)),
                       severity_order.get(f.get("severity", "info"), 5)),
    )

    if sorted_findings:
        total = len(sorted_findings)
        index = 0
        for finding_class in CLASS_ORDER:
            group = [f for f in sorted_findings if classify_finding(f) == finding_class]
            if not group:
                continue
            lines.extend([f"## {CLASS_LABELS[finding_class]} ({len(group)} of {total})", ""])
            if finding_class == "confirmed_exploit":
                lines.extend(["Exploitation was demonstrated for these findings; "
                              "the headline risk is derived from this section only.", ""])
            elif finding_class == "passive_perimeter":
                lines.extend(["Site-wide hygiene observations; these do not demonstrate "
                              "exploitation and must not outrank confirmed findings.", ""])
            else:
                lines.extend(["Active observations that still need manual confirmation; "
                              "they are not counted as exploited vulnerabilities.", ""])
            for f in group:
                index += 1
                _render_markdown_finding(lines, index, f)

    # Compliance
    compliance = report.get("compliance_summary", {})
    if compliance:
        lines.extend(["## Compliance Mapping", ""])
        for std, items in compliance.items():
            if items:
                lines.append(f"### {std}")
                lines.append("")
                if isinstance(items, dict):
                    for sub_key, sub_items in list(items.items())[:20]:
                        if isinstance(sub_items, list):
                            lines.append(f"**{sub_key}:** {', '.join(str(s) for s in sub_items)}")
                        else:
                            lines.append(f"**{sub_key}:** {sub_items}")
                    lines.append("")
                elif isinstance(items, list):
                    for item in items[:20]:
                        lines.append(f"- {item}")
                    lines.append("")
                else:
                    lines.append(f"- {items}")
                    lines.append("")
    
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# PDF Export
# ---------------------------------------------------------------------------

def export_pdf(report: dict) -> bytes:
    """Export report as PDF bytes.
    
    Tries weasyprint first (high-quality HTML→PDF), falls back to fpdf2
    (lightweight, no external deps), then returns empty bytes if neither available.
    """
    if "finding_class_counts" not in report:
        from agenticscanner.reporting.classification import annotate_report
        report = annotate_report(report)
    # Strategy 1: weasyprint (best quality — uses the HTML template)
    try:
        from weasyprint import HTML as WeasyprintHTML
        html_content = _build_pdf_html(report)
        pdf_bytes = WeasyprintHTML(string=html_content).write_pdf()
        logger.info("[Export] PDF generated via weasyprint")
        return pdf_bytes
    except ImportError:
        pass
    except Exception as e:
        logger.debug(f"[Export] weasyprint failed: {e}")

    # Strategy 2: fpdf2 (lightweight, no system deps)
    try:
        from fpdf import FPDF

        pdf = FPDF()
        pdf.set_auto_page_break(auto=True, margin=15)
        pdf.add_page()

        # Title
        pdf.set_font("Helvetica", "B", 20)
        pdf.cell(0, 15, "AgenticScanner - Pentest Report", new_x="LMARGIN", new_y="NEXT", align="C")
        pdf.ln(5)

        # Meta
        pdf.set_font("Helvetica", "", 10)
        pdf.cell(0, 6, f"Target: {report.get('target', 'N/A')}", new_x="LMARGIN", new_y="NEXT")
        pdf.cell(0, 6, f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M')}", new_x="LMARGIN", new_y="NEXT")
        pdf.cell(0, 6, f"Duration: {report.get('scan_time', 'N/A')} | Iterations: {report.get('iterations', 'N/A')}", new_x="LMARGIN", new_y="NEXT")
        pdf.cell(0, 6, f"Engine: {report.get('engine_version', 'N/A')}", new_x="LMARGIN", new_y="NEXT")
        pdf.ln(5)

        warnings = list(report.get("coverage_warnings", []))
        if warnings:
            pdf.set_font("Helvetica", "B", 11)
            pdf.cell(0, 7, "Coverage limitations", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 8)
            for warning in warnings:
                safe_warning = str(warning).encode("latin-1", "replace").decode("latin-1")
                pdf.multi_cell(0, 4, f"- {safe_warning}")
            pdf.multi_cell(0, 4, "Untested areas may contain vulnerabilities; no findings does not "
                                 "establish full coverage.")
            pdf.ln(4)

        # Summary counts
        counts = report.get("findings_count", {})
        pdf.set_font("Helvetica", "B", 14)
        pdf.cell(0, 10, "Findings Summary", new_x="LMARGIN", new_y="NEXT")
        pdf.set_font("Helvetica", "", 10)
        for sev in ["critical", "high", "medium", "low", "info"]:
            c = counts.get(sev, 0)
            if c:
                pdf.cell(0, 6, f"  {sev.upper()}: {c}", new_x="LMARGIN", new_y="NEXT")
        pdf.cell(0, 6, f"  Total: {counts.get('total', 0)}", new_x="LMARGIN", new_y="NEXT")
        classes = report.get("finding_class_counts", {})
        if classes:
            pdf.cell(0, 6, f"  Confirmed exploitation: {classes.get('confirmed_exploit', 0)}"
                           f" | Active unconfirmed: {classes.get('active_unconfirmed', 0)}"
                           f" | Passive/perimeter: {classes.get('passive_perimeter', 0)}",
                     new_x="LMARGIN", new_y="NEXT")
        pdf.ln(5)

        # Executive Summary
        ai_summary = report.get("ai_executive_summary", "")
        if ai_summary:
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, "Executive Summary", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 9)
            # fpdf2 multi_cell handles wrapping
            safe_summary = ai_summary.encode('latin-1', 'replace').decode('latin-1')
            pdf.multi_cell(0, 5, safe_summary[:3000])
            pdf.ln(5)

        # Findings detail
        findings = report.get("findings", [])
        if findings:
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, "Detailed Findings", new_x="LMARGIN", new_y="NEXT")

            for i, f in enumerate(findings, 1):
                pdf.set_font("Helvetica", "B", 11)
                title = f.get("title", f.get("category", "Finding"))
                severity = f.get("severity", "info").upper()
                safe_title = f"[{severity}] {title}".encode('latin-1', 'replace').decode('latin-1')
                pdf.cell(0, 8, f"{i}. {safe_title}", new_x="LMARGIN", new_y="NEXT")

                pdf.set_font("Helvetica", "", 9)
                detail = str(_finding_desc(f))[:800]
                safe_detail = detail.encode('latin-1', 'replace').decode('latin-1')
                pdf.multi_cell(0, 4, safe_detail)
                pdf.set_font("Helvetica", "I", 8)
                proof = f.get("exploitation_proof") or "(none — not confirmed as exploited)"
                pdf.cell(0, 5, f"Evidence class: {classify_finding(f)} | Proof: {str(proof)[:120]}",
                         new_x="LMARGIN", new_y="NEXT")

                # CVSS/CWE
                meta_parts = []
                if f.get("cvss"):
                    meta_parts.append(f"CVSS: {f['cvss']}")
                if f.get("cwe"):
                    meta_parts.append(f"CWE: {f['cwe']}")
                if f.get("owasp"):
                    meta_parts.append(f"OWASP: {f['owasp']}")
                if meta_parts:
                    pdf.set_font("Helvetica", "I", 8)
                    pdf.cell(0, 5, " | ".join(meta_parts), new_x="LMARGIN", new_y="NEXT")

                pdf.ln(3)

        # Compliance
        compliance = report.get("compliance_summary", {})
        if compliance:
            pdf.add_page()
            pdf.set_font("Helvetica", "B", 14)
            pdf.cell(0, 10, "Compliance Mapping", new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 9)
            for std, items in compliance.items():
                if not items:
                    continue
                # compliance values may be a dict {control: status}, a list, or a scalar — normalize to
                # display strings. Slicing a dict directly (items[:15]) raised KeyError(slice(None,15,None))
                # and killed PDF export entirely (seen in the brokencrystals run).
                if isinstance(items, dict):
                    rows = [f"{k}: {v}" for k, v in items.items()]
                elif isinstance(items, (list, tuple, set)):
                    rows = [str(x) for x in items]
                else:
                    rows = [str(items)]
                pdf.set_font("Helvetica", "B", 10)
                pdf.cell(0, 7, str(std), new_x="LMARGIN", new_y="NEXT")
                pdf.set_font("Helvetica", "", 8)
                for item in rows[:15]:
                    safe_item = str(item).encode('latin-1', 'replace').decode('latin-1')
                    pdf.cell(0, 4, f"  - {safe_item}", new_x="LMARGIN", new_y="NEXT")

        pdf_bytes = pdf.output()
        logger.info("[Export] PDF generated via fpdf2")
        return pdf_bytes

    except ImportError:
        logger.warning("[Export] Neither weasyprint nor fpdf2 available — PDF export skipped. "
                      "Install with: pip install fpdf2")
        return b""
    except Exception as e:
        logger.error(f"[Export] PDF generation failed: {e}")
        return b""


def _build_pdf_html(report: dict) -> str:
    """Build a self-contained HTML string for PDF conversion via weasyprint."""
    findings = report.get("findings", [])
    counts = report.get("findings_count", {})
    target = report.get("target", "N/A")
    scan_time = report.get("scan_time", "N/A")

    findings_html = ""
    for i, f in enumerate(findings, 1):
        sev = f.get("severity", "info").upper()
        color = {"CRITICAL": "#dc2626", "HIGH": "#ea580c", "MEDIUM": "#d97706",
                 "LOW": "#2563eb", "INFO": "#6b7280"}.get(sev, "#6b7280")
        findings_html += f"""
        <div style="border-left: 4px solid {color}; padding: 8px 12px; margin: 10px 0; background: #fafafa;">
            <h3 style="margin: 0; color: {color};">[{sev}] {f.get("title", f.get("category", ""))}</h3>
            <p style="margin: 4px 0; font-size: 12px; color: #555;">
                Evidence class: {classify_finding(f)} | CVSS: {f.get("cvss", "N/A")} | CWE: {f.get("cwe", "N/A")} | OWASP: {f.get("owasp", "N/A")}
            </p>
            <p>{str(_finding_desc(f))[:600]}</p>
        </div>"""

    ai_summary = report.get("ai_executive_summary", "")
    warnings = list(report.get("coverage_warnings", []))
    warnings_html = ""
    if warnings:
        warnings_html = (
            '<div class="meta" role="note"><strong>Coverage limitations</strong>'
            "<p>Untested areas may contain vulnerabilities; no findings does not establish full coverage.</p>"
            "<ul>" + "".join(f"<li>{escape(str(w))}</li>" for w in warnings) + "</ul></div>"
        )

    return f"""<!DOCTYPE html>
<html><head><meta charset="utf-8">
<style>
    body {{ font-family: Helvetica, Arial, sans-serif; margin: 40px; color: #333; font-size: 13px; }}
    h1 {{ color: #1a1a2e; border-bottom: 2px solid #e94560; padding-bottom: 10px; }}
    h2 {{ color: #1a1a2e; margin-top: 30px; }}
    .meta {{ background: #f0f0f0; padding: 15px; border-radius: 5px; margin: 15px 0; }}
    .summary-box {{ display: flex; gap: 15px; margin: 15px 0; }}
    .sev-box {{ padding: 10px 20px; border-radius: 5px; color: white; text-align: center; font-weight: bold; }}
</style></head><body>
<h1>AgenticScanner - Pentest Report</h1>
<div class="meta">
    <strong>Target:</strong> {target}<br>
    <strong>Date:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M')}<br>
    <strong>Duration:</strong> {scan_time} | <strong>Engine:</strong> {report.get("engine_version", "N/A")}
</div>
{warnings_html}
<div class="summary-box">
    <div class="sev-box" style="background:#dc2626">CRITICAL: {counts.get("critical", 0)}</div>
    <div class="sev-box" style="background:#ea580c">HIGH: {counts.get("high", 0)}</div>
    <div class="sev-box" style="background:#d97706">MEDIUM: {counts.get("medium", 0)}</div>
    <div class="sev-box" style="background:#2563eb">LOW: {counts.get("low", 0)}</div>
    <div class="sev-box" style="background:#6b7280">INFO: {counts.get("info", 0)}</div>
</div>
<p><strong>Confirmed exploitation:</strong> {report.get("finding_class_counts", {}).get("confirmed_exploit", 0)} finding(s);
headline severity from confirmed exploitation only:
{report.get("headline", {}).get("highest_confirmed_severity", "none")}.</p>
{"<h2>Executive Summary</h2><p>" + ai_summary[:3000] + "</p>" if ai_summary else ""}
<h2>Findings ({counts.get("total", 0)})</h2>
{findings_html}
</body></html>"""


# ---------------------------------------------------------------------------
# Unified export function
# ---------------------------------------------------------------------------

def export_report(report: dict, output_dir: str | Path, base_name: str,
                  formats: list[str] | None = None) -> dict[str, Path]:
    """
    Export report in multiple formats.
    
    Args:
        report: Scan report dict from _generate_report()
        output_dir: Directory to write files to
        base_name: Base filename (e.g. "agentic_report_20250101_120000")
        formats: List of formats to export. Default: all.
                 Options: "sarif", "csv", "markdown", "pdf"
    
    Returns:
        Dict mapping format name to output file Path
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    if formats is None:
        formats = ["sarif", "csv", "markdown", "pdf"]
    
    exported: dict[str, Path] = {}
    
    for fmt in formats:
        try:
            if fmt == "sarif":
                content = export_sarif(report)
                path = output_dir / f"{base_name}.sarif.json"
                path.write_text(content, encoding="utf-8")
                exported["sarif"] = path
                
            elif fmt == "csv":
                content = export_csv(report)
                path = output_dir / f"{base_name}.csv"
                path.write_text(content, encoding="utf-8")
                exported["csv"] = path
                
            elif fmt == "markdown" or fmt == "md":
                content = export_markdown(report)
                path = output_dir / f"{base_name}.md"
                path.write_text(content, encoding="utf-8")
                exported["markdown"] = path

            elif fmt == "pdf":
                pdf_bytes = export_pdf(report)
                if pdf_bytes:
                    path = output_dir / f"{base_name}.pdf"
                    path.write_bytes(pdf_bytes)
                    exported["pdf"] = path
                
            else:
                logger.warning(f"[Export] Unknown format: {fmt}")
                
        except Exception as e:
            logger.error(f"[Export] Failed to export {fmt}: {e}")
    
    return exported
