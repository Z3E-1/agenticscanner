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
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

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
        "fullDescription": {"text": finding.get("detail", finding.get("title", ""))[:1000]},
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
    cvss = finding.get("cvss")
    if cvss:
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
            "text": finding.get("detail", finding.get("title", "Unknown finding")),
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
    verified = finding.get("verified", False)
    result["properties"] = {
        "verified": verified,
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
                        },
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
            "detail": str(f.get("detail", ""))[:500],
            "cwe": f.get("cwe", ""),
            "cvss": f.get("cvss", ""),
            "owasp": f.get("owasp", ""),
            "verified": "YES" if f.get("verified") else "NO",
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
    
    # Findings sorted by severity
    severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sorted_findings = sorted(findings, key=lambda f: severity_order.get(f.get("severity", "info"), 5))
    
    if sorted_findings:
        lines.extend(["## Findings", ""])
        
        for idx, f in enumerate(sorted_findings, 1):
            sev = f.get("severity", "info")
            emoji = _SEVERITY_EMOJI.get(sev, "⚪")
            verified = "✅ Verified" if f.get("verified") else "⚠️ Unverified"
            cat = f.get("category", "unknown")
            
            lines.extend([
                f"### {idx}. {emoji} [{sev.upper()}] {f.get('title', cat)}",
                "",
                f"- **Category:** {cat}",
                f"- **Severity:** {sev.upper()} {emoji}",
                f"- **Status:** {verified}",
            ])
            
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
            
            detail = f.get("detail", "")
            if detail:
                lines.extend([
                    "**Description:**",
                    "",
                    str(detail)[:1000],
                    "",
                ])
            
            evidence = f.get("evidence", "")
            if evidence:
                lines.extend([
                    "**Evidence:**",
                    "",
                    f"```",
                    str(evidence)[:500],
                    f"```",
                    "",
                ])
            
            remediation = f.get("remediation", "")
            if remediation:
                lines.extend([
                    "**Remediation:**",
                    "",
                    str(remediation)[:500],
                    "",
                ])
            
            lines.append("---")
            lines.append("")
    
    # Compliance
    compliance = report.get("compliance_summary", {})
    if compliance:
        lines.extend(["## Compliance Mapping", ""])
        for std, items in compliance.items():
            if items:
                lines.append(f"### {std}")
                lines.append("")
                for item in items[:20]:
                    lines.append(f"- {item}")
                lines.append("")
    
    return "\n".join(lines)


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
                 Options: "sarif", "csv", "markdown"
    
    Returns:
        Dict mapping format name to output file Path
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    if formats is None:
        formats = ["sarif", "csv", "markdown"]
    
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
                
            else:
                logger.warning(f"[Export] Unknown format: {fmt}")
                
        except Exception as e:
            logger.error(f"[Export] Failed to export {fmt}: {e}")
    
    return exported
