"""
Delta Reporting — Compare current scan with previous scans.

Generates a diff showing new, resolved, and persistent findings
between the current scan and the most recent previous scan for
the same target.
"""
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


def _finding_signature(finding: dict) -> str:
    """Create a stable signature for deduplication across scans.
    
    Uses category + URL/endpoint + key detail fragment to match findings.
    """
    cat = finding.get("category", "unknown")
    url = finding.get("url", finding.get("target", ""))
    # Use first 100 chars of detail for fuzzy matching
    detail_prefix = str(finding.get("detail", ""))[:100].strip().lower()
    return f"{cat}|{url}|{detail_prefix}"


def _find_previous_report(target: str, current_report_path: Path,
                          reports_dir: Path) -> Optional[Path]:
    """Find the most recent previous report JSON for the same target."""
    candidates = []
    for p in reports_dir.glob("agentic_report_*.json"):
        if p == current_report_path:
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if data.get("target", "").rstrip("/") == target.rstrip("/"):
                candidates.append((p.stat().st_mtime, p))
        except (json.JSONDecodeError, OSError, KeyError):
            continue

    if not candidates:
        return None
    candidates.sort(key=lambda x: x[0], reverse=True)
    return candidates[0][1]


def generate_delta(current_report: dict, reports_dir: str | Path,
                   current_report_path: Optional[Path] = None) -> dict:
    """Generate a delta report comparing current findings to the previous scan.
    
    Args:
        current_report: The current scan's report dict
        reports_dir: Directory containing previous report JSONs
        current_report_path: Path of current report (to exclude from comparison)
    
    Returns:
        Delta dict with keys:
          - has_previous: bool
          - previous_scan: metadata about previous scan
          - new_findings: findings only in current scan
          - resolved_findings: findings only in previous scan (fixed)
          - persistent_findings: findings in both scans
          - summary: human-readable summary string
    """
    reports_dir = Path(reports_dir)
    target = current_report.get("target", "")

    prev_path = _find_previous_report(target, current_report_path, reports_dir)
    if not prev_path:
        return {
            "has_previous": False,
            "summary": "No previous scan found for comparison.",
            "new_findings": [],
            "resolved_findings": [],
            "persistent_findings": [],
        }

    try:
        prev_report = json.loads(prev_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as e:
        logger.warning(f"[Delta] Failed to read previous report: {e}")
        return {
            "has_previous": False,
            "summary": f"Failed to read previous report: {e}",
            "new_findings": [],
            "resolved_findings": [],
            "persistent_findings": [],
        }

    # Build signature maps
    current_findings = current_report.get("findings", [])
    prev_findings = prev_report.get("findings", [])

    current_sigs = {_finding_signature(f): f for f in current_findings}
    prev_sigs = {_finding_signature(f): f for f in prev_findings}

    current_keys = set(current_sigs.keys())
    prev_keys = set(prev_sigs.keys())

    new_keys = current_keys - prev_keys
    resolved_keys = prev_keys - current_keys
    persistent_keys = current_keys & prev_keys

    new_findings = [current_sigs[k] for k in new_keys]
    resolved_findings = [prev_sigs[k] for k in resolved_keys]
    persistent_findings = [current_sigs[k] for k in persistent_keys]

    # Sort by severity
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for lst in (new_findings, resolved_findings, persistent_findings):
        lst.sort(key=lambda f: sev_order.get(f.get("severity", "info"), 5))

    # Build summary
    lines = [
        f"Delta Report: {target}",
        f"Current scan: {current_report.get('scan_time', 'N/A')} | {len(current_findings)} findings",
        f"Previous scan: {prev_report.get('scan_time', 'N/A')} | {len(prev_findings)} findings",
        f"Previous report: {prev_path.name}",
        "",
        f"  NEW findings:        {len(new_findings)}",
        f"  RESOLVED findings:   {len(resolved_findings)}",
        f"  PERSISTENT findings: {len(persistent_findings)}",
    ]

    if new_findings:
        lines.append("\n  New findings:")
        for f in new_findings[:10]:
            lines.append(f"    [{f.get('severity', 'info').upper()}] {f.get('title', f.get('category', ''))}")

    if resolved_findings:
        lines.append("\n  Resolved findings:")
        for f in resolved_findings[:10]:
            lines.append(f"    [{f.get('severity', 'info').upper()}] {f.get('title', f.get('category', ''))}")

    return {
        "has_previous": True,
        "previous_scan": {
            "report_file": prev_path.name,
            "scan_time": prev_report.get("scan_time", ""),
            "findings_count": len(prev_findings),
            "session_id": prev_report.get("session_id", ""),
        },
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "persistent_findings": persistent_findings,
        "new_count": len(new_findings),
        "resolved_count": len(resolved_findings),
        "persistent_count": len(persistent_findings),
        "summary": "\n".join(lines),
    }
