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
from urllib.parse import urlsplit, urlunsplit

from agenticscanner.reporting.finding_lifecycle import (
    _scan_complete,
    finding_signature,
)

logger = logging.getLogger(__name__)


def _finding_signature(finding: dict) -> str:
    """Create a stable identity from vulnerability class and affected location.

    Evidence, descriptions and severity can change between scans and therefore
    must not turn a persistent issue into a new/resolved pair. Query values are
    omitted while parameter names remain part of the location.
    """
    return finding_signature(finding)


def _target_identity(target: str) -> str:
    """Normalize target scheme/host/default port without folding path case."""
    target = str(target or "").strip()
    try:
        parts = urlsplit(target)
        if parts.scheme and parts.hostname:
            scheme = parts.scheme.casefold()
            hostname = parts.hostname.casefold()
            if ":" in parts.hostname and not parts.hostname.startswith("["):
                hostname = f"[{hostname}]"
            port = parts.port
            if port is not None and not ((scheme == "http" and port == 80)
                                         or (scheme == "https" and port == 443)):
                hostname = f"{hostname}:{port}"
            return urlunsplit((scheme, hostname, parts.path.rstrip("/"),
                               parts.query, ""))
    except (ValueError, UnicodeError):
        pass
    return target.rstrip("/")


def _find_previous_report(target: str, current_report_path: Path,
                          reports_dir: Path) -> Optional[Path]:
    """Find the most recent previous report JSON for the same target."""
    candidates = []
    target_identity = _target_identity(target)
    for p in reports_dir.glob("agentic_report_*.json"):
        if p == current_report_path:
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
            if _target_identity(data.get("target", "")) == target_identity:
                candidates.append((p.stat().st_mtime, p))
        except (json.JSONDecodeError, OSError, KeyError, AttributeError):
            continue

    if not candidates:
        return None
    candidates.sort(key=lambda x: (x[0], x[1].name), reverse=True)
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
          - severity_changes: persistent findings whose severity changed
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
            "severity_changes": [],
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
            "severity_changes": [],
        }

    # Build signature maps
    current_findings = current_report.get("findings", [])
    prev_findings = prev_report.get("findings", [])

    current_sigs = {_finding_signature(f): f for f in current_findings}
    prev_sigs = {_finding_signature(f): f for f in prev_findings}

    current_keys = set(current_sigs.keys())
    prev_keys = set(prev_sigs.keys())

    new_keys = current_keys - prev_keys
    resolution_safe = _scan_complete(current_report)
    resolved_keys = (prev_keys - current_keys) if resolution_safe else set()
    persistent_keys = current_keys & prev_keys

    new_findings = [current_sigs[k] for k in sorted(new_keys)]
    resolved_findings = [prev_sigs[k] for k in sorted(resolved_keys)]
    persistent_findings = [current_sigs[k] for k in sorted(persistent_keys)]
    severity_changes = [
        {
            "previous": prev_sigs[key],
            "current": current_sigs[key],
            "previous_severity": str(prev_sigs[key].get("severity", "info")).casefold(),
            "current_severity": str(current_sigs[key].get("severity", "info")).casefold(),
        }
        for key in persistent_keys
        if str(prev_sigs[key].get("severity", "info")).casefold()
        != str(current_sigs[key].get("severity", "info")).casefold()
    ]

    # Sort by severity
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    for lst in (new_findings, resolved_findings, persistent_findings):
        lst.sort(key=lambda f: sev_order.get(f.get("severity", "info"), 5))
    severity_changes.sort(key=lambda change: sev_order.get(change["current_severity"], 5))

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
        f"  SEVERITY CHANGES:    {len(severity_changes)}",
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
        "severity_changes": severity_changes,
        "new_count": len(new_findings),
        "resolved_count": len(resolved_findings),
        "persistent_count": len(persistent_findings),
        "severity_change_count": len(severity_changes),
        "resolution_suppressed": not resolution_safe,
        "uncertain_absences": (
            [prev_sigs[k] for k in sorted(prev_keys - current_keys)]
            if not resolution_safe else []
        ),
        "summary": "\n".join(lines),
    }
