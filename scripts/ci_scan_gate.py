#!/usr/bin/env python3
"""Produce a secret-minimal CI gate summary from AgenticScanner JSON reports."""

import argparse
import json
from pathlib import Path
import sys


EXIT_COMPLETE = 0
EXIT_INVALID = 1
EXIT_INCOMPLETE = 2
EXIT_VERIFIED_FINDINGS = 3


def _strict_json(path: Path) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate key: {key}")
            result[key] = value
        return result

    if path.stat().st_size > 50_000_000:
        raise ValueError("report exceeds 50 MB")
    value = json.loads(
        path.read_text(encoding="utf-8"),
        object_pairs_hook=unique,
        parse_constant=lambda token: (_ for _ in ()).throw(ValueError(f"non-finite number: {token}")),
    )
    if not isinstance(value, dict):
        raise ValueError("report root must be an object")
    return value


def _latest_report(report_dir: Path, report_name: str = "") -> Path:
    if report_name:
        candidate = Path(report_name)
        path = candidate if candidate.is_absolute() else report_dir / candidate
        if not path.is_file():
            raise ValueError("requested report does not exist")
        if report_dir.resolve() not in path.resolve().parents:
            raise ValueError("requested report escapes report directory")
        return path
    candidates = sorted(
        (path for path in report_dir.glob("agentic_report_*.json") if path.is_file()),
        key=lambda path: (path.stat().st_mtime_ns, path.name),
        reverse=True,
    )
    if not candidates:
        raise ValueError("no agentic report JSON found")
    return candidates[0]


def summarize(report: dict, scan_exit_code: int) -> tuple[dict, int]:
    findings = report.get("findings")
    if not isinstance(findings, list):
        raise ValueError("findings must be a list")
    verified = [
        finding for finding in findings
        if isinstance(finding, dict)
        and (finding.get("verified") is True or finding.get("confirmed") is True)
    ]
    policy = report.get("execution_policy", {})
    if policy is None:
        policy = {}
    if not isinstance(policy, dict):
        raise ValueError("execution_policy must be an object")
    coverage = report.get("web_audit_coverage", [])
    if coverage is None:
        coverage = []
    if not isinstance(coverage, list):
        raise ValueError("web_audit_coverage must be a list")
    coverage_incomplete = any(
        isinstance(item, dict)
        and isinstance(item.get("coverage"), dict)
        and item["coverage"].get("status") == "incomplete"
        for item in coverage
    )
    incomplete = (
        scan_exit_code == EXIT_INCOMPLETE
        or report.get("incomplete") is True
        or policy.get("status") == "incomplete"
        or coverage_incomplete
    )
    severity_counts = {}
    for finding in verified:
        severity = str(finding.get("severity") or "unknown").lower()
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    summary = {
        "schema_version": 1,
        "evidence_kind": "ci_scan_gate_summary",
        "status": "incomplete" if incomplete else "complete",
        "scan_exit_code": int(scan_exit_code),
        "finding_counts": {
            "reported": len(findings),
            "verified": len(verified),
            "verified_by_severity": dict(sorted(severity_counts.items())),
        },
        "coverage": {
            "web_audit_snapshots": len(coverage),
            "incomplete": coverage_incomplete,
        },
        "policy": {
            "mode": policy.get("mode", ""),
            "status": policy.get("status", ""),
            "tool_calls": policy.get("tool_calls"),
            "http_requests": policy.get("http_requests"),
        },
        "target_fingerprint_present": bool(report.get("target")),
        "contains_raw_report": False,
    }
    exit_code = EXIT_INCOMPLETE if incomplete else EXIT_VERIFIED_FINDINGS if verified else EXIT_COMPLETE
    return summary, exit_code


def sarif(summary: dict) -> dict:
    level = "error" if summary["finding_counts"]["verified"] else "warning" \
        if summary["status"] == "incomplete" else "note"
    rule_id = "agenticscanner-verified-findings" if level == "error" \
        else "agenticscanner-incomplete-scan" if level == "warning" \
        else "agenticscanner-scan-complete"
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "AgenticScanner CI Gate",
                "informationUri": "https://github.com/Z3E-1/agenticscanner",
                "rules": [{"id": rule_id, "shortDescription": {"text": rule_id}}],
            }},
            "results": [{
                "ruleId": rule_id,
                "level": level,
                "message": {
                    "text": (
                        f"Scan {summary['status']}: "
                        f"{summary['finding_counts']['verified']} verified findings."
                    )
                },
            }],
        }],
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--report-dir", type=Path, required=True)
    parser.add_argument("--report", default="")
    parser.add_argument("--scan-exit-code", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--sarif", type=Path)
    args = parser.parse_args(argv)
    try:
        path = _latest_report(args.report_dir, args.report)
        report = _strict_json(path)
        summary, exit_code = summarize(report, args.scan_exit_code)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(summary, indent=2, ensure_ascii=True, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        if args.sarif:
            args.sarif.parent.mkdir(parents=True, exist_ok=True)
            args.sarif.write_text(
                json.dumps(sarif(summary), indent=2, ensure_ascii=True, allow_nan=False) + "\n",
                encoding="utf-8",
            )
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        print(f"Invalid CI scan report: {exc}", file=sys.stderr)
        return EXIT_INVALID
    print(json.dumps(summary, ensure_ascii=True, allow_nan=False))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
