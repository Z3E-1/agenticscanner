import json
from pathlib import Path
import yaml

import pytest

from scripts.ci_scan_gate import (
    EXIT_COMPLETE, EXIT_INCOMPLETE, EXIT_VERIFIED_FINDINGS, sarif, summarize,
)


def test_complete_scan_without_verified_findings_passes():
    summary, code = summarize({
        "findings": [{"verified": False, "severity": "info"}],
        "execution_policy": {"mode": "bounded", "status": "complete"},
        "web_audit_coverage": [],
    }, 0)
    assert code == EXIT_COMPLETE
    assert summary["finding_counts"] == {
        "reported": 1, "verified": 0, "verified_by_severity": {},
    }
    assert "url" not in json.dumps(summary)


@pytest.mark.parametrize("policy_status,coverage_status,scan_code", [
    ("incomplete", "", 0),
    ("complete", "incomplete", 0),
    ("complete", "", EXIT_INCOMPLETE),
])
def test_incomplete_policy_coverage_or_cli_exit_is_distinct(policy_status, coverage_status, scan_code):
    coverage = [] if not coverage_status else [{"coverage": {"status": coverage_status}}]
    _summary, code = summarize({
        "findings": [],
        "execution_policy": {"mode": "bounded", "status": policy_status},
        "web_audit_coverage": coverage,
    }, scan_code)
    assert code == EXIT_INCOMPLETE


def test_verified_findings_fail_with_distinct_exit_and_only_counts():
    summary, code = summarize({
        "target": "https://private.example.test/path?secret=value",
        "findings": [
            {"verified": True, "severity": "high", "url": "private", "evidence": "secret"},
            {"confirmed": True, "severity": "critical"},
            {"verified": False, "severity": "low"},
        ],
        "execution_policy": {"mode": "bounded", "status": "complete"},
        "web_audit_coverage": [],
    }, 0)
    assert code == EXIT_VERIFIED_FINDINGS
    assert summary["finding_counts"]["verified"] == 2
    serialized = json.dumps(summary)
    assert "secret" not in serialized and "private.example" not in serialized
    document = sarif(summary)
    serialized_sarif = json.dumps(document)
    assert document["runs"][0]["results"][0]["ruleId"] == "agenticscanner-verified-findings"
    assert "private.example" not in serialized_sarif and "secret" not in serialized_sarif


@pytest.mark.parametrize("mutation", [
    {"findings": {}},
    {"findings": [], "execution_policy": []},
    {"findings": [], "execution_policy": {}, "web_audit_coverage": {}},
])
def test_invalid_report_shapes_are_rejected(mutation):
    with pytest.raises(ValueError):
        summarize(mutation, 0)


def test_protected_scan_workflow_is_manual_bounded_and_does_not_upload_raw_reports():
    root = Path(__file__).resolve().parents[1]
    workflow = yaml.load(
        (root / ".github" / "workflows" / "protected-scan.yml").read_text(encoding="utf-8")
        , Loader=yaml.BaseLoader
    )

    assert list(workflow["on"]) == ["workflow_dispatch"]
    jobs = workflow["jobs"]["protected-scan"]["steps"]
    scan_step = next(step for step in jobs if step.get("name") == "Run bounded protected scan")
    artifact_step = next(step for step in jobs if step.get("name") == "Upload gate summary")
    text = scan_step["run"]
    uploaded = artifact_step["with"]["path"]

    assert "self-hosted" in workflow["jobs"]["protected-scan"]["runs-on"]
    assert "--policy-mode bounded" in text
    assert "--yes" in text
    assert "AUTHORIZED" in "\n".join(step.get("run", "") for step in jobs)
    assert "ci-gate-summary.json" in uploaded and "ci-reports" not in uploaded
