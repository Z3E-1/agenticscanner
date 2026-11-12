import csv
import io
import json

import pytest

from agenticscanner.reporting.bounty_report import BountyReportGenerator
from agenticscanner.reporting.exporter import export_csv, export_markdown, export_sarif


@pytest.mark.parametrize("status", [False, None, "false", "true", 1])
def test_exporters_require_explicit_boolean_verification(status):
    report = {"findings": [{"title": "Candidate", "category": "sqli", "severity": "high",
                             "verified": status}]}
    result = json.loads(export_sarif(report))["runs"][0]["results"][0]
    assert result["properties"]["verified"] is False
    assert next(csv.DictReader(io.StringIO(export_csv(report))))["verified"] == "NO"
    assert "Unverified" in export_markdown(report)


def test_bounty_distinguishes_verified_findings_from_unverified_candidates(tmp_path):
    report = BountyReportGenerator(str(tmp_path)).generate({"target": "http://lab.test", "findings": [
        {"title": "Candidate SQLi", "category": "sqli", "severity": "critical", "verified": False},
        {"title": "Missing header", "category": "headers", "severity": "low", "verified": True},
    ]})
    assert report["verified_findings"] == 1
    assert report["unverified_findings"] == 1
    assert "2 vulnerabilities" not in report["executive_summary"]
    assert "Exploitation was demonstrated for 0 finding(s)" in report["executive_summary"]
    assert "1 active observation(s) still require manual confirmation" in report["executive_summary"]
    for extension in ("md", "html"):
        text = next(tmp_path.glob("*." + extension)).read_text(encoding="utf-8")
        assert "Unverified — needs manual verification" in text
        assert "Verified finding" in text
