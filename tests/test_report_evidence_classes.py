import csv
import io
import json

from agenticscanner.reporting.classification import (annotate_report, classify_finding,
                                                     headline_risk)
from agenticscanner.reporting.exporter import (_build_pdf_html, export_csv, export_markdown,
                                               export_sarif)


def test_booleans_alone_are_not_exploit_confirmation():
    passive = {"category": "headers", "verified": True, "exploitable": True,
               "severity": "high"}
    active = {"category": "sqli", "verified": True, "exploitable": True,
              "finding_class": "confirmed_exploit", "evidence": "PROOF claimed by tool",
              "severity": "critical"}
    result = annotate_report({"findings": [passive, active]})
    assert result["finding_class_counts"] == {
        "confirmed_exploit": 0, "active_unconfirmed": 1, "passive_perimeter": 1}
    assert result["verification_counts"] == {"verified": 2, "exploitable_flag": 2}
    assert active["finding_class"] == "confirmed_exploit"  # input is untouched
    assert classify_finding(active) == "active_unconfirmed"
    assert result["headline"]["has_confirmed_exploitation"] is False
    assert result["headline"]["highest_confirmed_severity"] == "none"


def test_explicit_exploitation_proof_is_required_and_sufficient():
    proven = {"category": "sqli", "severity": "high", "verified": False,
              "exploitation_proof": "sqlmap dump extracted database content"}
    assert classify_finding(proven) == "confirmed_exploit"
    assert classify_finding({**proven, "exploitation_proof": "   "}) == "active_unconfirmed"
    assert classify_finding({**proven, "category": "headers"}) == "passive_perimeter"


def test_headline_uses_confirmed_severity_only():
    findings = [
        {"category": "headers", "severity": "critical", "finding_class": "passive_perimeter"},
        {"category": "xss", "severity": "low", "finding_class": "confirmed_exploit"},
        {"category": "sqli", "severity": "high", "finding_class": "confirmed_exploit"},
        {"category": "lfi", "severity": "medium", "finding_class": "active_unconfirmed"},
    ]
    headline = headline_risk(findings)
    assert headline == {"basis": "confirmed_exploit", "confirmed_count": 2,
                        "highest_confirmed_severity": "high",
                        "has_confirmed_exploitation": True}


def test_export_formats_keep_evidence_classes_separate():
    report = {"findings": [
        {"category": "headers", "severity": "high", "title": "Header", "verified": True},
        {"category": "sqli", "severity": "critical", "title": "SQLi",
         "verified": True, "exploitation_proof": "dump extracted rows"},
    ]}
    annotated = annotate_report(report)
    sarif = json.loads(export_sarif(annotated))
    results = sarif["runs"][0]["results"]
    assert next(r for r in results if r["properties"]["category"] == "headers")[
        "properties"]["finding_class"] == "passive_perimeter"
    assert next(r for r in results if r["properties"]["category"] == "sqli")[
        "properties"]["finding_class"] == "confirmed_exploit"
    rows = list(csv.DictReader(io.StringIO(export_csv(annotated))))
    assert {row["finding_class"] for row in rows} == {"passive_perimeter", "confirmed_exploit"}

    markdown = export_markdown(annotated)
    assert "## Confirmed exploitation (1 of 2)" in markdown
    assert "## Passive / perimeter observations (1 of 2)" in markdown
    assert "**Exploitation proof:** dump extracted rows" in markdown
    assert markdown.index("## Confirmed exploitation") < markdown.index("## Passive / perimeter")


def test_sarif_carries_coverage_warnings_and_headline():
    report = annotate_report({"findings": [], "coverage_warnings": ["render crawl failed"]})
    invocation = json.loads(export_sarif(report))["runs"][0]["invocations"][0]
    assert invocation["properties"]["coverage_warnings"] == ["render crawl failed"]
    assert invocation["properties"]["headline"]["has_confirmed_exploitation"] is False
    assert invocation["toolExecutionNotifications"] == [
        {"level": "warning", "message": {"text": "render crawl failed"}}]


def test_pdf_html_includes_escaped_coverage_warnings():
    html = _build_pdf_html({"findings": [], "coverage_warnings": ["<script>alert(1)</script>"]})
    assert "Coverage limitations" in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html


def test_bounty_preserves_explicit_zero_score_for_unverified_auth(tmp_path):
    from agenticscanner.reporting.bounty_report import BountyReportGenerator
    result = BountyReportGenerator(str(tmp_path)).generate({"findings": [
        {"category": "auth", "severity": "low", "verified": False, "cvss_score": 0.0}
    ]})
    assert result["findings"][0]["cvss_score"] == 0.0
    sarif = json.loads(export_sarif(result))
    assert sarif["runs"][0]["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "0.0"


def test_bounty_summary_reports_confirmed_exploitation_separately(tmp_path):
    from agenticscanner.reporting.bounty_report import BountyReportGenerator
    result = BountyReportGenerator(str(tmp_path)).generate({"findings": [
        {"category": "headers", "severity": "critical", "title": "H", "verified": True},
        {"category": "sqli", "severity": "high", "title": "S", "verified": True,
         "exploitation_proof": "PoC extracted data"},
    ]})
    assert result["finding_class_counts"]["confirmed_exploit"] == 1
    assert result["headline"]["highest_confirmed_severity"] == "high"
    assert "highest confirmed severity: high" in result["executive_summary"]
    markdown = (tmp_path / next(p.name for p in tmp_path.glob("bounty_report_*.md"))).read_text(
        encoding="utf-8")
    assert "## Confirmed exploitation (1)" in markdown
    assert markdown.index("## Confirmed exploitation") < markdown.index(
        "## Passive / perimeter observations")
