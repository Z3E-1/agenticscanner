"""Tests for core/exporter.py — SARIF, CSV, Markdown export."""

import json
import pytest
from agenticscanner.core.exporter import export_sarif, export_csv, export_markdown


def _sample_report():
    return {
        "target": "https://example.com",
        "scan_time": "120s (2.0min)",
        "iterations": 30,
        "engine_version": "v7",
        "knowledge_base": {
            "technologies": ["Apache/2.4.51", "PHP/8.1"],
            "open_ports": [80, 443],
            "services": {"80": "http", "443": "https"},
            "urls_discovered": ["https://example.com/admin"],
            "parameters_found": ["id", "q"],
            "forms_found": [],
        },
        "findings": [
            {
                "severity": "high",
                "category": "xss",
                "title": "Reflected XSS in search parameter",
                "url": "https://example.com/search?q=<script>",
                "detail": "Reflected XSS found in the q parameter",
                "cwe": "CWE-79",
                "cvss": "7.1",
                "owasp": "A03:2021",
                "verified": True,
                "tool": "xss_test",
                "evidence": '<script>alert(1)</script> reflected unencoded',
                "remediation": "Encode all user input in HTML output",
            },
            {
                "severity": "medium",
                "category": "cors",
                "title": "CORS misconfiguration",
                "url": "https://example.com/api/data",
                "detail": "Origin reflection with credentials",
                "cwe": "CWE-942",
                "cvss": "5.3",
                "owasp": "A05:2021",
                "verified": False,
                "tool": "cors_test",
                "evidence": "Access-Control-Allow-Origin: evil.com",
                "remediation": "Use explicit allow-list for origins",
            },
            {
                "severity": "info",
                "category": "info",
                "title": "Server version disclosed",
                "url": "https://example.com",
                "detail": "Apache/2.4.51 in Server header",
                "verified": False,
                "tool": "whatweb",
            },
        ],
        "findings_count": {
            "total": 3,
            "critical": 0,
            "high": 1,
            "medium": 1,
            "low": 0,
            "info": 1,
        },
        "compliance_summary": {
            "PCI DSS": ["6.5.7 — XSS"],
        },
    }


# ---- SARIF Tests ----

class TestSARIF:
    def test_sarif_valid_json(self):
        sarif_str = export_sarif(_sample_report())
        sarif = json.loads(sarif_str)
        assert sarif["version"] == "2.1.0"

    def test_sarif_has_schema(self):
        sarif = json.loads(export_sarif(_sample_report()))
        assert "$schema" in sarif

    def test_sarif_runs_structure(self):
        sarif = json.loads(export_sarif(_sample_report()))
        assert len(sarif["runs"]) == 1
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "AgenticScanner"
        assert run["tool"]["driver"]["version"] == "7.0.0"

    def test_sarif_rules_count(self):
        sarif = json.loads(export_sarif(_sample_report()))
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 3

    def test_sarif_results_count(self):
        sarif = json.loads(export_sarif(_sample_report()))
        results = sarif["runs"][0]["results"]
        assert len(results) == 3

    def test_sarif_severity_mapping(self):
        sarif = json.loads(export_sarif(_sample_report()))
        results = sarif["runs"][0]["results"]
        levels = [r["level"] for r in results]
        assert "error" in levels    # high → error
        assert "warning" in levels  # medium → warning
        assert "note" in levels     # info → note

    def test_sarif_cwe_tags(self):
        sarif = json.loads(export_sarif(_sample_report()))
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        xss_rule = rules[0]
        assert any("CWE-79" in t for t in xss_rule["properties"]["tags"])

    def test_sarif_security_severity(self):
        sarif = json.loads(export_sarif(_sample_report()))
        rules = sarif["runs"][0]["tool"]["driver"]["rules"]
        # XSS has cvss=7.1
        assert rules[0]["properties"]["security-severity"] == "7.1"

    def test_sarif_empty_findings(self):
        report = _sample_report()
        report["findings"] = []
        sarif = json.loads(export_sarif(report))
        assert len(sarif["runs"][0]["results"]) == 0

    def test_sarif_verified_property(self):
        sarif = json.loads(export_sarif(_sample_report()))
        results = sarif["runs"][0]["results"]
        assert results[0]["properties"]["verified"] is True
        assert results[1]["properties"]["verified"] is False


# ---- CSV Tests ----

class TestCSV:
    def test_csv_has_header(self):
        csv_str = export_csv(_sample_report())
        lines = csv_str.strip().split("\n")
        assert "severity" in lines[0]
        assert "category" in lines[0]
        assert "verified" in lines[0]

    def test_csv_row_count(self):
        csv_str = export_csv(_sample_report())
        lines = csv_str.strip().split("\n")
        assert len(lines) == 4  # header + 3 findings

    def test_csv_verified_field(self):
        csv_str = export_csv(_sample_report())
        assert "YES" in csv_str  # verified xss
        assert "NO" in csv_str   # unverified cors

    def test_csv_empty_findings(self):
        report = _sample_report()
        report["findings"] = []
        csv_str = export_csv(report)
        lines = csv_str.strip().split("\n")
        assert len(lines) == 1  # header only


# ---- Markdown Tests ----

class TestMarkdown:
    def test_markdown_has_title(self):
        md = export_markdown(_sample_report())
        assert "# Penetration Test Report" in md
        assert "example.com" in md

    def test_markdown_has_summary_table(self):
        md = export_markdown(_sample_report())
        assert "Critical" in md
        assert "High" in md
        assert "Medium" in md

    def test_markdown_findings_present(self):
        md = export_markdown(_sample_report())
        assert "Reflected XSS" in md
        assert "CORS misconfiguration" in md

    def test_markdown_severity_emoji(self):
        md = export_markdown(_sample_report())
        assert "🟠" in md  # high
        assert "🟡" in md  # medium

    def test_markdown_verified_status(self):
        md = export_markdown(_sample_report())
        assert "✅ Verified" in md
        assert "⚠️ Unverified" in md

    def test_markdown_evidence_block(self):
        md = export_markdown(_sample_report())
        assert "```" in md  # code block for evidence

    def test_markdown_empty_findings(self):
        report = _sample_report()
        report["findings"] = []
        md = export_markdown(report)
        assert "# Penetration Test Report" in md
        assert "Total" in md

    def test_markdown_compliance(self):
        md = export_markdown(_sample_report())
        assert "PCI DSS" in md
