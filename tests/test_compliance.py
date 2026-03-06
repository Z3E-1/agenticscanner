"""
Tests for Compliance Mapping — control databases, violation mapping, report generation.
"""
import json
import pytest


class TestComplianceControl:
    def test_creation(self):
        from agenticscanner.core.compliance import ComplianceControl
        ctrl = ComplianceControl(
            framework="PCI_DSS",
            control_id="6.2.4",
            title="Prevention of common software attacks",
        )
        assert ctrl.framework == "PCI_DSS"
        assert ctrl.control_id == "6.2.4"
        assert ctrl.severity_weight == 1.0  # default


class TestComplianceViolation:
    def test_creation(self):
        from agenticscanner.core.compliance import ComplianceViolation
        v = ComplianceViolation(
            finding_id="f1",
            finding_title="SQL Injection",
            finding_severity="critical",
        )
        assert v.risk_score == 0.0
        assert v.controls == []


class TestVulnToControls:
    def test_all_major_vuln_types_mapped(self):
        from agenticscanner.core.compliance import VULN_TO_CONTROLS
        expected = [
            "sql_injection", "xss", "ssrf", "ssti", "lfi",
            "broken_auth", "broken_access_control", "crypto_failure",
            "security_misconfiguration", "cors", "data_exposure",
        ]
        for vuln in expected:
            assert vuln in VULN_TO_CONTROLS, f"Missing mapping: {vuln}"

    def test_controls_have_framework(self):
        from agenticscanner.core.compliance import VULN_TO_CONTROLS
        for vuln, controls in VULN_TO_CONTROLS.items():
            for c in controls:
                assert "framework" in c
                assert "control_id" in c
                assert "title" in c

    def test_sqli_mapped_to_multiple_frameworks(self):
        from agenticscanner.core.compliance import VULN_TO_CONTROLS
        frameworks = set(c["framework"] for c in VULN_TO_CONTROLS["sql_injection"])
        assert "PCI_DSS" in frameworks
        assert "OWASP" in frameworks
        assert "NIST" in frameworks


class TestAliases:
    def test_alias_resolution(self):
        from agenticscanner.core.compliance import _ALIASES
        assert _ALIASES["sqli"] == "sql_injection"
        assert _ALIASES["reflected_xss"] == "xss"
        assert _ALIASES["stored_xss"] == "xss"
        assert _ALIASES["path_traversal"] == "lfi"
        assert _ALIASES["idor"] == "bola"


class TestComplianceMapper:
    def test_creation(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper()
        assert len(mapper.frameworks) >= 5

    def test_creation_specific_frameworks(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper(frameworks=["PCI_DSS", "OWASP"])
        assert "PCI_DSS" in mapper.frameworks
        assert "OWASP" in mapper.frameworks
        assert "HIPAA" not in mapper.frameworks

    def test_normalize_type(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper()
        assert mapper._normalize_type("sqli") == "sql_injection"
        assert mapper._normalize_type("SQL Injection") == "sql_injection"
        assert mapper._normalize_type("reflected-xss") == "xss"

    def test_map_findings(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper(frameworks=["PCI_DSS", "OWASP"])
        findings = [
            {"type": "sqli", "title": "SQL Injection in login", "severity": "critical", "confidence": 95},
            {"type": "xss", "title": "Reflected XSS", "severity": "medium", "confidence": 80},
        ]
        violations = mapper.map_findings(findings)
        assert len(violations) == 2
        assert violations[0].risk_score > violations[1].risk_score  # Critical > Medium

    def test_map_findings_with_aliases(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper(frameworks=["PCI_DSS"])
        violations = mapper.map_findings([
            {"type": "reflected_xss", "title": "Reflected XSS", "severity": "high", "confidence": 90},
        ])
        assert len(violations) == 1

    def test_empty_findings(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper()
        violations = mapper.map_findings([])
        assert violations == []

    def test_unknown_vuln_type(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper()
        violations = mapper.map_findings([
            {"type": "unknown_zero_day", "title": "???", "severity": "low"},
        ])
        assert len(violations) == 0  # No mapping

    def test_generate_report(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper(frameworks=["PCI_DSS", "OWASP"])
        findings = [
            {"type": "sqli", "title": "SQLi", "severity": "critical", "confidence": 95},
            {"type": "broken_auth", "title": "Weak Auth", "severity": "high", "confidence": 85},
        ]
        violations = mapper.map_findings(findings)
        report = mapper.generate_report(violations)
        assert report["report_type"] == "compliance_mapping"
        assert report["summary"]["total_findings"] == 2
        assert report["summary"]["overall_risk_score"] > 0
        assert "PCI_DSS" in report["by_framework"]
        assert "OWASP" in report["by_framework"]

    def test_generate_markdown(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper(frameworks=["PCI_DSS"])
        findings = [
            {"type": "sqli", "title": "SQLi", "severity": "critical", "confidence": 90},
        ]
        violations = mapper.map_findings(findings)
        md = mapper.generate_markdown(violations)
        assert "# Compliance Mapping Report" in md
        assert "PCI_DSS" in md
        assert "SQLi" in md

    def test_risk_level_mapping(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper()
        assert mapper._risk_level(9.0) == "CRITICAL"
        assert mapper._risk_level(7.0) == "HIGH"
        assert mapper._risk_level(5.0) == "MEDIUM"
        assert mapper._risk_level(3.0) == "LOW"
        assert mapper._risk_level(1.0) == "INFORMATIONAL"

    def test_priority_ranking(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper()
        assert mapper._priority_rank(9.0) == 1
        assert mapper._priority_rank(7.0) == 2
        assert mapper._priority_rank(5.0) == 3
        assert mapper._priority_rank(3.0) == 4
        assert mapper._priority_rank(1.0) == 5

    def test_remediation_plan(self):
        from agenticscanner.core.compliance import ComplianceMapper
        mapper = ComplianceMapper(frameworks=["OWASP"])
        findings = [
            {"type": "sqli", "title": "SQLi", "severity": "critical", "confidence": 95},
            {"type": "xss", "title": "XSS", "severity": "medium", "confidence": 70},
        ]
        violations = mapper.map_findings(findings)
        report = mapper.generate_report(violations)
        plan = report["remediation_priorities"]
        assert len(plan) == 2
        assert plan[0]["risk_score"] >= plan[1]["risk_score"]  # Sorted by risk
