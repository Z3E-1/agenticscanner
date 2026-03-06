"""
Tests for CI/CD Integration — SARIF output, Pipeline generation, Notifications.
"""
import json
import pytest
from unittest.mock import patch, MagicMock


# ═══════════ SARIF Report Tests ═══════════

class TestSARIFReport:
    def test_creation(self):
        from agenticscanner.core.cicd import SARIFReport
        report = SARIFReport()
        assert report.rules == []
        assert report.results == []

    def test_add_rule(self):
        from agenticscanner.core.cicd import SARIFReport, SARIFRule
        report = SARIFReport()
        rule = SARIFRule(rule_id="ASCAN-SQLI", name="SQL Injection",
                         short_description="SQL injection vulnerability")
        report.add_rule(rule)
        assert len(report.rules) == 1
        assert report.rules[0].rule_id == "ASCAN-SQLI"

    def test_add_rule_dedup(self):
        from agenticscanner.core.cicd import SARIFReport, SARIFRule
        report = SARIFReport()
        rule = SARIFRule(rule_id="ASCAN-XSS", name="XSS", short_description="XSS")
        report.add_rule(rule)
        report.add_rule(rule)  # duplicate
        assert len(report.rules) == 1

    def test_add_finding(self):
        from agenticscanner.core.cicd import SARIFReport
        report = SARIFReport()
        finding = {
            "type": "sql_injection",
            "title": "SQL Injection in login",
            "severity": "critical",
            "url": "http://example.com/login",
            "evidence": "' OR 1=1--",
            "confidence": 95,
        }
        report.add_finding(finding)
        assert len(report.results) == 1
        assert len(report.rules) == 1
        assert report.results[0].level == "error"  # critical → error

    def test_to_sarif_structure(self):
        from agenticscanner.core.cicd import SARIFReport
        report = SARIFReport()
        report.add_finding({
            "type": "xss", "title": "XSS", "severity": "medium",
            "url": "http://example.com/search",
        })
        sarif = report.to_sarif()
        assert sarif["version"] == "2.1.0"
        assert "$schema" in sarif
        assert len(sarif["runs"]) == 1
        assert sarif["runs"][0]["tool"]["driver"]["name"] == "AgenticScanner"
        assert len(sarif["runs"][0]["results"]) == 1

    def test_severity_mapping(self):
        from agenticscanner.core.cicd import SARIFReport
        report = SARIFReport()
        assert report._map_severity("critical") == "error"
        assert report._map_severity("high") == "error"
        assert report._map_severity("medium") == "warning"
        assert report._map_severity("low") == "note"
        assert report._map_severity("info") == "note"

    def test_fingerprint_uniqueness(self):
        from agenticscanner.core.cicd import SARIFReport
        report = SARIFReport()
        report.add_finding({"type": "sqli", "url": "http://a.com", "title": "A", "severity": "high", "parameter": "id"})
        report.add_finding({"type": "sqli", "url": "http://a.com", "title": "B", "severity": "high", "parameter": "name"})
        fp1 = report.results[0].fingerprint
        fp2 = report.results[1].fingerprint
        assert fp1 != fp2

    def test_save(self, tmp_path):
        from agenticscanner.core.cicd import SARIFReport
        report = SARIFReport()
        report.add_finding({"type": "lfi", "title": "LFI", "severity": "high"})
        path = str(tmp_path / "test.sarif")
        report.save(path)
        with open(path) as f:
            data = json.load(f)
        assert data["version"] == "2.1.0"


# ═══════════ Pipeline Generator Tests ═══════════

class TestPipelineGenerator:
    def test_github_actions(self):
        from agenticscanner.core.cicd import PipelineGenerator
        yaml = PipelineGenerator.github_actions(
            target="https://example.com",
            scan_depth="deep",
        )
        assert "AgenticScanner" in yaml
        assert "example.com" in yaml
        assert "deep" in yaml
        assert "actions/checkout" in yaml
        assert "upload-sarif" in yaml

    def test_github_actions_no_sarif(self):
        from agenticscanner.core.cicd import PipelineGenerator
        yaml = PipelineGenerator.github_actions(sarif_upload=False)
        assert "upload-sarif" not in yaml

    def test_gitlab_ci(self):
        from agenticscanner.core.cicd import PipelineGenerator
        yaml = PipelineGenerator.gitlab_ci(
            target="https://example.com",
            scan_depth="standard",
        )
        assert "stages:" in yaml
        assert "security-scan" in yaml
        assert "example.com" in yaml
        assert "severity-gate" in yaml


# ═══════════ Notifier Tests ═══════════

class TestCICDNotifier:
    def test_creation(self):
        from agenticscanner.core.cicd import CICDNotifier
        notifier = CICDNotifier()
        assert notifier._webhook_urls == []
        assert notifier._jira_config is None
        assert notifier._slack_webhook is None

    def test_configure_webhook(self):
        from agenticscanner.core.cicd import CICDNotifier
        notifier = CICDNotifier()
        notifier.configure_webhook("https://hooks.example.com/webhook")
        assert len(notifier._webhook_urls) == 1

    def test_configure_jira(self):
        from agenticscanner.core.cicd import CICDNotifier
        notifier = CICDNotifier()
        notifier.configure_jira("https://jira.example.com", "SEC", "user@ex.com", "token")
        assert notifier._jira_config is not None
        assert notifier._jira_config["project_key"] == "SEC"

    def test_configure_slack(self):
        from agenticscanner.core.cicd import CICDNotifier
        notifier = CICDNotifier()
        notifier.configure_slack("https://hooks.slack.com/T/B/secret")
        assert notifier._slack_webhook is not None

    def test_count_severities(self):
        from agenticscanner.core.cicd import CICDNotifier
        findings = [
            {"severity": "critical"}, {"severity": "critical"},
            {"severity": "high"}, {"severity": "medium"},
        ]
        counts = CICDNotifier._count_severities(findings)
        assert counts["critical"] == 2
        assert counts["high"] == 1
        assert counts["medium"] == 1

    @patch("httpx.Client")
    def test_send_webhooks(self, mock_client_cls):
        from agenticscanner.core.cicd import CICDNotifier
        mock_resp = MagicMock(status_code=200)
        mock_http = MagicMock()
        mock_http.__enter__ = MagicMock(return_value=mock_http)
        mock_http.__exit__ = MagicMock(return_value=False)
        mock_http.post.return_value = mock_resp
        mock_client_cls.return_value = mock_http

        notifier = CICDNotifier()
        notifier.configure_webhook("https://hooks.example.com/test")
        results = notifier._send_webhooks([{"severity": "high", "title": "Test"}])
        assert len(results) == 1
        assert results[0]["status"] == 200
