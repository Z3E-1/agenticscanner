"""
Tests for Intelligence Tools — Passive Intel, JS Analyzer, Cloud Security.
All tests are offline — no HTTP calls, everything mocked.
"""
import json
import pytest
from unittest.mock import patch, MagicMock


# ═══════════ Passive Intel Tests ═══════════

class TestPassiveIntelTool:
    def test_creation(self):
        from agenticscanner.tools.passive_intel import PassiveIntelTool
        tool = PassiveIntelTool()
        assert tool.name == "passive_intel_tool"

    def test_methods_exist(self):
        from agenticscanner.tools.passive_intel import PassiveIntelTool
        tool = PassiveIntelTool()
        required_methods = [
            "ct_log_search", "dns_zone_transfer", "email_security_check",
            "github_secret_scan", "shodan_lookup", "google_dork",
            "wayback_urls", "whois_lookup", "full_passive_scan",
        ]
        for method in required_methods:
            assert hasattr(tool, method), f"Missing method: {method}"

    @patch("agenticscanner.tools.passive_intel.PassiveIntelTool._run_command")
    def test_ct_log_search(self, mock_cmd):
        from agenticscanner.tools.passive_intel import PassiveIntelTool
        mock_cmd.return_value = MagicMock(
            success=True,
            stdout='[{"name_value": "sub.example.com"}, {"name_value": "api.example.com"}]',
        )
        tool = PassiveIntelTool()
        result = tool.ct_log_search("example.com")
        assert result is not None

    @patch("agenticscanner.tools.passive_intel.PassiveIntelTool._run_command")
    def test_email_security_check(self, mock_cmd):
        from agenticscanner.tools.passive_intel import PassiveIntelTool
        mock_cmd.return_value = MagicMock(
            success=True,
            stdout="v=spf1 include:_spf.google.com ~all",
        )
        tool = PassiveIntelTool()
        result = tool.email_security_check("example.com")
        assert result is not None


# ═══════════ JS Analyzer Tests ═══════════

class TestJSAnalyzerTool:
    def test_creation(self):
        from agenticscanner.tools.js_analyzer import JSAnalyzerTool
        tool = JSAnalyzerTool()
        assert tool.name == "js_analyzer_tool"

    def test_secret_patterns(self):
        from agenticscanner.tools.js_analyzer import SECRET_PATTERNS
        assert len(SECRET_PATTERNS) >= 15
        # Should detect AWS keys, API keys, JWTs
        pattern_names = [p[0] if isinstance(p, (list, tuple)) else p for p in SECRET_PATTERNS]
        combined = " ".join(str(p) for p in SECRET_PATTERNS)
        assert "aws" in combined.lower() or "AKIA" in combined

    def test_dom_sinks(self):
        from agenticscanner.tools.js_analyzer import DOM_SINKS
        assert len(DOM_SINKS) >= 15
        assert any("innerHTML" in s for s in DOM_SINKS)
        assert any("eval" in s for s in DOM_SINKS)

    def test_dom_sources(self):
        from agenticscanner.tools.js_analyzer import DOM_SOURCES
        assert len(DOM_SOURCES) >= 8
        assert any("location" in s for s in DOM_SOURCES)

    def test_methods_exist(self):
        from agenticscanner.tools.js_analyzer import JSAnalyzerTool
        tool = JSAnalyzerTool()
        methods = ["discover_js_files", "analyze_js", "check_source_maps",
                    "webpack_chunk_discovery", "full_js_analysis"]
        for m in methods:
            assert hasattr(tool, m), f"Missing method: {m}"

    def test_endpoint_extraction(self):
        from agenticscanner.tools.js_analyzer import JSAnalyzerTool
        tool = JSAnalyzerTool()
        js_content = '''
        fetch("/api/users").then(r => r.json());
        axios.get("https://api.example.com/v1/data");
        const url = "/admin/settings";
        '''
        endpoints = tool._extract_endpoints(js_content)
        assert len(endpoints) >= 2

    def test_secret_scanning(self):
        from agenticscanner.tools.js_analyzer import JSAnalyzerTool
        tool = JSAnalyzerTool()
        js_content = '''
        const apiKey = "AKIAIOSFODNN7EXAMPLE";
        const secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        '''
        secrets = tool._scan_secrets(js_content)
        assert len(secrets) >= 1

    def test_dom_xss_detection(self):
        from agenticscanner.tools.js_analyzer import JSAnalyzerTool
        tool = JSAnalyzerTool()
        js_content = '''
        var userInput = document.location.hash;
        document.getElementById("output").innerHTML = userInput;
        '''
        xss_findings = tool._find_dom_xss(js_content)
        assert len(xss_findings) >= 1

    def test_route_extraction(self):
        from agenticscanner.tools.js_analyzer import JSAnalyzerTool
        tool = JSAnalyzerTool()
        js_content = '''
        app.get("/api/users/:id", handler);
        router.post("/api/login", auth);
        React.createElement(Route, { path: "/dashboard" });
        '''
        routes = tool._extract_routes(js_content)
        assert len(routes) >= 1


# ═══════════ Cloud Security Tests ═══════════

class TestCloudSecurityTool:
    def test_creation(self):
        from agenticscanner.tools.cloud_tool import CloudSecurityTool
        tool = CloudSecurityTool()
        assert tool.name == "cloud_security_tool"

    def test_cloud_metadata_urls(self):
        from agenticscanner.tools.cloud_tool import CLOUD_METADATA
        assert "aws" in CLOUD_METADATA or "AWS" in str(CLOUD_METADATA)
        assert len(CLOUD_METADATA) >= 3

    def test_takeover_fingerprints(self):
        from agenticscanner.tools.cloud_tool import TAKEOVER_FINGERPRINTS
        assert len(TAKEOVER_FINGERPRINTS) >= 5

    def test_methods_exist(self):
        from agenticscanner.tools.cloud_tool import CloudSecurityTool
        tool = CloudSecurityTool()
        methods = [
            "enumerate_s3_buckets", "enumerate_azure_storage",
            "enumerate_gcp_buckets", "detect_cloud_provider",
            "check_terraform_state", "check_k8s_exposure",
            "check_docker_registry", "check_subdomain_takeover",
            "full_cloud_scan",
        ]
        for m in methods:
            assert hasattr(tool, m), f"Missing method: {m}"

    @patch("agenticscanner.tools.cloud_tool.CloudSecurityTool._run_command")
    def test_detect_cloud_provider(self, mock_cmd):
        from agenticscanner.tools.cloud_tool import CloudSecurityTool
        mock_cmd.return_value = MagicMock(
            success=True,
            stdout="CNAME: example.com.s3.amazonaws.com",
        )
        tool = CloudSecurityTool()
        result = tool.detect_cloud_provider("example.com")
        assert result is not None

    @patch("agenticscanner.tools.cloud_tool.CloudSecurityTool._run_command")
    def test_check_terraform_state(self, mock_cmd):
        from agenticscanner.tools.cloud_tool import CloudSecurityTool
        mock_cmd.return_value = MagicMock(
            success=True,
            stdout='{"version": 4, "terraform_version": "1.5.0"}',
        )
        tool = CloudSecurityTool()
        result = tool.check_terraform_state("http://example.com")
        assert result is not None
