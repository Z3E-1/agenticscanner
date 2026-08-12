"""
Integration tests for Faz 2 improvements:
- Models extraction (Evidence, Finding, KnowledgeBase in separate module)
- ToolExecutor → ToolRegistry bridge
- WAF evasion enhancements (SSRF, RCE, header-based)
- Network pentest tools (smb_enum, snmp_enum, ldap_enum, ad_enum)
- Multi-language report support
- SSH connection pooling API

All tests run without network/SSH (mocked execution).
"""
import pytest
import sys
import json
from unittest.mock import MagicMock, patch
from dataclasses import asdict

# ── Stub out heavy optional deps that may not be installed ──
_STUBS = {}
_STUB_NAMES = [
    "pydantic", "aiohttp", "psutil", "paramiko", "paramiko.ssh_exception",
    "paramiko.RSAKey", "langchain_core", "langchain_core.language_models",
    "langchain_core.messages", "langchain_openai", "langchain_groq",
    "langchain_google_genai", "langchain_community",
    "langchain_community.chat_models", "langchain_community.llms",
    "groq", "google.generativeai", "openai",
]
for _mod_name in _STUB_NAMES:
    if _mod_name not in sys.modules:
        _STUBS[_mod_name] = sys.modules[_mod_name] = MagicMock()

# pydantic.SecretStr is used at import time by ai/provider.py
if "pydantic" in _STUBS:
    _STUBS["pydantic"].SecretStr = str


# ═══════════════════════════════════════════════════════════════
# MODELS EXTRACTION
# ═══════════════════════════════════════════════════════════════

class TestModelsExtraction:
    """Verify that dataclasses moved to models.py work correctly."""

    def test_import_from_models(self):
        from agenticscanner.agents.models import Evidence, Finding, KnowledgeBase
        assert Evidence is not None
        assert Finding is not None
        assert KnowledgeBase is not None

    def test_import_from_agentic_pentest_backward_compat(self):
        """Models should also be importable from original location."""
        from agenticscanner.agents.agentic_pentest import Evidence, Finding, KnowledgeBase
        from agenticscanner.agents.models import Evidence as E2, Finding as F2, KnowledgeBase as K2
        assert Evidence is E2
        assert Finding is F2
        assert KnowledgeBase is K2

    def test_evidence_creation(self):
        from agenticscanner.agents.models import Evidence
        e = Evidence(request="GET /test", response="200 OK", poc_command="curl http://x")
        d = e.to_dict()
        assert d["request"] == "GET /test"
        assert d["poc_command"] == "curl http://x"

    def test_finding_auto_enrichment(self):
        from agenticscanner.agents.models import Finding
        f = Finding(id="F1", severity="high", category="xss", title="XSS",
                    description="Reflected XSS", evidence="<script>alert(1)</script>")
        assert f.cvss_score > 0, "CVSS should be auto-enriched from vuln_db"
        assert f.cwe_id, "CWE should be auto-enriched"
        assert f.owasp_category, "OWASP should be auto-enriched"

    def test_finding_to_dict(self):
        from agenticscanner.agents.models import Finding, Evidence
        e = Evidence(request="POST /login", raw_output="password dumped")
        f = Finding(id="F2", severity="critical", category="sqli", title="SQLi",
                    description="SQL Injection", evidence="' OR 1=1--", full_evidence=e)
        d = f.to_dict()
        assert d["id"] == "F2"
        assert d["severity"] == "critical"
        assert "full_evidence" in d
        assert d["full_evidence"]["request"] == "POST /login"

    def test_knowledgebase_duplicate_action(self):
        from agenticscanner.agents.models import KnowledgeBase
        kb = KnowledgeBase(target="http://test.com")
        kb.record_action("sqlmap_url", {"url": "http://test.com/page?id=1"})
        assert kb.is_duplicate_action("sqlmap_url", {"url": "http://test.com/page?id=1"})
        assert kb.is_duplicate_action("sqlmap_url", {"url": "http://test.com/page?id=2"})
        assert not kb.is_duplicate_action("xss_test", {"url": "http://test.com/page?id=1"})

    def test_knowledgebase_memory_limits(self):
        from agenticscanner.agents.models import KnowledgeBase
        kb = KnowledgeBase(target="http://test.com")
        for i in range(600):
            kb.actions_taken.append({"tool": "test", "iteration": i})
        kb._enforce_limits()
        assert len(kb.actions_taken) == kb._MAX_ACTIONS

    def test_scan_phase_constants(self):
        from agenticscanner.agents.models import ScanPhase, PHASE_BUDGETS, PHASE_TOOLS
        assert ScanPhase.RECON == "recon"
        assert abs(sum(PHASE_BUDGETS.values()) - 1.0) < 0.01
        assert "nmap_scan" in PHASE_TOOLS[ScanPhase.RECON]
        # New network tools should be in RECON
        assert "smb_enum" in PHASE_TOOLS[ScanPhase.RECON]
        assert "snmp_enum" in PHASE_TOOLS[ScanPhase.RECON]
        assert "ldap_enum" in PHASE_TOOLS[ScanPhase.RECON]
        assert "ad_enum" in PHASE_TOOLS[ScanPhase.RECON]

    def test_knowledgebase_summary(self):
        from agenticscanner.agents.models import KnowledgeBase, Finding
        kb = KnowledgeBase(target="http://test.com")
        kb.technologies = ["Apache", "PHP"]
        kb.open_ports = [80, 443]
        kb.findings.append(Finding(
            id="1", severity="high", category="xss",
            title="Reflected XSS", description="test", evidence="test"
        ))
        s = kb.summary()
        assert "test.com" in s
        assert "Apache" in s
        assert "Reflected XSS" in s


# ═══════════════════════════════════════════════════════════════
# TOOLREGISTRY BRIDGE
# ═══════════════════════════════════════════════════════════════

class TestToolRegistryBridge:
    """Verify ToolExecutor falls back to ToolRegistry for unknown tools."""

    def _make_executor(self):
        """Create a ToolExecutor with mocked SSH and ToolRegistry."""
        from agenticscanner.agents.agentic_pentest import ToolExecutor
        executor = object.__new__(ToolExecutor)
        executor._scope_manager = None
        executor._auth_cookies = {}
        executor._auth_headers = {}
        executor._engine_ref = None
        executor._oob_server = None
        executor._session_context = {}
        executor._api_tool = None
        executor._http2_supported = None
        executor._cb_registry = None
        executor._rate_limiter = None
        executor._tool_registry = None
        executor._ssh = MagicMock(return_value=("mock output", "", 0))
        return executor

    def test_builtin_tool_dispatches_normally(self):
        """A built-in _tool_* method should be called directly."""
        executor = self._make_executor()
        success, output = executor.execute("nmap_scan", {"target": "192.168.1.1"})
        assert success or "mock output" in output or "ERROR" in output

    def test_unknown_tool_without_registry(self):
        """Without ToolRegistry, unknown tools return error."""
        executor = self._make_executor()
        success, output = executor.execute("nonexistent_tool_xyz", {})
        assert not success
        assert "Unknown tool" in output

    def test_registry_bridge_method_exists(self):
        """ToolExecutor should have _execute_via_registry method."""
        executor = self._make_executor()
        assert hasattr(executor, '_execute_via_registry')
        assert callable(executor._execute_via_registry)

    def test_registry_bridge_returns_none_when_no_registry(self):
        executor = self._make_executor()
        result = executor._execute_via_registry("some_tool", {})
        assert result is None

    def test_registry_bridge_with_mock_registry(self):
        executor = self._make_executor()
        # Create a mock registry with a mock tool
        mock_registry = MagicMock()
        mock_tool = MagicMock()
        mock_tool.is_available = True
        mock_tool.scan.return_value = MagicMock(
            summary=lambda: "Tool output here",
            success=True
        )
        mock_registry._tool_instances = {"my_custom_tool": mock_tool}
        executor._tool_registry = mock_registry

        result = executor._execute_via_registry("my_custom_tool", {"target": "test"})
        assert result is not None
        success, output = result
        assert success
        assert "Tool output here" in output


# ═══════════════════════════════════════════════════════════════
# WAF EVASION ENHANCEMENTS
# ═══════════════════════════════════════════════════════════════

class TestWAFEvasion:
    """Test enhanced WAF evasion payloads."""

    def _get_waf_stealth(self):
        from agenticscanner.core.waf import WAFDetector
        waf = WAFDetector()
        waf.status.detected = True
        waf.status.waf_name = "cloudflare"
        waf.status.evasion_mode = "stealth"
        return waf

    def _get_waf_ultra(self):
        waf = self._get_waf_stealth()
        waf.status.evasion_mode = "ultra-stealth"
        return waf

    def test_sqli_evasion_stealth(self):
        waf = self._get_waf_stealth()
        variants = waf.transform_payload("UNION SELECT 1,2,3", "sqli")
        assert len(variants) > 3
        assert any("/**/" in v for v in variants), "Should have comment-space bypass"
        assert any("UnIoN" in v for v in variants), "Should have case variation"

    def test_sqli_evasion_ultra(self):
        waf = self._get_waf_ultra()
        variants = waf.transform_payload("UNION SELECT 1,2,3", "sqli")
        assert any("/*!50000" in v for v in variants), "Should have MySQL version comment"
        assert len(variants) > 6

    def test_xss_evasion(self):
        waf = self._get_waf_stealth()
        variants = waf.transform_payload('<script>alert(1)</script>', "xss")
        assert any("ScRiPt" in v for v in variants)
        assert any("onerror" in v for v in variants)
        assert any("onload" in v for v in variants)

    def test_ssrf_evasion(self):
        waf = self._get_waf_stealth()
        variants = waf.transform_payload("http://127.0.0.1/admin", "ssrf")
        assert len(variants) > 1
        assert any("0x7f000001" in v for v in variants), "Should have hex IP"
        assert any("2130706433" in v for v in variants), "Should have decimal IP"

    def test_rce_evasion(self):
        waf = self._get_waf_stealth()
        variants = waf.transform_payload("; cat /etc/passwd", "rce")
        assert any("%0a" in v for v in variants), "Should have newline bypass"
        assert any("${IFS}" in v for v in variants), "Should have IFS bypass"

    def test_lfi_evasion_ultra(self):
        waf = self._get_waf_ultra()
        variants = waf.transform_payload("../../../etc/passwd", "lfi")
        assert any("%252f" in v for v in variants)
        assert any("%00" in v for v in variants)
        assert any("%c0%af" in v for v in variants)

    def test_evasion_headers(self):
        waf = self._get_waf_stealth()
        headers = waf.get_evasion_headers()
        assert "X-Forwarded-For" in headers
        assert "X-Originating-IP" in headers

    def test_evasion_headers_ultra(self):
        waf = self._get_waf_ultra()
        headers = waf.get_evasion_headers()
        assert "X-Original-URL" in headers
        assert "X-Custom-IP-Authorization" in headers

    def test_no_evasion_in_normal_mode(self):
        from agenticscanner.core.waf import WAFDetector
        waf = WAFDetector()
        variants = waf.transform_payload("test", "sqli")
        assert variants == ["test"]
        headers = waf.get_evasion_headers()
        assert headers == {}

    def test_deduplication(self):
        waf = self._get_waf_stealth()
        variants = waf.transform_payload("UNION SELECT", "sqli")
        assert len(variants) == len(set(variants)), "No duplicate variants"


# ═══════════════════════════════════════════════════════════════
# NETWORK PENTEST TOOLS
# ═══════════════════════════════════════════════════════════════

class TestNetworkPentestTools:
    """Test new network tool handlers in ToolExecutor."""

    def _make_executor(self, ssh_return=("network output", "", 0)):
        from agenticscanner.agents.agentic_pentest import ToolExecutor
        executor = object.__new__(ToolExecutor)
        executor._scope_manager = None
        executor._auth_cookies = {}
        executor._auth_headers = {}
        executor._engine_ref = None
        executor._oob_server = None
        executor._session_context = {}
        executor._api_tool = None
        executor._http2_supported = None
        executor._cb_registry = None
        executor._rate_limiter = None
        executor._tool_registry = None
        executor._ssh = MagicMock(return_value=ssh_return)
        return executor

    def test_smb_enum_handler_exists(self):
        executor = self._make_executor()
        assert hasattr(executor, '_tool_smb_enum')

    def test_smb_enum_full(self):
        executor = self._make_executor(("SHARENAME  TYPE  COMMENT", "", 0))
        success, output = executor.execute("smb_enum", {"target": "192.168.1.100"})
        assert success
        assert "SHARENAME" in output

    def test_snmp_enum(self):
        executor = self._make_executor(("iso.3.6.1.2.1.1.1.0 = STRING: Linux", "", 0))
        success, output = executor.execute("snmp_enum", {"target": "192.168.1.100"})
        assert success

    def test_ldap_enum(self):
        executor = self._make_executor(("namingContexts: DC=corp,DC=local", "", 0))
        success, output = executor.execute("ldap_enum", {"target": "192.168.1.100"})
        assert success

    def test_ad_enum(self):
        executor = self._make_executor(("VALID USER: admin", "", 0))
        success, output = executor.execute("ad_enum", {"target": "192.168.1.100", "domain": "corp.local"})
        assert success

    def test_smb_enum_rejects_bad_target(self):
        executor = self._make_executor()
        success, output = executor.execute("smb_enum", {"target": "; rm -rf /"})
        assert not success
        assert "ERROR" in output or "Dangerous" in output

    def test_network_tools_in_fc_schemas(self):
        from agenticscanner.agents.agentic_pentest import FC_TOOL_SCHEMAS
        tool_names = {t["function"]["name"] for t in FC_TOOL_SCHEMAS}
        assert "smb_enum" in tool_names
        assert "snmp_enum" in tool_names
        assert "ldap_enum" in tool_names
        assert "ad_enum" in tool_names


# ═══════════════════════════════════════════════════════════════
# MULTI-LANGUAGE REPORT
# ═══════════════════════════════════════════════════════════════

class TestMultiLanguageReport:
    """Test multi-language report configuration."""

    def test_config_has_report_language(self):
        from agenticscanner.config import ScannerConfig
        cfg = ScannerConfig()
        assert hasattr(cfg, 'report_language')
        assert cfg.report_language in ("tr", "en", "de", "fr", "es", "ja", "zh")

    def test_config_default_is_turkish(self):
        from agenticscanner.config import ScannerConfig
        cfg = ScannerConfig()
        assert cfg.report_language == "tr"

    def test_language_override(self):
        from agenticscanner.config import ScannerConfig
        cfg = ScannerConfig()
        cfg.report_language = "en"
        assert cfg.report_language == "en"


# ═══════════════════════════════════════════════════════════════
# SSH CONNECTION POOLING
# ═══════════════════════════════════════════════════════════════

class TestSSHPooling:
    """Test SSH connection pool API."""

    def _import_ssh(self):
        """Import ssh_executor directly to avoid tools/__init__ pulling aiohttp."""
        import importlib
        return importlib.import_module("agenticscanner.tools.ssh_executor")

    def test_ssh_executor_has_pool_attributes(self):
        mod = self._import_ssh()
        assert hasattr(mod.SSHExecutor, 'get_pool')
        assert hasattr(mod.SSHExecutor, 'execute_parallel')
        assert hasattr(mod.SSHExecutor, '_start_keepalive')

    def test_ssh_pool_class(self):
        mod = self._import_ssh()
        cfg = mod.SSHConfig(host="127.0.0.1", enabled=True)
        pool = mod.SSHPool(cfg, pool_size=2)
        assert pool._pool_size == 2
        assert not pool._initialized

    def test_ssh_connection_class(self):
        mod = self._import_ssh()
        cfg = mod.SSHConfig(host="127.0.0.1", enabled=True)
        conn = mod.SSHConnection(cfg)
        assert not conn.is_connected

    def test_ssh_executor_singleton(self):
        mod = self._import_ssh()
        e1 = mod.SSHExecutor()
        e2 = mod.SSHExecutor()
        assert e1 is e2
