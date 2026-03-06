"""
Tests for Adaptive Scanner — tech detection, WAF evasion, scan state, depth mgmt.
"""
import json
import os
import pickle
import tempfile
import pytest
from unittest.mock import patch, MagicMock


class TestScanDepth:
    def test_levels(self):
        from agenticscanner.core.adaptive_scanner import ScanDepth
        assert ScanDepth.LIGHT.value == "light"
        assert ScanDepth.STANDARD.value == "standard"
        assert ScanDepth.DEEP.value == "deep"
        assert ScanDepth.STEALTH.value == "stealth"


class TestTechProfile:
    def test_creation(self):
        from agenticscanner.core.adaptive_scanner import TechProfile
        tp = TechProfile(
            web_server="nginx",
            language="python",
            framework="django",
        )
        assert tp.web_server == "nginx"
        assert tp.language == "python"
        assert tp.framework == "django"


class TestScanState:
    def test_creation(self):
        from agenticscanner.core.adaptive_scanner import ScanState
        state = ScanState(target="https://example.com")
        assert state.target == "https://example.com"
        assert state.findings == []
        assert state.completed_checks == []

    def test_persistence_save_load(self):
        from agenticscanner.core.adaptive_scanner import ScanState
        state = ScanState(target="https://example.com")
        state.findings.append({"type": "sqli", "url": "http://x.com"})
        state.completed_checks.append("sqli_union")

        with tempfile.NamedTemporaryFile(suffix=".pkl", delete=False) as f:
            path = f.name
            pickle.dump(state, f)

        with open(path, "rb") as f:
            loaded = pickle.load(f)

        assert loaded.target == "https://example.com"
        assert len(loaded.findings) == 1
        assert "sqli_union" in loaded.completed_checks
        os.unlink(path)


class TestTechAttackMap:
    def test_has_major_technologies(self):
        from agenticscanner.core.adaptive_scanner import TECH_ATTACK_MAP
        expected_keys = ["nginx", "apache", "php", "python", "java", "node",
                         "django", "flask", "wordpress", "mysql", "postgresql"]
        for key in expected_keys:
            assert key in TECH_ATTACK_MAP, f"Missing tech: {key}"

    def test_attack_vectors_non_empty(self):
        from agenticscanner.core.adaptive_scanner import TECH_ATTACK_MAP
        for tech, attacks in TECH_ATTACK_MAP.items():
            assert len(attacks) > 0, f"Empty attacks for {tech}"

    def test_map_size(self):
        from agenticscanner.core.adaptive_scanner import TECH_ATTACK_MAP
        assert len(TECH_ATTACK_MAP) >= 30


class TestWAFEvasion:
    def test_configs_exist(self):
        from agenticscanner.core.adaptive_scanner import WAF_EVASION
        expected_wafs = ["cloudflare", "akamai", "aws_waf", "imperva", "modsecurity"]
        for waf in expected_wafs:
            assert waf in WAF_EVASION, f"Missing WAF config: {waf}"

    def test_config_has_delay(self):
        from agenticscanner.core.adaptive_scanner import WAF_EVASION
        for waf, config in WAF_EVASION.items():
            assert "delay_ms" in config or "delay" in config, \
                f"WAF config {waf} missing delay setting"


class TestAdaptiveScanner:
    def test_creation(self):
        from agenticscanner.core.adaptive_scanner import AdaptiveScanner
        scanner = AdaptiveScanner()
        assert scanner is not None

    def test_depth_setting(self):
        from agenticscanner.core.adaptive_scanner import AdaptiveScanner, ScanDepth, ScanState
        scanner = AdaptiveScanner()
        state = ScanState(target="https://example.com", depth=ScanDepth.DEEP)
        assert state.depth == ScanDepth.DEEP

    def test_learn_false_positive(self):
        from agenticscanner.core.adaptive_scanner import AdaptiveScanner
        scanner = AdaptiveScanner()
        scanner.learn_false_positive("fp_pattern_123")
        assert len(scanner._fp_patterns) >= 1

    def test_coverage_calculation(self):
        from agenticscanner.core.adaptive_scanner import AdaptiveScanner, ScanState
        scanner = AdaptiveScanner()
        state = ScanState(target="https://example.com")
        # No checks completed = low coverage
        coverage = scanner._calculate_coverage(state)
        assert isinstance(coverage, dict)
