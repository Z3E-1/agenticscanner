"""Unverified AUTH observations must not retain impact severity or CVSS claims."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
from agenticscanner.agents.models import Finding


def engine(verifier):
    value = object.__new__(AgenticPentestEngine)
    value.kb = SimpleNamespace(findings=[])
    value._verifier = verifier
    value._generate_poc = lambda *args: ""
    value._proven_finding_ids = set()
    value._exploit_run_enabled = False
    return value


def finding():
    return Finding(id="F1", severity="high", category="auth", title="Possible auth issue",
                   description="Observation", evidence="Response", url="http://lab.test/login",
                   cvss_score=8.1, cvss_vector="CVSS:3.1/test", exploitable=True)


@pytest.mark.parametrize("mode", ["absent", "unsupported", "inconclusive", "exception"])
def test_unverified_auth_is_retained_without_high_impact_claim(mode):
    verifier = None
    if mode == "unsupported":
        verifier = SimpleNamespace()
    elif mode in ("inconclusive", "exception"):
        verify = Mock(return_value=SimpleNamespace(verified=False, confidence=0.6, reason="inconclusive"))
        if mode == "exception":
            verify.side_effect = RuntimeError("offline verifier failure")
        verifier = SimpleNamespace(_verify_auth=True, verify=verify)
    scanner = engine(verifier)
    item = finding()
    assert scanner._verify_and_add_finding(item, "web_audit", {}, "Response")
    assert scanner.kb.findings == [item]
    assert not item.verified and not item.exploitable
    assert item.severity == "low" and item.cvss_score == 0 and item.cvss_vector == ""
    assert "original severity: high" in item.description


def test_independently_verified_auth_keeps_severity():
    verifier = SimpleNamespace(_verify_auth=True, verify=Mock(return_value=SimpleNamespace(
        verified=True, confidence=1.0, additional_evidence="Confirmed protected access")))
    scanner = engine(verifier)
    item = finding()
    assert scanner._verify_and_add_finding(item, "web_audit", {}, "Response")
    assert item.verified and item.severity == "high" and item.cvss_score == 8.1
