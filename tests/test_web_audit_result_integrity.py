"""Regression tests for the latest scans' web_audit result-integrity defects."""
import asyncio
import threading
from concurrent.futures import ThreadPoolExecutor

from agenticscanner.agents._engine import AgenticPentestEngine
from agenticscanner.agents._tool_executor import ToolExecutor
from agenticscanner.agents.models import Finding, KnowledgeBase, cvss_severity
from agenticscanner.scanners.tech_fingerprinting import TechFingerprintingScanner
from agenticscanner.scanners.web_audit import (
    PassiveAuditor, Request, Response, enumerate_insertion_points, parse_links_and_forms,
)


def _engine():
    eng = object.__new__(AgenticPentestEngine)
    eng.target = "http://target.test/"
    eng.kb = KnowledgeBase(target=eng.target)
    eng._verifier = None
    eng._generate_poc = lambda *args, **kwargs: ""
    eng._proven_finding_ids = set()
    eng._finding_id_lock = threading.Lock()
    return eng


def _ingest(eng, findings, operations=None):
    executor = object.__new__(ToolExecutor)
    executor._engine_ref = eng
    executor._ingest_web_audit(
        eng.target, {"findings": findings, "discovered": []}, operations=operations,
    )


def test_verified_web_audit_findings_keep_consistent_state_and_cvss_severity():
    eng = _engine()
    _ingest(eng, [
        {"category": "xxe", "severity": "critical", "technique": "classic_file_read",
         "url": "http://target.test/login.php", "param": "username", "evidence": "root:x:0:0:",
         "verified": True, "confidence": 0.95},
        {"category": "ssti", "severity": "high", "technique": "math_evaluation",
         "url": "http://target.test/search.php", "param": "q", "evidence": "1234*5678=7006652",
         "verified": True, "confidence": 0.9},
        {"category": "xss", "severity": "high", "technique": "reflected_xss",
         "url": "http://target.test/search.php", "param": "q", "evidence": "unverified candidate",
         "verified": False, "confidence": 0.9},
    ])

    xxe, ssti, xss = eng.kb.findings
    assert xxe.severity == "high" and xxe.cvss_score == 7.5
    assert xxe.verified and xxe.confirmed
    assert xxe.to_dict()["finding_class"] == "confirmed-exploit"
    assert "verified=True" in xxe.description
    assert ssti.severity == "critical" and ssti.cvss_score == 9.8
    assert xss.severity == "medium" and xss.cvss_score == 6.1
    assert not xss.verified and not xss.confirmed and not xss.exploitable
    assert xss.to_dict()["finding_class"] == "active-unconfirmed"


def test_header_observations_are_deduped_passive_and_http_hsts_is_skipped():
    eng = _engine()
    _ingest(eng, [
        {"category": "tech_fingerprint", "severity": "low", "technique": "header_analysis",
         "url": "http://target.test/login.php", "evidence": "Missing X-Frame-Options",
         "verified": True, "confidence": 0.9},
        {"category": "headers", "severity": "low", "technique": "passive",
         "url": "http://target.test/", "evidence": "Missing X-Frame-Options",
         "verified": True, "confidence": 0.9},
        {"category": "tech_fingerprint", "severity": "low", "technique": "header_analysis",
         "url": "http://target.test/login.php", "evidence": "Missing Strict-Transport-Security",
         "verified": True, "confidence": 0.9},
    ])

    assert len(eng.kb.findings) == 1
    finding = eng.kb.findings[0]
    assert finding.category == "headers"
    assert finding.to_dict()["finding_class"] == "passive"
    assert not finding.exploitable


def test_body_operations_populate_forms_and_parameters_without_secrets():
    eng = _engine()
    _ingest(eng, [], operations=[{
        "method": "POST", "url": "http://target.test/login.php",
        "body": "username=admin&password=secret&user_token=private",
    }])
    assert eng.kb.forms_found == [
        "POST http://target.test/login.php (username, password, user_token)"
    ]
    assert eng.kb.parameters_found == [
        "http://target.test/login.php?username=",
        "http://target.test/login.php?password=",
    ]
    assert "secret" not in str(eng.kb.parameters_found)
    assert "private" not in str(eng.kb.parameters_found)


def test_unverified_tool_claim_is_not_a_confirmed_exploit():
    finding = Finding(
        id="F900", severity="high", category="sqli", title="candidate", description="",
        evidence="", exploitable=True, verified=False, confirmed=True,
    )
    assert finding.to_dict()["finding_class"] == "active-unconfirmed"


def test_finding_ids_are_gap_free_and_unique_under_concurrent_append():
    eng = _engine()
    for finding_id in ("F001", "F002", "F004"):
        eng.kb.findings.append(Finding(
            id=finding_id, severity="low", category="info", title="existing",
            description="", evidence="",
        ))
    eng._append_finding(Finding(
        id="F004", severity="low", category="info", title="gap", description="", evidence="",
    ))
    assert eng.kb.findings[-1].id == "F003"

    def add(index):
        finding = Finding(
            id="F004", severity="low", category="info", title=f"f{index}",
            description="", evidence="",
        )
        eng._append_finding(finding)
        return finding.id

    with ThreadPoolExecutor(max_workers=8) as pool:
        ids = list(pool.map(add, range(20)))
    assert len(set(ids)) == 20
    all_ids = [finding.id for finding in eng.kb.findings]
    assert len(all_ids) == len(set(all_ids))


def test_form_controls_and_csrf_tokens_are_not_injection_points():
    _, forms = parse_links_and_forms(
        "http://target.test/login.php",
        """<form method='post'><input name='username'><input name='password' type='password'>
        <input name='user_token' value='secret'><input name='Login' type='submit' value='Login'></form>""",
    )
    assert len(forms) == 1
    assert "user_token=secret" in forms[0].body
    assert "Login=" not in forms[0].body
    names = {point.name for point in enumerate_insertion_points(forms[0], include_headers=False)}
    assert names == {"username", "password"}


def test_tech_header_analysis_skips_http_hsts_and_uses_header_category():
    scanner = TechFingerprintingScanner(client=None)
    findings = asyncio.run(scanner._check_security_headers("http://target.test/", {}))
    assert findings
    assert all(f.category == "headers" for f in findings)
    assert all("Strict-Transport-Security" not in f.evidence for f in findings)


def test_passive_header_audit_never_reports_hsts_on_plain_http():
    request = Request(method="GET", url="http://target.test/")
    response = Response(status=200, text="<html><body>login</body></html>",
                        headers={"content-type": "text/html"}, url=request.url)
    findings = PassiveAuditor().analyze(request, response)
    assert findings
    assert all("Strict-Transport-Security" not in finding.evidence for finding in findings)


def test_tech_fingerprinting_does_not_duplicate_passive_header_findings():
    class EmptyClient:
        async def send(self, method="GET", url="", **kwargs):
            from types import SimpleNamespace
            return SimpleNamespace(status=200, text="<html></html>", headers={})

    findings = asyncio.run(TechFingerprintingScanner(EmptyClient()).scan_target("http://target.test/"))
    assert all(f.technique != "header_analysis" for f in findings)


def test_cvss_rating_boundaries():
    assert [cvss_severity(score) for score in (0, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10)] == [
        "none", "low", "medium", "medium", "high", "high", "critical", "critical",
    ]
