"""Coverage must distinguish completed detector calls from incomplete execution."""
import ast
import asyncio
import json
import logging
import os
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.scanners import web_audit as wa


URL = "https://fixture.invalid/search?q=private-baseline-token"
SECRET = "private exception message with credentials"
CHECKS = ("_sqli", "_nosql", "_xss", "_lfi", "_ssti", "_cmdi", "_code_injection",
          "_open_redirect", "_crlf", "_ssrf_inband", "_ssi", "_ldap_xpath", "_hpp",
          "_xml_injection", "_mail_header", "_xxe", "_host_header", "_cache_poison",
          "_csrf", "_mass_assign", "_bola", "_oast")


def point(url=URL, name="q"):
    return wa.InsertionPoint("query", name, wa.Request(url=url), "private-baseline-token")


def finding():
    return wa.WebFinding("xss", "high", URL, "q", "fixture evidence", "reflected-text", 0.95, verified=True)


class Transport:
    def __init__(self, reply=None, failure=None):
        self.reply = reply or wa.Response(status=200, text="<html>ordinary application content</html>", headers={"content-type": "text/html"}, url=URL)
        self.failure = failure
        self.requests = []

    async def send(self, request, follow_redirects=None):
        self.requests.append(request)
        if self.failure:
            raise self.failure
        return self.reply


@pytest.fixture
def cheap_checks(monkeypatch):
    for name in CHECKS:
        async def empty(self, ip, base):
            return []
        empty.__name__ = name
        monkeypatch.setattr(wa.ActiveAuditor, name, empty)
    async def no_seeds(self, seed):
        return []
    monkeypatch.setattr(wa.Crawler, "_seed_paths", no_seeds)
    monkeypatch.setenv("WEB_AUDIT_PARAM_MINING", "false")
    monkeypatch.setenv("WEB_AUDIT_STORED_XSS", "false")


def fail_check(monkeypatch):
    async def broken(self, ip, base):
        raise RuntimeError(SECRET)
    broken.__name__ = "_sqli"
    monkeypatch.setattr(wa.ActiveAuditor, "_sqli", broken)


def found_check(monkeypatch):
    async def hit(self, ip, base):
        return [finding()]
    hit.__name__ = "_xss"
    monkeypatch.setattr(wa.ActiveAuditor, "_xss", hit)


def assert_private_coverage(coverage):
    serialized = json.dumps(coverage)
    assert URL not in serialized
    assert "private-baseline-token" not in serialized
    assert SECRET not in serialized


@pytest.mark.parametrize("has_finding", [False, True])
def test_completed_calls_are_explicit_and_preserve_findings(cheap_checks, monkeypatch, has_finding):
    if has_finding:
        found_check(monkeypatch)
    auditor = wa.ActiveAuditor(Transport(), time_checks=False)
    results = asyncio.run(auditor.audit([point()]))
    assert len(results) == int(has_finding)
    record, = auditor.coverage
    assert record["status"] == ("findings" if has_finding else "completed_calls")
    assert record["checks_completed"] == record["checks_total"] == 22
    assert record["errors"] == []
    assert record["kind"] == "query" and record["param"] == "q"
    assert isinstance(record["request_id"], str) and record["request_id"]
    assert_private_coverage(auditor.coverage)


def test_detector_exception_records_failure_without_discarding_other_finding(cheap_checks, monkeypatch):
    fail_check(monkeypatch)
    found_check(monkeypatch)
    auditor = wa.ActiveAuditor(Transport(), time_checks=False)
    results = asyncio.run(auditor.audit([point()]))
    assert len(results) == 1 and results[0].verified
    record, = auditor.coverage
    assert record["status"] == "error"
    assert record["checks_completed"] == 21 and record["checks_total"] == 22
    assert {"stage": "_sqli", "error_type": "RuntimeError"} in record["errors"]
    assert_private_coverage(auditor.coverage)


def test_baseline_exception_records_error_instead_of_silent_empty_success(cheap_checks):
    auditor = wa.ActiveAuditor(Transport(failure=RuntimeError(SECRET)), time_checks=False)
    assert asyncio.run(auditor.audit([point()])) == []
    record, = auditor.coverage
    assert record["status"] == "error"
    assert record["checks_completed"] == 0
    assert {"stage": "baseline", "error_type": "RuntimeError"} in record["errors"]
    assert_private_coverage(auditor.coverage)


@pytest.mark.parametrize("status,error,expected", [(0, "failed", "error"), (200, SECRET, "error"), (403, "", "blocked"), (429, "", "blocked")])
def test_invalid_baseline_is_not_completed_detector_coverage(cheap_checks, status, error, expected):
    transport = Transport(wa.Response(status=status, text="response body", headers={"content-type": "text/html"}, error=error))
    auditor = wa.ActiveAuditor(transport, time_checks=False)
    assert asyncio.run(auditor.audit([point()])) == []
    record, = auditor.coverage
    assert record["status"] == expected
    assert record["checks_completed"] == 0
    assert record["reason"]
    assert len(transport.requests) == 1
    assert_private_coverage(auditor.coverage)


def test_static_asset_is_explicit_skip(cheap_checks):
    auditor = wa.ActiveAuditor(Transport(), time_checks=False)
    assert asyncio.run(auditor.audit([point("https://fixture.invalid/bundle.js?q=private-baseline-token")])) == []
    record, = auditor.coverage
    assert record["status"] == "skipped"
    assert record["checks_completed"] == 0 and record["reason"]


def test_point_budget_reports_every_omitted_point(cheap_checks):
    auditor = wa.ActiveAuditor(Transport(), time_checks=False, max_points=1)
    assert asyncio.run(auditor.audit([point(), point(name="second"), point(name="third")])) == []
    assert len(auditor.coverage) == 3
    omitted = [record for record in auditor.coverage if record["status"] == "not_attempted"]
    assert len(omitted) == 2
    assert all(record["reason"] == "point_budget" and record["checks_completed"] == 0 for record in omitted)


def test_crawler_page_budget_records_pending_work_without_raw_urls(cheap_checks):
    transport = Transport(wa.Response(status=200, headers={"content-type": "text/html"}, text='<html><a href="/next?token=private-baseline-token">next</a></html>'))
    site = asyncio.run(wa.Crawler(transport, max_pages=1).crawl(URL))
    assert site.coverage["status"] == "incomplete"
    assert site.coverage["pending_urls"] >= 1
    assert_private_coverage(site.coverage)


@pytest.mark.parametrize("failure", [RuntimeError(SECRET), None])
def test_crawler_transport_failure_is_visible(cheap_checks, failure):
    transport = Transport(wa.Response(status=0, error=SECRET), failure=failure)
    site = asyncio.run(wa.Crawler(transport).crawl(URL))
    assert site.coverage["status"] == "incomplete"
    assert site.coverage["errors"]
    assert_private_coverage(site.coverage)


@pytest.mark.parametrize("fail", [True, False])
def test_run_web_audit_reports_incomplete_and_retains_confirmed_findings(cheap_checks, monkeypatch, fail):
    found_check(monkeypatch)
    if fail:
        fail_check(monkeypatch)
    result = asyncio.run(wa.run_web_audit(URL, client=Transport(), time_checks=False))
    assert result["incomplete"] is fail
    assert result["coverage"]["status"] == ("incomplete" if fail else "completed_configured_work")
    assert result["coverage"]["active"]["points"]
    assert result["coverage"]["crawl"]
    passive = result["coverage"]["passive"]
    assert passive["responses_available"] == passive["responses_analyzed"] == 1
    assert passive["errors"] == []
    assert "stages" in result["coverage"]
    assert any(f["verified"] and f["category"] == "xss" for f in result["findings"])
    assert_private_coverage(result["coverage"])


def test_executor_returns_incomplete_failure_but_ingests_existing_findings(cheap_checks, monkeypatch):
    source = Path(__file__).resolve().parents[1] / "agenticscanner" / "agents" / "_tool_executor.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "_tool_web_audit")
    method.decorator_list = []
    namespace = {"os": os, "urlparse": urlparse, "ssh_policy_active": lambda: False,
                 "make_transport_permit": lambda _: None, "PolicyBlockedError": PolicyBlockedError,
                 "logger": logging.getLogger(__name__)}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), str(source), "exec"), namespace)
    result = {"pages": 1, "insertion_points": 1, "discovered": [], "findings": [finding().to_dict()],
              "incomplete": True, "coverage": {"status": "incomplete", "active": {"points": []}, "crawl": {}, "stages": []}}
    monkeypatch.setattr(wa, "run_web_audit_sync", lambda *args, **kwargs: result)
    monkeypatch.delenv("WEB_AUDIT_PROXY", raising=False)
    ingested = []
    executor = SimpleNamespace(execution_policy=None, _validate_url=lambda url: url, _REAL_USER_AGENTS=["fixture"],
                               _auth_headers={}, _auth_cookies={}, _oob_server=None, _discovered_requests=[],
                               _discovered_request_limit=lambda: 10, _scope_manager=None,
                               _ingest_web_audit=lambda url, report: ingested.append(report),
                               _truncate=lambda text, limit: text[:limit])
    ok, output = namespace["_tool_web_audit"](executor, {"url": URL, "render": False})
    assert ok is False
    assert "incomplete" in output.lower()
    assert "xss" in output.lower()
    assert ingested == [result]
    assert executor._web_audit_coverage[0]["coverage"] == result["coverage"]
    result["coverage"]["status"] = "changed_after_dispatch"
    assert executor._web_audit_coverage[0]["coverage"]["status"] == "incomplete"


def test_crawl_false_only_fetches_configured_seed_not_discovery_paths(cheap_checks):
    transport = Transport(wa.Response(status=200, headers={"content-type": "text/html"},
                                      text='<a href="/outside-configured-depth">next</a>'))
    result = asyncio.run(wa.run_web_audit(URL, client=transport, crawl=False, time_checks=False))
    assert result["incomplete"] is False
    assert result["coverage"]["crawl"]["pending_urls"] == 0
    assert all(request.url == URL for request in transport.requests)


def test_api_request_metadata_is_private_and_correlates_with_baseline_shape(cheap_checks):
    result = asyncio.run(wa.run_web_audit(URL, client=Transport(), crawl=False, time_checks=False,
        extra_requests=[{"url": URL, "method": "POST", "content_type": "json",
                         "body": '{"title":"private-body-value"}', "headers": {"Content-Type": "application/json"}}]))
    operation = next(row for row in result["_identity_operations"] if row["method"] == "POST")
    points = [row for row in result["coverage"]["active"]["points"] if row["method"] == "POST"]
    assert points and all(row["request_id"] == operation["request_id"] for row in points)
    assert operation["body"] == '{"title":"private-body-value"}'
    assert "private-body-value" not in json.dumps(result["coverage"])


def test_caught_probe_transport_error_still_marks_report_incomplete(cheap_checks, monkeypatch):
    class FailingProbeTransport(Transport):
        async def send(self, request, follow_redirects=None):
            if "probe-marker" in request.url:
                return wa.Response(status=0, error=SECRET)
            return await super().send(request, follow_redirects)
    async def check(self, ip, base):
        await self.client.send(ip.mutate("probe-marker"))
        return []
    monkeypatch.setattr(wa.ActiveAuditor, "_sqli", check)
    result = asyncio.run(wa.run_web_audit(URL, client=FailingProbeTransport(), time_checks=False))
    assert result["incomplete"] is True
    assert result["coverage"]["transport"]["failed_requests"] > 0
    assert_private_coverage(result["coverage"])


def test_passive_analysis_error_is_bounded_and_keeps_active_findings(cheap_checks, monkeypatch):
    found_check(monkeypatch)

    def broken(self, req, resp):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(wa.PassiveAuditor, "analyze", broken)
    result = asyncio.run(wa.run_web_audit(URL, client=Transport(), time_checks=False))

    assert result["incomplete"] is True
    assert result["coverage"]["passive"]["responses_available"] == 1
    assert result["coverage"]["passive"]["responses_analyzed"] == 0
    assert result["coverage"]["passive"]["errors"] == [{"error_type": "RuntimeError"}]
    assert any(f["verified"] and f["category"] == "xss" for f in result["findings"])
    assert_private_coverage(result["coverage"])


def test_engine_report_includes_native_coverage_before_enrichment():
    path = Path(__file__).resolve().parents[1] / "agenticscanner/agents/_engine.py"
    cls = next(n for n in ast.parse(path.read_text(encoding="utf-8")).body
               if isinstance(n, ast.ClassDef) and n.name == "AgenticPentestEngine")
    method = next(n for n in cls.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "_generate_report")
    assignment = next(n for n in method.body if isinstance(n, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == "report" for target in n.targets))
    snapshots = [{"seed_id": "fixture", "coverage": {"status": "incomplete"}}]
    engine = SimpleNamespace(target="https://fixture.invalid", iteration=1, _interrupted=False,
        session_id="fixture", executor=SimpleNamespace(_web_audit_coverage=snapshots),
        kb=SimpleNamespace(technologies=[], open_ports=[], services=[], urls_discovered=[],
                           parameters_found=[], forms_found=[], findings=[], actions_taken=[], failed_actions=[]))
    report = eval(compile(ast.Expression(assignment.value), str(path), "eval"),
                  {"self": engine, "elapsed": 1, "strip_ansi": lambda value: value})
    assert report["web_audit_coverage"] == snapshots
