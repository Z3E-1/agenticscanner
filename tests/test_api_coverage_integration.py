"""Native API metadata, real baseline and checkpoint paths without transports."""
import ast
import asyncio
import hashlib
from datetime import datetime
import json
import logging
import os
from pathlib import Path
import re
import shlex
from types import MethodType, SimpleNamespace
import time
from urllib.parse import urlparse

import pytest
from typer.testing import CliRunner

from agenticscanner import cli
from agenticscanner.evaluation.api_spec_fixture import API_ORIGIN, SENSITIVE_EXAMPLE, make_api_spec
from agenticscanner.infra.api_session import (register_api_spec, record_api_audit, api_coverage_report,
                                             export_api_history, restore_api_history, parse_api_spec_json)
from agenticscanner.infra.identity_session import identity_context
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.intel.memory import SessionManager
from agenticscanner.scanners import web_audit

ROOT = Path(__file__).resolve().parents[1]
URL = API_ORIGIN + "/api/profile"


def method(file, cls_name, name):
    tree = ast.parse((ROOT / file).read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == cls_name)
    node = next(n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name)
    node.decorator_list = []
    namespace = {"json": json, "re": re, "os": os, "datetime": datetime, "time": time,
        "urlparse": urlparse, "logger": logging.getLogger(__name__), "ssh_policy_active": lambda: False,
        "make_transport_permit": lambda _: None, "PolicyBlockedError": PolicyBlockedError}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[])), "<native API integration>", "exec"), namespace)
    return namespace[name]


def executor():
    return SimpleNamespace(_auth_cookies={}, _auth_headers={}, _auth_login={}, _last_authenticated=False,
        execution_policy=None, _check_scope=lambda args: None, _validate_url=lambda url: url,
        _sanitize_shell_arg=shlex.quote, _REAL_USER_AGENTS=["fixture"], _oob_server=None,
        _discovered_requests=[], _discovered_request_limit=lambda: 10, _scope_manager=None,
        _ingest_web_audit=lambda *args: None, _truncate=lambda text, limit: text[:limit])


def test_synthetic_queue_does_not_become_runtime_discovery_or_attempt():
    ex = executor()
    register_api_spec(ex, make_api_spec(), API_ORIGIN)
    report = {"coverage": {"active": {"points": []}}}
    record_api_audit(ex, identity_context(ex), report, [{"url": URL, "method": "GET", "observed": False}])
    summary = api_coverage_report(ex)["current"][0]["summary"]
    assert summary["declared"] == 6 and summary["discovered"] == summary["attempted"] == 0


def test_equivalent_base_urls_do_not_duplicate_contract_coverage():
    ex = executor()
    register_api_spec(ex, make_api_spec(), API_ORIGIN)
    register_api_spec(ex, make_api_spec(), API_ORIGIN + "/")
    assert len(api_coverage_report(ex)["current"]) == 1


def test_native_discovery_registers_metadata_without_exposing_raw_schema():
    ex = executor()
    result = SimpleNamespace(success=True, stdout="validated metadata", parsed_data={
        "_api_spec_document": make_api_spec(), "_api_spec_base_url": API_ORIGIN, "endpoints": []})
    ex._get_api_tool = lambda: SimpleNamespace(discover_spec=lambda *args, **kwargs: result)
    ok, output = method("agenticscanner/agents/_tool_executor.py", "ToolExecutor", "_tool_api_discover")(ex, {"url": API_ORIGIN})
    assert ok and SENSITIVE_EXAMPLE not in output
    assert all(not key.startswith("_api_spec") for key in result.parsed_data)
    assert api_coverage_report(ex)["current"][0]["summary"]["attempted"] == 0


@pytest.mark.parametrize("valid", [True, False])
def test_native_spec_import_validates_before_generating_samples_and_keeps_https(valid):
    ex = executor()
    document = make_api_spec() if valid else {"openapi": "3.0.0", "paths": []}
    ex._ssh = lambda command, **kwargs: (json.dumps(document) + "\n200", "", 0) if "swagger.json" in command else ("", "", 0)
    ex._openapi_to_requests = lambda *args: [] if valid else pytest.fail("invalid schema reached generator")
    ex._ingest_spec_requests = lambda requests: 0
    ex._ingest_browser_requests = lambda result: 0
    ok, output = method("agenticscanner/agents/_tool_executor.py", "ToolExecutor", "_tool_api_spec")(ex, {"url": API_ORIGIN})
    assert ok is valid
    if valid:
        assert "http://api-auth-fixture.invalid" not in output
        assert api_coverage_report(ex)["current"][0]["summary"]["discovered"] == 0


def test_native_spec_body_without_successful_http_status_cannot_register():
    ex = executor()
    ex._ssh = lambda command, **kwargs: (json.dumps(make_api_spec()) + "\n403", "", 0) if "swagger.json" in command else ("", "", 0)
    ex._openapi_to_requests = lambda *args: pytest.fail("rejected response reached generator")
    ok, _ = method("agenticscanner/agents/_tool_executor.py", "ToolExecutor", "_tool_api_spec")(ex, {"url": API_ORIGIN})
    assert not ok and api_coverage_report(ex)["current"] == []


def test_actual_native_baseline_reaches_api_report_and_private_index_is_removed(monkeypatch):
    ex = executor()
    register_api_spec(ex, make_api_spec(), API_ORIGIN)
    point = web_audit.ActiveAuditor._coverage_point(web_audit.InsertionPoint("query", "q", web_audit.Request(url=URL), "1"))
    point.update(status="completed_calls", checks_completed=22, baseline_status=200, baseline_error=False)
    result = {"pages": 1, "insertion_points": 1, "findings": [], "discovered": [],
        "_identity_operations": [{"url": URL, "method": "GET", "observed": False}],
        "coverage": {"status": "completed_configured_work", "active": {"points": [point]}, "crawl": {}, "stages": []}}
    monkeypatch.setattr(web_audit, "run_web_audit_sync", lambda *args, **kwargs: result)
    monkeypatch.delenv("WEB_AUDIT_PROXY", raising=False)
    ok, _ = method("agenticscanner/agents/_tool_executor.py", "ToolExecutor", "_tool_web_audit")(ex, {"url": URL, "render": False})
    assert ok and "_identity_operations" not in result
    report = api_coverage_report(ex)
    assert report["current"][0]["summary"]["attempted"] == 1
    assert SENSITIVE_EXAMPLE not in json.dumps(export_api_history(ex))
    assert "https://" not in json.dumps(export_api_history(ex))


def test_context_change_does_not_promote_old_baseline():
    ex = executor()
    register_api_spec(ex, make_api_spec(), API_ORIGIN)
    bound = identity_context(ex)
    ex._auth_cookies = {"session": "another-account"}
    assert record_api_audit(ex, bound, {}, []) is False
    assert api_coverage_report(ex)["current"][0]["summary"]["attempted"] == 0


def test_native_request_shapes_keep_missing_body_fields_separate():
    ex = executor()
    register_api_spec(ex, make_api_spec(), API_ORIGIN)
    points, operations = [], []
    for body, param in (("{}", "probe"), ('{"display_name":"PRIVATE"}', "display_name")):
        request = web_audit.Request(url=URL, method="PATCH", body=body, content_type="json",
                                   headers={"Content-Type": "application/json"})
        point = web_audit.ActiveAuditor._coverage_point(web_audit.InsertionPoint("body", param, request, "1"))
        point.update(baseline_status=200, baseline_error=False)
        points.append(point)
        operations.append({"url": URL, "method": "PATCH", "request_id": hashlib.sha256(request.key().encode()).hexdigest()[:20],
                           "body": body, "headers": request.headers})
    record_api_audit(ex, identity_context(ex), {"coverage": {"active": {"points": points}}}, operations)
    report = api_coverage_report(ex)["current"][0]
    assert report["summary"]["attempted"] == 1
    counts = report["request_applicability"]["status_counts"]
    assert counts["requirements_missing"] == counts["requirements_met"] == 1
    assert "PRIVATE" not in json.dumps(export_api_history(ex))


def test_native_ambiguous_body_provenance_stays_unknown():
    ex = executor()
    register_api_spec(ex, make_api_spec(), API_ORIGIN)
    request = web_audit.Request(url=URL, method="PATCH", body='{"display_name":"PRIVATE"}', content_type="json")
    point = web_audit.ActiveAuditor._coverage_point(web_audit.InsertionPoint("body", "display_name", request, "1"))
    point.update(baseline_status=200, baseline_error=False)
    candidates = [{"url": URL, "method": "PATCH", "body": body, "request_id": point["request_id"],
                   "headers": {"Content-Type": "application/json"}} for body in ('{}', request.body)]
    record_api_audit(ex, identity_context(ex), {"coverage": {"active": {"points": [point]}}}, candidates)
    report = api_coverage_report(ex)["current"][0]
    assert report["request_applicability"]["status_counts"]["unknown"] == 1
    assert report["summary"]["attempted"] == 1
    state = export_api_history(ex)
    restore_api_history(ex, state)
    assert api_coverage_report(ex)["historical"][0]["report"]["request_applicability"] == report["request_applicability"]


@pytest.mark.parametrize("same_origin", [True, False])
def test_native_point_identity_requires_target_origin_login_proof(monkeypatch, same_origin):
    ex = executor()
    ex._auth_cookies = {"session": "origin-a-account"}
    ex._auth_login = {"url": API_ORIGIN + "/login", "verify_url": URL,
                      "success_marker": "identity", "role": "user"}
    ex._last_authenticated = True
    target = URL if same_origin else "https://other-api.example.test/api/profile"
    point = web_audit.ActiveAuditor._coverage_point(web_audit.InsertionPoint(
        "query", "q", web_audit.Request(url=target), "1"))
    point.update(status="completed_calls", checks_completed=22, baseline_status=200, baseline_error=False)
    result = {"pages": 1, "insertion_points": 1, "findings": [], "discovered": [],
        "_identity_operations": [{"url": target, "method": "GET", "observed": True}],
        "coverage": {"status": "completed_configured_work", "active": {"points": [point]}, "crawl": {}, "stages": []}}
    monkeypatch.setattr(web_audit, "run_web_audit_sync", lambda *args, **kwargs: result)
    monkeypatch.delenv("WEB_AUDIT_PROXY", raising=False)
    ok, _ = method("agenticscanner/agents/_tool_executor.py", "ToolExecutor", "_tool_web_audit")(
        ex, {"url": URL, "render": False})
    assert ok and point["identity"] == ("user" if same_origin else "unverified")
    assert ex._web_audit_coverage[0]["coverage"]["active"]["points"][0]["identity"] == point["identity"]


def test_redirect_followed_to_login_is_not_api_http_success():
    async def send(request, **kwargs):
        return web_audit.Response(status=200, first_status=302, text="Login page",
            headers={"content-type": "text/html"}, url=API_ORIGIN + "/login")
    auditor = web_audit.ActiveAuditor(SimpleNamespace(send=send), time_checks=False)
    async def empty(*args):
        return []
    for name in ("_sqli", "_nosql", "_xss", "_lfi", "_ssti", "_cmdi", "_code_injection",
        "_open_redirect", "_crlf", "_ssrf_inband", "_ssi", "_ldap_xpath", "_hpp", "_xml_injection",
        "_mail_header", "_xxe", "_host_header", "_cache_poison", "_csrf", "_mass_assign", "_bola", "_oast"):
        setattr(auditor, name, empty)
    asyncio.run(auditor.audit_point(web_audit.InsertionPoint("query", "q", web_audit.Request(url=URL), "1")))
    ex = executor()
    register_api_spec(ex, make_api_spec(), API_ORIGIN)
    result = {"coverage": {"active": {"points": auditor.coverage}}}
    assert record_api_audit(ex, identity_context(ex), result, [{"url": URL, "method": "GET"}])
    observation = api_coverage_report(ex)["current"][0]["observations"][0]
    assert observation["status_code"] == 302 and observation["status"] == "unverified"


def test_same_role_different_accounts_keep_separate_api_observations():
    ex = executor()
    register_api_spec(ex, make_api_spec(), API_ORIGIN)
    ex._auth_login = {"url": API_ORIGIN + "/login", "verify_url": URL, "success_marker": "identity", "role": "user"}
    ex._last_authenticated = True
    point = web_audit.ActiveAuditor._coverage_point(web_audit.InsertionPoint("query", "q", web_audit.Request(url=URL), "1"))
    point.update(baseline_status=200, baseline_error=False)
    report = {"coverage": {"active": {"points": [point]}}}
    operations = [{"url": URL, "method": "GET"}]
    for token in ("account-one", "account-two"):
        ex._auth_cookies = {"session": token}
        assert record_api_audit(ex, identity_context(ex, URL), report, operations)
    observations = api_coverage_report(ex)["current"][0]["observations"]
    assert len(observations) == 2 and observations[0]["identity"] != observations[1]["identity"]
    assert "account-one" not in json.dumps(export_api_history(ex))


def test_seed_login_proof_does_not_verify_other_origin_extra_request():
    ex = executor()
    ex._auth_cookies = {"session": "origin-a-account"}
    ex._auth_login = {"url": API_ORIGIN + "/login", "verify_url": URL, "success_marker": "identity", "role": "user"}
    ex._last_authenticated = True
    other_origin = "https://other-api.example.test"
    spec = make_api_spec()
    spec["servers"] = [{"url": other_origin}]
    register_api_spec(ex, spec, other_origin)
    target = other_origin + "/api/profile"
    point = web_audit.ActiveAuditor._coverage_point(web_audit.InsertionPoint("query", "q", web_audit.Request(url=target), "1"))
    point.update(baseline_status=200, baseline_error=False)
    result = {"coverage": {"active": {"points": [point]}}}
    assert record_api_audit(ex, identity_context(ex, URL), result, [{"url": target, "method": "GET"}])
    observation = api_coverage_report(ex)["current"][0]["observations"][0]
    assert observation["identity_verified"] is False and observation["status"] == "unverified"


def test_checkpoint_restores_only_safe_historical_api_metadata(tmp_path):
    ex = executor()
    register_api_spec(ex, make_api_spec(), API_ORIGIN)
    model = next(iter(ex._api_coverage_models.values()))
    model.observe(URL, "GET", 401)
    kb = SimpleNamespace(technologies=[], open_ports=[], services={}, urls_discovered=[], parameters_found=[],
        forms_found=[], findings=[], actions_taken=[], failed_actions=[], notes=[], _action_hashes=set())
    engine = SimpleNamespace(executor=ex, target=API_ORIGIN, kb=kb, session_id="api-session", iteration=1,
        max_iterations=3, start_time=0, _scope=None, _cell_in_scope=lambda url: True, _waf=None, _token_mgr=None,
        _session_mgr=SessionManager(str(tmp_path)))
    tree = ast.parse((ROOT / "agenticscanner/agents/_engine.py").read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "AgenticPentestEngine")
    report_method = next(n for n in cls.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "_generate_report")
    exec(compile(ast.fix_missing_locations(ast.Module(body=report_method.body[:6], type_ignores=[])), "<API report preflight>", "exec"), {"self": engine})
    assert engine._api_coverage_report["current"][0]["summary"]["attempted"] == 1
    method("agenticscanner/agents/_engine.py", "AgenticPentestEngine", "_save_session")(engine)
    loaded = engine._session_mgr.load("api-session")
    assert len(loaded.api_coverage_history) == 1
    engine._resume_session = loaded
    method("agenticscanner/agents/_engine.py", "AgenticPentestEngine", "_try_resume")(engine)
    report = api_coverage_report(ex)
    assert report["current"] == [] and report["historical"][0]["eligible_for_live_coverage"] is False
    assert report["historical_specs_require_reimport"] is True
    register_api_spec(ex, make_api_spec(), API_ORIGIN)
    assert api_coverage_report(ex)["current"][0]["summary"]["attempted"] == 0


def test_corrupt_history_fails_closed():
    with pytest.raises(ValueError):
        restore_api_history(executor(), [{"schema_version": 1}])


@pytest.mark.parametrize("text", ['{"paths": {}, "paths": {}}', '{"value": NaN}', '{broken'])
def test_native_contract_parser_rejects_ambiguous_json(text):
    with pytest.raises(ValueError):
        parse_api_spec_json(text)


@pytest.mark.parametrize("version", ["openapi3", "swagger2"])
def test_api_acceptance_cli_keeps_missing_method_and_untested_operations_distinct(version):
    result = CliRunner().invoke(cli.app, ["evaluate-api-spec", "--version", version])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["regression_passed"] and report["summary"]["declared_untested"] == 1
    assert report["summary"]["status_counts"]["not_found"] == 1
    assert report["summary"]["status_counts"]["method_not_allowed"] == 1
    assert not report["native_json_login_verified"] and not report["lab_verified"]
    assert SENSITIVE_EXAMPLE not in result.output
