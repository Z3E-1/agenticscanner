"""Real wrapper methods and saved command results only: no curl, SSH or AI."""
import ast
import asyncio
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from agenticscanner.infra.api_coverage import ApiCoverage
from agenticscanner.infra.api_runtime import emit_http, observe_api_events
from agenticscanner.infra.api_session import (capture_api_runtime, register_api_spec,
    api_coverage_report, export_api_history, restore_api_history)
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.tools.api_security_tool import APISecurityTool
from agenticscanner.tools.base import ToolResult


BASE = "https://runtime.example.test"
ROOT = Path(__file__).resolve().parents[1]


def spec():
    return {"openapi": "3.0.3", "paths": {
        "/api/profile": {"get": {}, "put": {}, "patch": {}},
        "/api/orders/{id}": {"parameters": [{"name": "id", "in": "path", "required": True}], "get": {}},
        "/api/admin/users": {"get": {}}, "/api/users": {"delete": {}},
        "/api/v1/users": {"get": {}},
    }}


def result(stdout="\n200", code=0, success=True):
    return ToolResult("curl", "private command", stdout, "private stderr", code, 0, success)


def executor(tool, authenticated=False, register=True):
    ex = SimpleNamespace(_auth_headers={"Authorization": "Bearer PRIVATE"} if authenticated else {}, _auth_cookies={},
        _auth_login={"url": BASE + "/login", "verify_url": BASE + "/api/profile",
                     "success_marker": "identity", "role": "user"} if authenticated else {},
        _last_authenticated=authenticated, _check_scope=lambda args: None,
        _get_api_tool=lambda: tool, _validate_url=lambda url: url, _truncate=lambda text: text[:3000])
    if register:
        register_api_spec(ex, spec(), BASE)
    return ex


def handler(name):
    tree = ast.parse((ROOT / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"))
    cls = next(row for row in tree.body if isinstance(row, ast.ClassDef) and row.name == "ToolExecutor")
    node = next(row for row in cls.body if isinstance(row, ast.FunctionDef) and row.name == name)
    node.decorator_list = []
    namespace = {"re": re}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[node], type_ignores=[])), "<native API runtime>", "exec"), namespace)
    return namespace[name]


def current(ex):
    return api_coverage_report(ex)["current"][0]


@pytest.mark.parametrize("method_name,kwargs,status_only", [
    ("test_bola", {"url": BASE + "/api/orders/{id}", "other_ids": ["2", "3"]}, False),
    ("test_bfla", {"base_url": BASE, "endpoints": [{"path": "/api/admin/users", "method": "GET"}]}, True),
    ("test_rate_limit_bypass", {"url": BASE + "/api/profile", "request_count": 2}, True),
    ("test_mass_assignment", {"url": BASE + "/api/profile"}, False),
    ("test_hpp", {"url": BASE + "/api/profile"}, False),
])
def test_http_tool_methods_emit_existing_requests_without_serializing_events(monkeypatch, method_name, kwargs, status_only):
    tool = APISecurityTool()
    calls, events = [], []
    def run(cmd, timeout):
        calls.append(cmd)
        return result("200" if status_only else '{"id":1}\n200')
    monkeypatch.setattr(tool, "_run_command", run)
    with observe_api_events(lambda kind, event: events.append((kind, event))):
        output = getattr(tool, method_name)(**kwargs)
    assert len(events) == len(calls) and events
    assert all(kind == "http" and event["status_code"] == 200 and not event["error"] for kind, event in events)
    assert "status_code" not in (output.parsed_data or {})
    if method_name == "test_bola":
        assert [event["url"] for _, event in events] == [BASE + "/api/orders/" + value for value in ("1", "2", "3")]
    if method_name == "test_mass_assignment":
        assert all(event["method"] == "PUT" and event["headers"]["content-type"] == "application/json" for _, event in events)
        assert all(isinstance(json.loads(event["body"]), dict) for _, event in events)


@pytest.mark.parametrize("stdout,code,success,expected", [
    ("200", 0, True, (200, False)), ("429", 0, True, (429, False)),
    ("000", 7, False, (0, True)), ("200", 7, False, (200, True)),
    ("PRIVATE", 0, True, (0, True)), ("200garbage", 0, True, (0, True)),
])
def test_transport_and_http_status_are_separate(monkeypatch, stdout, code, success, expected):
    tool = APISecurityTool()
    monkeypatch.setattr(tool, "_run_command", lambda *args, **kwargs: result(stdout, code, success))
    ex = executor(tool)
    with capture_api_runtime(ex, BASE, "api_bfla") as summary:
        tool.test_bfla(BASE, endpoints=[{"path": "/api/admin/users"}])
    row, = current(ex)["observations"]
    assert row["status_code"] == (expected[0] or None)
    assert (row["status"] == "error") == expected[1]
    assert summary["incomplete"] == expected[1]
    assert "PRIVATE" not in json.dumps(export_api_history(ex))


def test_repeated_calls_preserve_status_transitions_and_source_without_call_count_claim():
    ex = executor(APISecurityTool())
    for source, code in (("api_ratelimit", 200), ("api_ratelimit", 429), ("api_ratelimit", 200), ("api_bfla", 200)):
        with capture_api_runtime(ex, BASE, source):
            emit_http(BASE + "/api/profile", "GET", {}, None, code, False)
    rows = current(ex)["observations"]
    assert len(rows) == 3 and {row["status_code"] for row in rows} == {200, 429}
    assert {row["source"] for row in rows} == {"api_bfla", "api_ratelimit"}
    state = export_api_history(ex)
    restore_api_history(ex, state)
    assert api_coverage_report(ex)["historical"][0]["report"]["observations"] == rows


def test_actual_rate_limit_loop_preserves_200_to_429_transition(monkeypatch):
    tool = APISecurityTool()
    count = 0
    def run(*args, **kwargs):
        nonlocal count
        count += 1
        return result("429" if count == 2 else "200")
    monkeypatch.setattr(tool, "_run_command", run)
    ex = executor(tool)
    with capture_api_runtime(ex, BASE, "api_ratelimit") as summary:
        tool.test_rate_limit_bypass(BASE + "/api/profile", request_count=2)
    assert not summary["incomplete"] and summary["observed"] == count
    assert {row["status_code"] for row in current(ex)["observations"]} == {200, 429}
    assert count > len(current(ex)["observations"]) == 2


@pytest.mark.parametrize("sent_headers,verified", [({"Authorization": "Bearer PRIVATE"}, True), ({}, False),
    ({"Authorization": "Bearer DIFFERENT"}, False)])
def test_authenticated_identity_requires_credentials_in_outgoing_request(sent_headers, verified):
    ex = executor(APISecurityTool(), authenticated=True)
    with capture_api_runtime(ex, BASE, "api_bola"):
        emit_http(BASE + "/api/profile", "GET", sent_headers, None, 200, False)
    row, = current(ex)["observations"]
    assert row["identity_verified"] is verified
    assert row["status"] == ("allowed" if verified else "unverified")


def test_context_change_discards_later_events_and_is_reported_incomplete():
    ex = executor(APISecurityTool(), authenticated=True)
    with capture_api_runtime(ex, BASE, "api_bola") as summary:
        ex._auth_headers = {"Authorization": "Bearer DIFFERENT"}
        emit_http(BASE + "/api/profile", "GET", ex._auth_headers, None, 200, False)
    assert summary["incomplete"] and current(ex)["observations"] == []


def test_unbound_credentials_do_not_acquire_an_anonymous_label():
    ex = executor(APISecurityTool())
    with capture_api_runtime(ex, BASE, "api_bola"):
        emit_http(BASE + "/api/profile", "GET", {"Authorization": "Bearer OTHER"}, None, 200, False)
    row, = current(ex)["observations"]
    assert row["identity"] == "unverified_identity" and row["status"] == "unverified"


def test_cookie_login_proof_requires_the_cookie_to_be_forwarded():
    ex = executor(APISecurityTool(), authenticated=True)
    ex._auth_headers = {}
    ex._auth_cookies = {"session": "PRIVATE"}
    for headers in ({}, {"Cookie": "session=PRIVATE"}):
        with capture_api_runtime(ex, BASE, "api_ratelimit"):
            emit_http(BASE + "/api/profile", "GET", headers, None, 200, False)
    assert {row["identity_verified"] for row in current(ex)["observations"]} == {False, True}


def test_native_rate_limit_handler_forwards_current_session_cookies(monkeypatch):
    tool = APISecurityTool()
    calls = []
    def run(command, timeout):
        calls.append(command)
        return result("200")
    monkeypatch.setattr(tool, "_run_command", run)
    ex = executor(tool, authenticated=True)
    ex._auth_headers = {}
    ex._auth_cookies = {"session": "PRIVATE"}
    ok, _ = handler("_tool_api_ratelimit")(ex, {"url": BASE + "/api/profile"})
    assert ok and calls and all("Cookie: session=PRIVATE" in command for command in calls)
    assert all(row["identity_verified"] for row in current(ex)["observations"])


def test_duplicate_command_headers_are_not_promoted_to_known_request_metadata(monkeypatch):
    tool = APISecurityTool()
    monkeypatch.setattr(tool, "_run_command", lambda *args, **kwargs: result('{}\n200'))
    events = []
    with observe_api_events(lambda kind, event: events.append(event)):
        tool.test_mass_assignment(BASE + "/api/profile", headers={"Content-Type": "application/json"})
    assert events and all(not any(name.lower() == "content-type" for name in event["headers"]) for event in events)


def test_context_change_after_last_event_is_also_incomplete():
    ex = executor(APISecurityTool(), authenticated=True)
    with capture_api_runtime(ex, BASE, "api_bola") as summary:
        emit_http(BASE + "/api/profile", "GET", ex._auth_headers, None, 200, False)
        ex._auth_headers = {}
    assert summary["incomplete"]
    assert len(current(ex)["observations"]) == 1


def test_other_origin_cannot_inherit_verified_login():
    ex = executor(APISecurityTool(), authenticated=True)
    other = "https://other.example.test"
    register_api_spec(ex, spec(), other)
    with capture_api_runtime(ex, BASE, "api_bfla"):
        emit_http(other + "/api/profile", "GET", ex._auth_headers, None, 200, False)
    rows = api_coverage_report(ex)["current"][1]["observations"]
    assert rows[0]["identity_verified"] is False and rows[0]["status"] == "unverified"


@pytest.mark.parametrize("name,args", [
    ("_tool_api_bola", {"url": BASE + "/api/orders/{id}"}),
    ("_tool_api_bfla", {"url": BASE}),
    ("_tool_api_ratelimit", {"url": BASE + "/api/profile"}),
    ("_tool_api_mass_assign", {"url": BASE + "/api/profile", "method": "PATCH"}),
])
def test_actual_native_handlers_bind_runtime_observations(monkeypatch, name, args):
    tool = APISecurityTool()
    calls = []
    def run(cmd, timeout):
        calls.append(cmd)
        return result("200" if "-o" in cmd else '{"ok":true}\n200')
    monkeypatch.setattr(tool, "_run_command", run)
    ex = executor(tool, authenticated=True)
    ok, _ = handler(name)(ex, args)
    assert ok and calls and current(ex)["summary"]["attempted"] > 0
    assert {row["source"] for row in current(ex)["observations"]} == {name.removeprefix("_tool_")}
    assert "PRIVATE" not in json.dumps(export_api_history(ex))


def test_native_handler_returns_incomplete_on_transport_failure(monkeypatch):
    tool = APISecurityTool()
    monkeypatch.setattr(tool, "_run_command", lambda *args, **kwargs: result("200", code=7, success=False))
    ex = executor(tool)
    ok, message = handler("_tool_api_bfla")(ex, {"url": BASE})
    assert not ok and "incomplete" in message and "CONFIRMED" not in message
    assert current(ex)["summary"]["errors"] > 0


def test_native_summary_without_http_evidence_is_incomplete():
    ex = executor(SimpleNamespace(test_bfla=lambda *args, **kwargs: result("{}")))
    ok, message = handler("_tool_api_bfla")(ex, {"url": BASE})
    assert not ok and "incomplete" in message
    assert current(ex)["summary"]["attempted"] == 0


def test_full_scan_registers_contract_before_business_requests_and_keeps_private_data_out(monkeypatch):
    tool = APISecurityTool()
    document = spec()
    document["info"] = {"title": "PRIVATE-SCHEMA", "version": "1"}
    def run(cmd, timeout):
        if "%{size_download}" in " ".join(cmd):
            return result("200|application/json|1000")
        if "-o" not in cmd:
            return result(json.dumps(document) + "\n200")
        return result("200")
    monkeypatch.setattr(tool, "_run_command", run)
    ex = executor(tool, register=False)
    ok, message = handler("_tool_api_full_scan")(ex, {"url": BASE})
    assert ok and current(ex)["summary"]["attempted"] == 3
    assert "PRIVATE-SCHEMA" not in message + json.dumps(export_api_history(ex))
    assert {row["source"] for row in current(ex)["observations"]} == {"api_full_scan"}


def test_policy_denial_propagates_and_observer_is_restored(monkeypatch):
    tool = APISecurityTool()
    def denied(*args, **kwargs):
        raise PolicyBlockedError("request_budget_exhausted")
    monkeypatch.setattr(tool, "_run_command", denied)
    ex = executor(tool)
    with pytest.raises(PolicyBlockedError):
        handler("_tool_api_bfla")(ex, {"url": BASE})
    emit_http(BASE + "/api/profile", "GET", {}, None, 200, False)
    assert current(ex)["observations"] == []


def test_nested_event_consumers_restore_their_own_context():
    first, second = [], []
    with observe_api_events(lambda *event: first.append(event)):
        with observe_api_events(lambda *event: second.append(event)):
            emit_http(BASE, "GET", {}, None, 200, False)
        emit_http(BASE, "GET", {}, None, 401, False)
    assert first[0][1]["status_code"] == 401 and second[0][1]["status_code"] == 200


def test_concurrent_tasks_do_not_share_observers():
    async def run():
        ready, resume = asyncio.Event(), asyncio.Event()
        first, second = [], []
        async def one():
            with observe_api_events(lambda *event: first.append(event)):
                ready.set()
                await resume.wait()
                emit_http(BASE, "GET", {}, None, 200, False)
        async def two():
            await ready.wait()
            with observe_api_events(lambda *event: second.append(event)):
                resume.set()
                await asyncio.sleep(0)
                emit_http(BASE, "GET", {}, None, 401, False)
        await asyncio.gather(one(), two())
        return first, second
    first, second = asyncio.run(run())
    assert len(first) == len(second) == 1
    assert first[0][1]["status_code"] == 200 and second[0][1]["status_code"] == 401


@pytest.mark.parametrize("field,value", [("source", "PRIVATE"), ("source", None), ("status_code", True)])
def test_corrupt_wrapper_history_is_rejected(field, value):
    ex = executor(APISecurityTool())
    with capture_api_runtime(ex, BASE, "api_bola"):
        emit_http(BASE + "/api/profile", "GET", {}, None, 200, False)
    state = export_api_history(ex)[0]
    state["observations"][0][field] = value
    with pytest.raises(ValueError):
        ApiCoverage.historical_report(state)


@pytest.mark.parametrize("version", [1, 2])
def test_prior_history_without_sources_remains_readable(version):
    coverage = ApiCoverage(spec(), BASE)
    coverage.observe(BASE + "/api/profile", "GET", 200)
    state = coverage.export_state()
    state["schema_version"] = version
    for row in state["observations"]:
        del row["source"]
    if version == 1:
        del state["request_applicability"]
    assert not ApiCoverage.historical_report(state)["eligible_for_live_coverage"]
