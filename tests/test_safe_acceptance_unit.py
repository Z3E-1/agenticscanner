"""SAFE-1 acceptance over real entry points, fake transports and temporary storage."""

import ast
import asyncio
import json
import logging
import re
import sqlite3
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from agenticscanner.infra.execution_boundary import admitted_operation, guard_tool_handlers, make_transport_permit
from agenticscanner.infra.execution_policy import ExecutionPolicy, PolicyMode, HIGH_IMPACT_TOOLS
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.infra.guarded_http import GuardedSession
from agenticscanner.infra.policy_profiles import CLASSIFIED_TOOLS, REVIEWED_TOOLS
from agenticscanner.tools.browser_automation import ModernWebScanner


ROOT = Path(__file__).resolve().parents[1]
URL = "https://app.example.test/start"
ARGS = {"url": URL}


def test_every_native_handler_has_an_explicit_reviewed_or_blocked_profile():
    tree = ast.parse((ROOT / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ToolExecutor")
    names = {n.name[6:] for n in cls.body if isinstance(n, ast.FunctionDef) and n.name.startswith("_tool_")}
    assert names == CLASSIFIED_TOOLS  # New handlers require an explicit transport review.
    assert any(isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "_enforce_policy_profiles" for t in n.targets)
               and isinstance(n.value, ast.Constant) and n.value.value is True for n in cls.body)


@pytest.mark.parametrize("tool", sorted(CLASSIFIED_TOOLS | {"future_unknown_tool"}))
def test_native_profile_gate_blocks_unreviewed_handler_before_any_work(tool):
    calls = []
    def body(self, args):
        calls.append(args)
        return True, "fixture"
    attrs = {"_enforce_policy_profiles": True, "_normalize_args": lambda self, tool, args: dict(args),
             "_check_scope": lambda self, args: None, "_tool_" + tool: body}
    Executor = guard_tool_handlers(type("Executor", (), attrs))
    ex = Executor()
    ex.execution_policy = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({tool}),
                                           mode=PolicyMode.APPROVED)
    prompts = []
    ex._operator_approval = lambda *_: prompts.append(True) or True
    result = getattr(ex, "_tool_" + tool)(ARGS)
    expected = tool in REVIEWED_TOOLS
    assert result[0] is expected
    assert len(calls) == len(prompts) == int(expected)
    assert ex.execution_policy._calls == int(expected)


def test_guarded_browser_process_cannot_launch_without_isolated_runner():
    browser = ModernWebScanner(request_guard=object())
    with pytest.raises(PolicyBlockedError, match="isolated_browser_runner_required"):
        asyncio.run(browser._ensure_browser())
    assert browser._browser is None and browser._playwright is None


def test_guarded_get_adapter_checks_nested_url_and_budget_with_fake_http(monkeypatch):
    seen = []
    real_client = httpx.AsyncClient
    def handle(request):
        seen.append(str(request.url))
        return httpx.Response(200, json={"fixture": True})
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(handle), **kw))
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"js_analyze"}), max_requests=1)
    ex = SimpleNamespace(execution_policy=gate, _engine_ref=None)
    with admitted_operation(ex, "js_analyze", ARGS):
        session = GuardedSession(make_transport_permit(ex))
        assert session.get(URL).json() == {"fixture": True}
        with pytest.raises(PolicyBlockedError, match="out_of_scope"):
            session.get("https://outside.test/script.js")
        with pytest.raises(PolicyBlockedError, match="request_budget_exhausted"):
            session.get(URL)
    assert seen == [URL]


@pytest.mark.parametrize("name", ["_tool_curl_post", "_tool_fetch_page", "_tool_security_headers"])
@pytest.mark.parametrize("code", [0, 1])
def test_basic_http_handlers_use_central_transport_and_report_transport_failure(name, code):
    tree = ast.parse((ROOT / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ToolExecutor")
    method = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == name)
    namespace = {"re": re}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), "<HTTP handler>", "exec"), namespace)
    calls = []
    def curl(url, **options):
        calls.append((url, options))
        return ("HTTP/1.1 200 OK\r\nX-Powered-By: fixture\r\n\r\nfixture" if code == 0 else "", "fixture error", code)
    ex = SimpleNamespace(_validate_url=lambda u: u, _curl=curl, _truncate=lambda text: text,
                          _captcha_tokens={})
    ok, text = namespace[name](ex, {**ARGS, "data": "fixture=1"})
    assert ok is (code == 0)
    assert len(calls) == 1 and calls[0][0] == URL
    if name == "_tool_curl_post":
        assert calls[0][1]["method"] == "POST"
    if name == "_tool_security_headers" and code == 0:
        assert "fixture" in text  # X-Powered-By without Server must not crash parsing.


def test_swallowed_transport_denial_cannot_be_reported_as_clean_success():
    @guard_tool_handlers
    class Executor:
        _enforce_policy_profiles = True
        _engine_ref = None
        def _normalize_args(self, tool, args):
            return dict(args)
        def _check_scope(self, args):
            return None
        def _tool_js_analyze(self, args):
            # Model an old broad except path which hides an adapter denial.
            make_transport_permit(self).admit("https://outside.test/script.js")
            return True, "No issues found"
    ex = Executor()
    ex.execution_policy = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"js_analyze"}))
    ok, output = ex._tool_js_analyze(ARGS)
    assert not ok and "INCOMPLETE" in output and "out_of_scope" in output


def test_detached_policy_cannot_switch_native_handler_to_legacy_inside_guarded_session():
    from agenticscanner.infra.execution_boundary import policy_session
    @guard_tool_handlers
    class Executor:
        execution_policy = None
        def _tool_js_analyze(self, args):
            pytest.fail("legacy HTTP must not run inside policy scope")
    with policy_session(object()):
        ok, output = Executor()._tool_js_analyze(ARGS)
    assert not ok and "policy_required" in output


def test_revoked_policy_cannot_hide_a_swallowed_transport_error():
    @guard_tool_handlers
    class Executor:
        _engine_ref = None
        _normalize_args = lambda self, tool, args: dict(args)
        _check_scope = lambda self, args: None
        def _tool_js_analyze(self, args):
            permit = make_transport_permit(self)
            self.execution_policy = None
            assert permit.admit(args["url"]) == "policy_changed"
            return True, "incorrect clean result"
    ex = Executor()
    original = ex.execution_policy = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"js_analyze"}))
    ok, output = ex._tool_js_analyze(ARGS)
    assert not ok and "policy_changed" in output
    assert original.summary()["status"] == "incomplete"


@pytest.mark.parametrize("tool", sorted(REVIEWED_TOOLS & HIGH_IMPACT_TOOLS))
def test_high_impact_profiles_cannot_run_in_bounded_mode(tool):
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({tool}))
    assert gate.admit(tool, ARGS).reason == "operator_approval_required"


def test_policy_decisions_and_results_survive_in_argument_free_audit(tmp_path, monkeypatch):
    from agenticscanner.intel import memory
    from agenticscanner.infra.session_policy import restore_engine_session, close_engine_session
    monkeypatch.setattr(memory, "SESSIONS_DIR", tmp_path)
    @guard_tool_handlers
    class Executor:
        _enforce_policy_profiles = True
        _engine_ref = None
        _normalize_args = lambda self, tool, args: dict(args)
        _check_scope = lambda self, args: None
        def _tool_curl_get(self, args):
            make_transport_permit(self).admit(args["url"])
            return True, "private-result-body"
    class Engine:
        @restore_engine_session
        def __init__(self, target, session_id=None, resume=False, execution_policy=None):
            self.executor = Executor()
            self.executor.execution_policy = execution_policy
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}))
    engine = Engine(URL, session_id="audit", execution_policy=gate)
    path = engine._session_journal.path
    assert engine.executor._tool_curl_get({**ARGS, "password": "private-password"})[0]
    assert not engine.executor._tool_curl_get({"url": "https://outside.test"})[0]
    close_engine_session(engine)
    with sqlite3.connect(path) as connection:
        events = [json.loads(row[0]) for row in connection.execute("SELECT event FROM audit_events")]
    assert {"tool_decision", "request_decision", "tool_result"} <= {e["kind"] for e in events}
    assert any(e.get("reason") == "out_of_scope" for e in events)
    assert "private" not in json.dumps(events)


def test_missing_tool_result_survives_resume_as_incomplete(tmp_path, monkeypatch):
    from agenticscanner.intel import memory
    from agenticscanner.infra.session_policy import restore_engine_session, close_engine_session
    monkeypatch.setattr(memory, "SESSIONS_DIR", tmp_path)
    class Engine:
        @restore_engine_session
        def __init__(self, target, session_id=None, resume=False, execution_policy=None):
            self.executor = SimpleNamespace(execution_policy=execution_policy)
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}))
    owner = Engine(URL, session_id="pending", execution_policy=gate)
    assert gate.admit("curl_get", ARGS).allowed  # Model a process ending before the result record.
    close_engine_session(owner)
    resumed = Engine(URL, session_id="pending", resume=True)
    try:
        summary = resumed.executor.execution_policy.summary()
        assert summary["pending_results"] == 1 and summary["status"] == "incomplete"
    finally:
        close_engine_session(resumed)


def test_paused_engine_stops_when_policy_window_or_duration_expires():
    tree = ast.parse((ROOT / "agenticscanner/agents/_engine.py").read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "AgenticPentestEngine")
    method = next(n for n in cls.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "_apply_scan_control")
    namespace = {"asyncio": asyncio}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), "<control>", "exec"), namespace)
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}))
    gate._started -= gate.duration_seconds
    engine = SimpleNamespace(executor=SimpleNamespace(execution_policy=gate), target=URL,
                             _control=SimpleNamespace(is_stopped=False, is_paused=True), _interrupted=False)
    assert asyncio.run(namespace["_apply_scan_control"](engine)) is False
    assert engine._interrupted


def test_real_js_analysis_uses_guarded_get_for_page_bundle_and_source_map(monkeypatch):
    seen = []
    real_client = httpx.AsyncClient
    def handle(request):
        seen.append(str(request.url))
        if request.url.path == "/start":
            return httpx.Response(200, text='<script src="/assets/app.js"></script>')
        if request.url.path.endswith(".js"):
            return httpx.Response(200, text='const path="/api/items";\n//# sourceMappingURL=app.js.map')
        return httpx.Response(200, json={"sourcesContent": [], "sources": []})
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real_client(transport=httpx.MockTransport(handle), **kw))
    tree = ast.parse((ROOT / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ToolExecutor")
    method = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "_tool_js_analyze")
    namespace = {"make_transport_permit": make_transport_permit, "PolicyBlockedError": PolicyBlockedError,
                 "logger": logging.getLogger(__name__)}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), "<js handler>", "exec"), namespace)
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"js_analyze"}))
    ex = SimpleNamespace(execution_policy=gate, _engine_ref=None, _auth_headers={}, _auth_cookies={},
                          _validate_url=lambda u: u, _truncate=lambda text: text,
                          _ingest_browser_requests=lambda *_: None)
    with admitted_operation(ex, "js_analyze", ARGS):
        ok, output = namespace["_tool_js_analyze"](ex, ARGS)
    assert ok, output
    assert URL in seen and "https://app.example.test/assets/app.js" in seen
    assert "https://app.example.test/assets/app.js.map" in seen
    assert gate._requests == len(seen)
