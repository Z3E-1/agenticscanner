"""Native planner/checkpoint integration with no engine providers or transports."""
import ast
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from types import MethodType
import time
from urllib.parse import urlparse

import pytest

from agenticscanner.infra.identity_session import (identity_context, sync_identity_planner,
    export_identity_history, restore_identity_history, record_audit_identity)
from agenticscanner.infra.identity_coverage import identity_operation_id
from agenticscanner.infra.scope import ScopeManager
from agenticscanner.intel.memory import SessionManager
from agenticscanner.scanners.web_audit import ActiveAuditor, InsertionPoint, Request
from agenticscanner.scanners import web_audit
from agenticscanner.infra.guarded_curl import PolicyBlockedError

ROOT = Path(__file__).resolve().parents[1]
URL = "https://app.example.test/search?q=private-value"


def engine(tmp_path=None):
    tree = ast.parse((ROOT / "agenticscanner/agents/_engine.py").read_text(encoding="utf-8"))
    source = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "AgenticPentestEngine")
    names = {"_coverage_worklist", "_planner_next_action", "_mark_cov_attempted", "_norm_base",
             "_companion_value", "_form_fields_for_base", "_build_param_url", "_coverage_surfaces",
             "_cell_in_scope", "_try_resume", "_save_session", "_safe_validate_web_coverage"}
    methods = [node for node in source.body if isinstance(node, ast.FunctionDef) and node.name in names]
    cls = ast.ClassDef(name="NativeMethods", bases=[], keywords=[], body=methods, decorator_list=[])
    namespace = {"datetime": datetime, "time": time, "logger": logging.getLogger(__name__)}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[cls], type_ignores=[])), "<native identity integration>", "exec"), namespace)
    value = namespace["NativeMethods"]()
    value._BENIGN_TARGET_PARAMS = {"submit"}
    value._LFI_PARAM_HINTS = {"file"}
    value._CMDI_PARAM_HINTS = {"cmd"}
    value._SSRF_PARAM_HINTS = {"url"}
    value._REDIRECT_PARAM_HINTS = {"next"}
    value._IDOR_PARAM_HINTS = {"id"}
    value._SSTI_PARAM_HINTS = {"template"}
    value._NOSQL_PARAM_HINTS = {"filter"}
    value.target = "https://app.example.test"
    value.kb = SimpleNamespace(urls_discovered=[URL], forms_found=["POST https://app.example.test/update"],
        parameters_found=[URL], technologies=[], open_ports=[], services={}, notes=[], _action_hashes=set(),
        actions_taken=[], failed_actions=[], findings=[])
    value.executor = SimpleNamespace(_auth_cookies={}, _auth_headers={}, _auth_login={},
                                    _discovered_requests=[],
                                    _last_authenticated=False, execution_policy=None)
    value._scope = ScopeManager()
    value._scope.load_from_args(["app.example.test", "!https://app.example.test/private"])
    value._cell_in_scope = lambda url: value._scope.is_in_scope(url)
    value._session_mgr = SessionManager(str(tmp_path)) if tmp_path else None
    value.session_id, value.iteration, value.max_iterations = "identity-fixture", 1, 20
    value.start_time = 0
    value._waf = value._token_mgr = None
    return value


def verify(value, role="user", token="fixture-token"):
    value.executor._auth_cookies = {"session": token}
    value.executor._auth_login = {"url": value.target + "/login", "verify_url": value.target + "/account",
        "success_marker": "private-identity-marker", "role": role, "password": "private-password"}
    value.executor._last_authenticated = True


def test_native_planner_attempts_are_scoped_to_identity_and_method():
    value = engine()
    _tool, _args, key = value._planner_next_action()
    assert key is not None
    value._mark_cov_attempted(key)
    assert value._planner_next_action()[2] != key
    verify(value)
    assert value._planner_next_action()[2] == key
    value._mark_cov_attempted(key)
    verify(value, token="another-account-same-role")
    assert value._planner_next_action()[2] == key
    planner = sync_identity_planner(value)
    assert planner.eligible(value.target + "/update", "POST")
    assert not planner.eligible(value.target + "/update", "GET")


def test_unverified_configured_credentials_cannot_drive_native_planner():
    value = engine()
    value.executor._auth_cookies = {"session": "unverified"}
    assert value._planner_next_action() == (None, None, None)
    assert sync_identity_planner(value).current_identity is None


def test_failed_login_attempt_does_not_relabel_retained_verified_identity():
    value = engine()
    verify(value, role="admin")
    value.executor._last_login_verification = {"verified": False, "role": "user"}
    assert identity_context(value.executor)["role"] == "admin"
    assert sync_identity_planner(value).current_identity == "admin"


def test_login_proof_does_not_authenticate_another_origin():
    value = engine()
    verify(value)
    context = identity_context(value.executor, "https://another.example.test")
    assert context["auth_configured"] is True and context["verified"] is False


@pytest.mark.parametrize("role", ["anonymous", "unverified_identity"])
def test_login_proof_rejects_reserved_identity_labels(role):
    from agenticscanner.infra.auth_verification import validate_login_verification
    with pytest.raises(ValueError):
        validate_login_verification("https://app.example.test/login", "https://app.example.test/account", "marker", role)


def test_scope_exclusion_beats_same_host_discovery():
    value = engine()
    value.kb.urls_discovered.append(value.target + "/private?q=1")
    planner = sync_identity_planner(value)
    assert not planner.eligible(value.target + "/private?q=1", "GET")


def test_actual_native_baseline_is_recorded_without_sensitive_request_values():
    value = engine()
    verify(value)
    bound = identity_context(value.executor)
    point = ActiveAuditor._coverage_point(InsertionPoint("query", "q", Request(url=URL), "private-value"))
    point.update(baseline_status=200, baseline_error=False, status="completed_calls")
    report = {"coverage": {"active": {"points": [point]}}}
    assert record_audit_identity(value, bound, report, [{"url": URL, "method": "GET"}])
    state = export_identity_history(value)
    assert state["observations"][0]["identity"] == "user"
    assert state["observations"][0]["operation_id"] == identity_operation_id(URL, "GET")
    serialized = json.dumps(state)
    for secret in ("private-value", "private-password", "fixture-token", "private-identity-marker", "https://"):
        assert secret not in serialized


def test_mid_call_account_change_cannot_attach_old_observation_to_new_identity():
    value = engine()
    bound = identity_context(value.executor)
    verify(value)
    assert record_audit_identity(value, bound, {}, []) is False


def test_real_checkpoint_and_resume_preserve_history_without_restoring_login(tmp_path):
    value = engine(tmp_path)
    verify(value, "admin")
    planner = sync_identity_planner(value)
    planner.observe("admin", URL, "GET", 200)
    value._save_session()
    loaded = value._session_mgr.load(value.session_id)
    assert loaded.identity_coverage["observations"][0]["identity"] == "admin"
    resumed = engine(tmp_path)
    resumed._resume_session = loaded
    resumed._try_resume()
    assert not resumed.executor._last_authenticated and resumed.executor._auth_login == {}
    planner = sync_identity_planner(resumed)
    assert planner.current_identity == "anonymous"
    assert planner.report()["historical_observations"][0]["identity"] == "admin"
    verify(resumed, "admin")
    assert any(row["operation_id"] == identity_operation_id(URL, "GET") for row in sync_identity_planner(resumed).pending())


def test_corrupt_checkpoint_fails_closed_without_activation():
    value = engine()
    with pytest.raises(ValueError):
        restore_identity_history(value, {"schema_version": 1})


def test_unsupported_planner_url_keeps_native_request_observation():
    record = ActiveAuditor._coverage_point(InsertionPoint("query", "q", Request(url="http://internal_service/search?q=1"), "1"))
    assert record["method"] == "GET" and record["request_id"]
    assert "operation_id" not in record


def test_both_native_checkpoint_paths_export_identity_and_web_history():
    tree = ast.parse((ROOT / "agenticscanner/agents/_engine.py").read_text(encoding="utf-8"))
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)
             and isinstance(node.func, ast.Name) and node.func.id == "ScanSession"]
    assert len(calls) == 2
    for call in calls:
        assert {"identity_coverage", "web_audit_coverage"} <= {keyword.arg for keyword in call.keywords}


def test_real_report_prefix_sanitizes_private_path_parameter():
    value = engine()
    point = ActiveAuditor._coverage_point(InsertionPoint("path", "/private/path-value", Request(url=URL), "private-value"))
    point.update(status="completed_calls", checks_completed=22, baseline_status=200, baseline_error=False)
    value.executor._web_audit_coverage = [{"seed_id": "a" * 20, "coverage": {
        "status": "completed_configured_work", "active": {"points": [point]}, "crawl": {}, "stages": []}}]
    tree = ast.parse((ROOT / "agenticscanner/agents/_engine.py").read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "AgenticPentestEngine")
    method = next(node for node in cls.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "_generate_report")
    exec(compile(ast.fix_missing_locations(ast.Module(body=method.body[:4], type_ignores=[])), "<native report preflight>", "exec"), {"self": value})
    assert value.executor._web_audit_coverage[0]["coverage"]["active"]["points"][0]["param"].startswith("sha256:")


@pytest.mark.parametrize("change_context", [False, True])
def test_real_native_audit_binds_identity_and_persists_safe_snapshot(tmp_path, monkeypatch, change_context):
    value = engine(tmp_path)
    verify(value)
    source = ast.parse((ROOT / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"))
    cls = next(node for node in source.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "_tool_web_audit")
    method.decorator_list = []
    namespace = {"os": os, "urlparse": urlparse, "ssh_policy_active": lambda: False,
                 "make_transport_permit": lambda _: None, "PolicyBlockedError": PolicyBlockedError,
                 "logger": logging.getLogger(__name__)}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), "<native audit>", "exec"), namespace)
    point = ActiveAuditor._coverage_point(InsertionPoint("query", "q", Request(url=URL), "private-value"))
    point.update(status="completed_calls", checks_completed=22, baseline_status=200, baseline_error=False)
    result = {"pages": 1, "insertion_points": 1, "findings": [], "discovered": [],
        "_identity_operations": [{"url": URL, "method": "GET"}],
        "coverage": {"status": "completed_configured_work", "active": {"points": [point]}, "crawl": {}, "stages": []}}
    def run(*args, **kwargs):
        if change_context:
            value.executor._auth_cookies = {"session": "new-account"}
        return result
    monkeypatch.setattr(web_audit, "run_web_audit_sync", run)
    monkeypatch.delenv("WEB_AUDIT_PROXY", raising=False)
    executor = value.executor
    executor._validate_url = lambda url: url
    executor._REAL_USER_AGENTS = ["fixture"]
    executor._oob_server = None
    executor._discovered_requests = []
    executor._discovered_request_limit = lambda: 10
    executor._scope_manager = value._scope
    executor._engine_ref = value
    executor._ingest_web_audit = lambda *args: None
    executor._truncate = lambda text, limit: text[:limit]
    ok, _ = namespace["_tool_web_audit"](executor, {"url": URL, "render": False})
    assert ok is not change_context
    assert result["coverage"]["active"]["points"][0]["identity"] == ("unverified" if change_context else "user")
    value._save_session()
    loaded = value._session_mgr.load(value.session_id)
    assert loaded.web_audit_coverage[0]["coverage"]["active"]["points"][0]["method"] == "GET"
    if change_context:
        assert loaded.identity_coverage["observations"] == []
        assert loaded.web_audit_coverage[0]["coverage"]["status"] == "incomplete"
    else:
        assert loaded.identity_coverage["observations"][0]["identity"] == "user"
        resumed = engine(tmp_path)
        resumed._resume_session = loaded
        resumed._try_resume()
        assert resumed.executor._web_audit_coverage[0]["historical"] is True
        assert resumed.executor._last_authenticated is False
