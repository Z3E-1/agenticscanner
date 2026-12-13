"""Policy admission and real dispatcher tests with fake handlers; no network I/O."""

import ast
from concurrent.futures import ThreadPoolExecutor
import logging
from pathlib import Path
import re
from types import MethodType, SimpleNamespace
from typing import Optional

import pytest

from agenticscanner.infra.execution_policy import ExecutionPolicy, PolicyMode, target_matches
from agenticscanner.infra.execution_boundary import admitted_operation, guard_registry_call
from agenticscanner.infra.scan_control import ScanControl
from agenticscanner.infra.scope import ScopeManager
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.infra.ssh_policy import ssh_policy_active


@pytest.mark.parametrize("target,rule,allowed", [
    ("https://app.example.test/p", "app.example.test", True),
    ("https://app.example.test.evil.test", "app.example.test", False),
    ("https://evil.test/?next=app.example.test", "app.example.test", False),
    ("https://evil.test/app.example.test", "app.example.test", False),
    ("https://app.example.test@evil.test", "app.example.test", False),
    ("https://api.example.test", "*.example.test", True),
    ("https://example.test", "*.example.test", True),
    ("https://notexample.test", "*.example.test", False),
    ("https://EXAMPLE.test./", "example.test", True),
    ("https://app.example.test/app/item", "https://app.example.test/app", True),
    ("https://app.example.test/application", "https://app.example.test/app", False),
    ("https://app.example.test/app/../admin", "https://app.example.test/app", False),
    ("https://app.example.test/app/%252e%252e/admin", "https://app.example.test/app", False),
    ("https://app.example.test/app/%5c..%5cadmin", "https://app.example.test/app", False),
    ("http://app.example.test/app", "https://app.example.test/app", False),
    ("https://app.example.test:443/app", "https://app.example.test/app", True),
    ("https://app.example.test:8443/app", "https://app.example.test/app", False),
    ("http://192.0.2.7/x", "192.0.2.0/24", True),
    ("192.0.2.0/25", "192.0.2.0/24", True),
    ("192.0.2.0/23", "192.0.2.0/24", False),
    ("http://[2001:db8::7]/", "2001:db8::/32", True),
    ("https://app.example.test", "*.https://example.test", False),
    ("file:///etc/passwd", "example.test", False),
])
def test_scope_boundaries(target, rule, allowed):
    assert target_matches(target, rule) is allowed


def policy(**kwargs):
    options = {"targets": ("app.example.test",), "allowed_tools": frozenset({"curl_get"})}
    options.update(kwargs)
    return ExecutionPolicy(**options)


ARGS = {"url": "https://app.example.test/path"}


def test_existing_scope_manager_uses_strict_host_and_exclusion_rules():
    scope = ScopeManager()
    scope.load_from_args(["*.example.test", "!private.example.test"])
    assert scope.is_in_scope("https://api.example.test/path")
    assert not scope.is_in_scope("https://notexample.test/path")
    assert not scope.is_in_scope("https://private.example.test/path")


def test_policy_budget_is_atomic_for_parallel_dispatch():
    gate = policy(max_calls=3)
    with ThreadPoolExecutor(max_workers=10) as pool:
        decisions = list(pool.map(lambda _: gate.admit("curl_get", ARGS), range(30)))
    assert sum(decision.allowed for decision in decisions) == 3
    assert max(decision.admitted_calls for decision in decisions) == 3


def test_time_budget_and_denied_calls_do_not_consume_call_budget():
    now = [100.0]
    gate = policy(clock=lambda: now[0], duration_seconds=5, max_calls=1)
    assert gate.admit("curl_get", {"url": "https://evil.test"}).reason == "out_of_scope"
    assert gate.admit("curl_get", ARGS).allowed
    assert gate.admit("curl_get", ARGS).reason == "call_budget_exhausted"
    timed = policy(clock=lambda: now[0], duration_seconds=5)
    now[0] += 5
    assert timed.admit("curl_get", ARGS).reason == "time_budget_exhausted"


def test_test_window_blocks_admission_and_existing_operations_at_boundaries():
    # Effective window with 1s buffer: [window_start - 1, window_end - 1) = [99, 109)
    wall = [98.0]
    gate = policy(window_start=100, window_end=110, wall_clock=lambda: wall[0])
    assert gate.admit("curl_get", ARGS).reason.startswith("outside_test_window")
    assert gate.admit_request(ARGS["url"], "GET").admitted_requests == 0
    wall[0] = 100.0
    assert gate.admit("curl_get", ARGS).admitted_calls == 1
    assert gate.admit_request(ARGS["url"], "GET").admitted_requests == 1
    wall[0] = 110.0
    assert gate.continuation_error().startswith("outside_test_window")
    assert gate.admit("curl_get", ARGS).reason.startswith("outside_test_window")
    wall[0] = float("nan")
    assert gate.continuation_error() == "invalid_wall_clock"


@pytest.mark.parametrize("start,end", [
    (None, 10), (10, None), (10, 10), (11, 10),
    (True, 10), (-1, 10), (1, float("inf")),
])
def test_invalid_test_window_is_rejected(start, end):
    with pytest.raises(ValueError):
        policy(window_start=start, window_end=end)


def test_test_window_survives_checkpoint_and_downtime():
    # Effective window with 1s buffer: [99, 109)
    wall = [105.0]
    gate = policy(window_start=100, window_end=110, wall_clock=lambda: wall[0])
    state = gate.export_state(wall_clock=lambda: wall[0])
    assert state["schema_version"] == 2
    wall[0] = 108.0
    restored = ExecutionPolicy.from_state(state, wall_clock=lambda: wall[0])
    assert restored.admit("curl_get", ARGS).allowed
    wall[0] = 110.0
    assert restored.admit("curl_get", ARGS).reason.startswith("outside_test_window")
    state["window_start"] = None
    state["window_end"] = None
    with pytest.raises(ValueError):
        ExecutionPolicy.from_state(state, wall_clock=lambda: wall[0])


def test_modes_allowlists_and_one_use_argument_bound_approval():
    gate = policy(mode=PolicyMode.APPROVED)
    gate.approve("curl_get", ARGS)
    assert gate.admit("curl_get", {"url": "https://app.example.test/other"}).reason == "operator_approval_required"
    assert gate.admit("curl_get", ARGS).allowed
    assert gate.admit("curl_get", ARGS).reason == "operator_approval_required"
    assert gate.admit("sqlmap_url", ARGS).reason == "tool_not_allowed"
    observe = policy(mode=PolicyMode.OBSERVE, allowed_tools=frozenset({"sqlmap_url", "curl_get"}))
    assert observe.admit("curl_get", ARGS).allowed
    assert observe.admit("sqlmap_url", ARGS).reason == "observation_mode"
    bounded = policy(allowed_tools=frozenset({"sqlmap_dump"}))
    assert bounded.admit("sqlmap_dump", ARGS).reason == "operator_approval_required"


def test_approval_cannot_override_scope_or_stop():
    gate = policy(mode=PolicyMode.APPROVED)
    outside = {"url": "https://evil.test"}
    gate.approve("curl_get", outside)
    assert gate.admit("curl_get", outside).reason == "out_of_scope"
    gate.approve("curl_get", ARGS)
    gate.stop()
    assert gate.admit("curl_get", ARGS).reason == "stopped"


@pytest.mark.parametrize("args", [
    {"url": ARGS["url"], "check_url": "https://evil.test"},
    {"urls": [ARGS["url"], "https://evil.test"]},
    {"host": "evil.test"},
])
def test_all_explicit_destination_fields_are_scoped(args):
    assert policy().admit("curl_get", args).reason == "out_of_scope"


@pytest.mark.parametrize("options", [
    {"max_calls": 0}, {"max_calls": True}, {"duration_seconds": float("nan")},
    {"duration_seconds": float("inf")}, {"targets": ()},
    {"allowed_tools": frozenset()}, {"targets": ("*.https://example.test",)},
])
def test_invalid_policy_configuration_fails(options):
    with pytest.raises(ValueError):
        policy(**options)


def test_audit_retains_decisions_without_argument_secrets():
    gate = policy()
    args = {**ARGS, "password": "secret-test-value", "headers": "Bearer token-test-value"}
    assert gate.admit("curl_get", args).allowed
    assert "secret-test-value" not in repr(gate.snapshot())
    assert "token-test-value" not in repr(gate.snapshot())


def _real_dispatcher(method="execute"):
    source = Path(__file__).resolve().parents[1] / "agenticscanner/agents/_tool_executor.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    execute = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == method)
    isolated = ast.fix_missing_locations(ast.Module(body=[execute], type_ignores=[]))
    namespace = {"logger": logging.getLogger(__name__), "re": re, "Optional": Optional,
                 "admitted_operation": admitted_operation, "guard_registry_call": guard_registry_call,
                 "PolicyBlockedError": PolicyBlockedError, "ssh_policy_active": ssh_policy_active}
    exec(compile(isolated, str(source), "exec"), namespace)
    return namespace[method]


def test_real_dispatcher_denies_before_handler_or_registry_and_honors_live_control():
    calls = []
    control = ScanControl()
    executor = SimpleNamespace(
        execution_policy=policy(max_calls=4), _engine_ref=SimpleNamespace(_control=control),
        _normalize_args=lambda _name, args: dict(args), _check_scope=lambda _args: None,
        _URL_UNSAFE_METACHARS=re.compile(r"[;|]"), _SHELL_METACHARS=re.compile(r"[;|]"),
        _HEAVY_AUTH_TOOLS=set(), _auth_cookies={},
        _tool_curl_get=lambda _args: (calls.append("handler") is None, "ok"),
        _execute_via_registry=lambda *_args: calls.append("registry"),
    )
    execute = _real_dispatcher()
    assert not execute(executor, "curl_get", {"url": "https://evil.test"})[0]
    assert not execute(executor, "unlisted_tool", ARGS)[0]
    control.pause()
    assert "paused" in execute(executor, "curl_get", ARGS)[1]
    assert calls == []
    control.resume()
    assert execute(executor, "curl_get", ARGS) == (True, "ok")
    control.stop()
    assert "stopped" in execute(executor, "curl_get", ARGS)[1]
    assert calls == ["handler"]


def test_single_approval_is_consumed_atomically():
    gate = policy(mode=PolicyMode.APPROVED)
    gate.approve("curl_get", ARGS)
    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(lambda _: gate.admit("curl_get", ARGS), range(10)))
    assert sum(result.allowed for result in results) == 1


def test_operator_api_binds_normalized_arguments():
    gate = policy(mode=PolicyMode.APPROVED)
    executor = SimpleNamespace(
        execution_policy=gate,
        _normalize_args=lambda _name, args: {"url": args.get("url") or args["target"]},
    )
    _real_dispatcher("approve_execution")(executor, "curl_get", {"target": ARGS["url"]})
    assert gate.admit("curl_get", ARGS).allowed
    assert not gate.admit("curl_get", ARGS).allowed


def test_exclusions_take_precedence_over_inclusions_and_approval():
    gate = policy(mode=PolicyMode.APPROVED, excludes=("https://app.example.test/private",))
    args = {"url": "https://app.example.test/private/account"}
    gate.approve("curl_get", args)
    assert gate.admit("curl_get", args).reason == "out_of_scope"
    assert not policy().admit("curl_get", {}).allowed


@pytest.mark.parametrize("extra,allowed", [("login.example.test", True), ("", False)])
def test_real_cli_startup_adds_scope_before_dispatching_login(extra, allowed):
    root = Path(__file__).resolve().parents[1]
    tree = ast.parse((root / "agenticscanner/cli.py").read_text(encoding="utf-8"))
    scan = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "scan")
    # Run only the actual scope/login setup statements with fake engine/console.
    setup = [node for node in scan.body if isinstance(node, ast.If) and any(
        isinstance(child, ast.Name) and child.id in {"scope", "login_url"}
        for child in ast.walk(node.test)
    )]
    assert len(setup) == 2
    scope = ScopeManager()
    scope.load_from_args(["app.example.test"])
    calls = []
    executor = SimpleNamespace(
        execution_policy=None, _scope_manager=scope,
        _normalize_args=lambda _name, args: dict(args),
        _URL_UNSAFE_METACHARS=re.compile(r"[;|]"), _SHELL_METACHARS=re.compile(r"[;|]"),
        _HEAVY_AUTH_TOOLS=set(), _auth_cookies={},
        _tool_login=lambda args: (calls.append(args) is None, "fake login result"),
    )
    executor.execute = MethodType(_real_dispatcher(), executor)
    executor._check_scope = MethodType(_real_dispatcher("_check_scope"), executor)
    namespace = {
        "engine": SimpleNamespace(_scope=scope, executor=executor, _auth_cookies={}),
        "scope": extra, "login_url": "https://login.example.test/form",
        "login_user": "fixture", "login_pass": "fixture",
        "login_user_field": "username", "login_pass_field": "password",
        "login_verify_url": "https://login.example.test/account", "login_success_marker": "fixture identity",
        "login_role": "user",
        "console": SimpleNamespace(print=lambda *_args: None),
    }
    exec(compile(ast.fix_missing_locations(ast.Module(body=setup, type_ignores=[])), "<CLI login setup>", "exec"), namespace)
    assert bool(calls) is allowed
    assert "app.example.test" in scope.scope.includes
    if allowed:
        assert "login.example.test" in scope.scope.includes
