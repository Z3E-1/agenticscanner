"""Real executor/mixin method bodies with fake transports; no app initialization."""

import ast
import os
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
import logging
from pathlib import Path
import re
import shlex
from types import SimpleNamespace
from typing import Optional

import pytest

from agenticscanner.infra.execution_boundary import admitted_operation, guard_registry_call, guard_tool_handlers, io_policy_error, make_transport_permit, reviewed_ssh_command, reviewed_ssh_error
from agenticscanner.infra.execution_policy import ExecutionPolicy, PolicyMode
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.infra.ssh_policy import ssh_command_access, ssh_policy_active


ROOT = Path(__file__).resolve().parents[1]
ARGS = {"url": "https://app.example.test/path"}


def _methods(relative, class_name, names):
    source = ROOT / relative
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name)
    methods = [node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in methods} == set(names)
    namespace = {
        "os": os,
        "logger": logging.getLogger(__name__), "re": re, "Optional": Optional,
        "admitted_operation": admitted_operation, "guard_registry_call": guard_registry_call,
        "io_policy_error": io_policy_error,
        "make_transport_permit": make_transport_permit,
        "reviewed_ssh_command": reviewed_ssh_command, "reviewed_ssh_error": reviewed_ssh_error,
        "PolicyBlockedError": PolicyBlockedError,
        "ssh_command_access": ssh_command_access, "ssh_policy_active": ssh_policy_active,
    }
    exec(compile(ast.fix_missing_locations(ast.Module(body=methods, type_ignores=[])), str(source), "exec"), namespace)
    return {name: namespace[name] for name in names}


@pytest.fixture
def executor():
    class FakeExecutor:
        def __init__(self):
            self.execution_policy = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}))
            self.commands = []
            self._engine_ref = None
            self._auth_cookies = {}
            self._HEAVY_AUTH_TOOLS = set()
            self._URL_UNSAFE_METACHARS = re.compile(r"[;|]")
            self._SHELL_METACHARS = re.compile(r"[;|]")
            self._tool_registry = SimpleNamespace(_tool_instances={})

        def _normalize_args(self, _name, args):
            return dict(args)

        def _check_scope(self, _args):
            return None

        def _ssh(self, command, timeout=300):
            self.commands.append(command)
            return "HTTP/1.1 302 Found\nLocation: https://outside.test/", "", 0

        def _validate_url(self, url):
            return url

        def _truncate(self, value):
            return value

        def _sanitize_shell_arg(self, value):
            return shlex.quote(value)

        def _stealth_flags(self):
            return ""

        _get_cookie_flag = _stealth_flags
        _get_auth_header_flags = _stealth_flags
        _get_waf_curl_flags = _stealth_flags

        def _get_http2_flag(self, _url):
            return ""

        def _tool_parent(self, args):
            return self._tool_curl_get(args)

        def _tool_recursive(self, args):
            return self._tool_recursive(args)

        def _tool_raises(self, args):
            raise RuntimeError("fake failure")

    methods = _methods("agenticscanner/agents/_tool_executor.py", "ToolExecutor", ["execute", "_curl", "_tool_curl_get", "_execute_via_registry"])
    for name, method in methods.items():
        setattr(FakeExecutor, name, method)
    return guard_tool_handlers(FakeExecutor)()


def test_dispatcher_handoff_spends_one_call_and_redirect_is_not_followed(executor):
    executor.execution_policy.max_calls = 1
    assert executor.execute("curl_get", ARGS)[0]
    assert len(executor.commands) == 1
    assert "-L" not in shlex.split(executor.commands[0])
    assert executor.execution_policy.snapshot()[-1].admitted_calls == 1
    assert not executor.execute("curl_get", ARGS)[0]


def test_direct_handler_cannot_bypass_scope_or_allowlist(executor):
    assert not executor._tool_curl_get({"url": "https://outside.test"})[0]
    assert not executor._tool_parent(ARGS)[0]
    assert executor.commands == []
    assert executor._tool_curl_get(ARGS)[0]


def test_nested_handlers_need_separate_approvals(executor):
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"parent", "curl_get"}), mode=PolicyMode.APPROVED)
    executor.execution_policy = gate
    gate.approve("parent", ARGS)
    assert not executor.execute("parent", ARGS)[0]
    assert executor.commands == []
    gate.approve("parent", ARGS)
    gate.approve("curl_get", ARGS)
    assert executor.execute("parent", ARGS)[0]
    assert gate.snapshot()[-1].admitted_calls == 3


def test_same_arguments_in_recursion_do_not_reuse_root_admission(executor):
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"recursive"}), max_calls=2)
    executor.execution_policy = gate
    result = executor.execute("recursive", ARGS)
    assert not result[0] and "call_budget_exhausted" in result[1]
    assert gate.snapshot()[-1].admitted_calls == 2


def test_context_does_not_leak_after_exception(executor):
    executor.execution_policy = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"raises"}))
    with pytest.raises(RuntimeError):
        executor._tool_raises(ARGS)
    assert io_policy_error(executor) == "unadmitted_operation"


def test_raw_ssh_and_connection_setup_block_before_touching_transport(executor):
    methods = _methods("agenticscanner/agents/_tool_executor.py", "ToolExecutor", ["_ssh", "_ensure_ssh"])
    with pytest.raises(PolicyBlockedError, match="unadmitted_operation"):
        methods["_ssh"](executor, "unexecuted command")
    assert methods["_ensure_ssh"](executor) is None


def test_direct_curl_is_denied_and_admitted_curl_checks_destination(executor):
    with pytest.raises(PolicyBlockedError):
        executor._curl(ARGS["url"])
    with admitted_operation(executor, "curl_get", ARGS):
        with pytest.raises(PolicyBlockedError):
            executor._curl("https://outside.test")
        with pytest.raises(PolicyBlockedError):
            executor._curl(ARGS["url"], extra="-L")
        with pytest.raises(PolicyBlockedError):
            executor._curl(ARGS["url"], post_pipe="| other")
    assert executor.commands == []


def test_observation_mode_cannot_post_from_a_read_handler(executor):
    executor.execution_policy.mode = PolicyMode.OBSERVE
    with admitted_operation(executor, "curl_get", ARGS):
        with pytest.raises(PolicyBlockedError):
            executor._curl(ARGS["url"], method="POST", data="a=1")
    assert executor.commands == []


def test_continuation_honors_stop_and_expiry(executor):
    now = [100.0]
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}), clock=lambda: now[0], duration_seconds=1)
    executor.execution_policy = gate
    with admitted_operation(executor, "curl_get", ARGS):
        now[0] = 101.0
        assert io_policy_error(executor) == "time_budget_exhausted"
        gate.stop()
        assert io_policy_error(executor) == "stopped"


def test_operation_cannot_be_inherited_by_a_different_thread_or_executor(executor):
    other = SimpleNamespace(execution_policy=executor.execution_policy)
    with admitted_operation(executor, "curl_get", ARGS):
        assert io_policy_error(other) == "unadmitted_operation"
        context = copy_context()
        with ThreadPoolExecutor(max_workers=1) as pool:
            assert pool.submit(context.run, io_policy_error, executor).result() == "unadmitted_operation"


def test_registry_plugins_remain_closed_under_policy_before_scan(executor):
    calls = []
    instance = SimpleNamespace(is_available=True, scan=lambda target: calls.append(target) or SimpleNamespace(success=True))
    executor._tool_registry._tool_instances["registry_tool"] = instance
    assert not executor._execute_via_registry("registry_tool", ARGS)[0]
    executor.execution_policy = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"registry_tool"}), max_calls=1)
    ok, output = executor.execute("registry_tool", ARGS)
    assert not ok and "registry_plugin_unreviewed" in output
    assert calls == []
    assert not executor._execute_via_registry("registry_tool", ARGS)[0]


@pytest.mark.parametrize("method,args,expected", [
    ("_run_exploit_proof", (SimpleNamespace(category="sqli", id="test"), "never-read.py"), ""),
    ("_run_exploit_code", (SimpleNamespace(category="sqli", id="test"), "never executed", "sqli"), (False, "", False)),
    ("_local_http_fetch", (ARGS["url"], 5), ""),
    ("_local_login", (ARGS["url"], "fixture", "fixture"), (False, "local login error: [Errno 11001] getaddrinfo failed")),
    ("_drive_stored_xss_authed", (), None),
])
def test_unguarded_generated_and_local_fallbacks_fail_closed(method, args, expected):
    methods = _methods("agenticscanner/agents/_engine_exploitation.py", "ExploitationMixin", [method])
    engine = SimpleNamespace(
        executor=SimpleNamespace(
            execution_policy=object(),
            _auth_cookies={},
            _last_authenticated=False,
        ),
        _EXPLOIT_UA="test-agent/1.0",
        _exploit_runs=0,
        _exploit_run_enabled=True,
        _placeholder_reasons=lambda code: "",
    )
    assert methods[method](engine, *args) == expected


@pytest.mark.parametrize("name,args", [("_local_http_fetch", (ARGS["url"], 5)),
                                       ("_local_login", (ARGS["url"], "fixture", "fixture"))])
def test_ambient_policy_also_blocks_policyless_local_fallback(name, args):
    from agenticscanner.infra.execution_boundary import policy_session
    method = _methods("agenticscanner/agents/_engine_exploitation.py", "ExploitationMixin", [name])[name]
    engine = SimpleNamespace(executor=SimpleNamespace(execution_policy=None))
    with policy_session(object()):
        result = method(engine, *args)
    assert result == "" or result[0] is False


def test_no_policy_preserves_direct_handler_behavior(executor):
    executor.execution_policy = None
    assert executor._tool_curl_get(ARGS)[0]
    assert "-L" in shlex.split(executor.commands[0])


def test_central_curl_enforces_request_budget_separately_from_tool_calls(executor):
    executor.execution_policy.max_requests = 1
    assert executor.execute("curl_get", ARGS)[0]
    ok, output = executor.execute("curl_get", ARGS)
    assert not ok and "request_budget_exhausted" in output
    assert len(executor.commands) == 1
    assert executor.execution_policy.snapshot()[-1].admitted_calls == 2
    assert executor.execution_policy.request_snapshot()[-1].admitted_requests == 1


def test_policy_curl_does_not_trigger_unbudgeted_http2_detection(executor):
    def unexpected_probe(_url):
        pytest.fail("HTTP/2 detection would perform another unbudgeted request")

    executor._get_http2_flag = unexpected_probe
    assert executor.execute("curl_get", ARGS)[0]
    assert len(executor.commands) == 1


def test_central_curl_uses_reviewed_profile_and_disables_ambient_configuration(executor):
    executor._stealth_flags = lambda: " -A 'fixture browser'"
    assert executor.execute("curl_get", ARGS)[0]
    argv = shlex.split(executor.commands[0])
    assert argv[:2] == ["curl", "-q"]
    for option, value in [("--noproxy", "*"), ("--proto", "=http,https"),
                          ("--max-redirs", "0"), ("--retry", "0"), ("--max-time", "30")]:
        assert argv[argv.index(option) + 1] == value
    assert "--globoff" in argv
    assert argv[argv.index("-A") + 1] == "fixture browser"
    assert executor.execution_policy.request_snapshot()[-1].admitted_requests == 1


@pytest.mark.parametrize("options", [
    {"headers": {"X-Fixture": "ok\r\nInjected: value"}},
    {"data": "@unread-private-file"},
    {"method": "POST --config unread-file"},
    {"timeout": -1},
])
def test_central_curl_rejects_unreviewed_arguments_before_request_budget_or_ssh(executor, options):
    with admitted_operation(executor, "curl_get", ARGS):
        with pytest.raises(PolicyBlockedError):
            executor._curl(ARGS["url"], **options)
    assert executor.commands == []
    assert not executor.execution_policy.request_snapshot()


def test_guarded_ssh_failure_is_not_replayed_or_logged_with_private_details(executor, caplog):
    calls = []

    def fail(*args, **kwargs):
        calls.append((args, kwargs))
        raise RuntimeError("private-credential-in-transport-error")

    method = _methods("agenticscanner/agents/_tool_executor.py", "ToolExecutor", ["_ssh"])["_ssh"]
    method.__globals__["ssh_executor"] = SimpleNamespace(execute=fail)
    executor._cb_registry = None
    executor._rate_limiter = None
    with admitted_operation(executor, "curl_get", ARGS):
        with reviewed_ssh_command(executor, "unexecuted fixture command"):
            with pytest.raises(PolicyBlockedError, match="guarded_ssh_transport_failed") as failure:
                method(executor, "unexecuted fixture command")
    assert len(calls) == 1
    assert "not retried" in caplog.text
    assert "private-credential" not in str(failure.value) + caplog.text


@pytest.mark.parametrize("direct", [False, True])
def test_real_dispatcher_and_direct_handler_prompt_once_without_double_admission(executor, direct):
    calls = []
    executor.execution_policy.mode = PolicyMode.APPROVED
    executor._operator_approval = lambda tool, args: calls.append((tool, args)) or True
    result = executor._tool_curl_get(ARGS) if direct else executor.execute("curl_get", ARGS)
    assert result[0] and len(calls) == 1 and len(executor.commands) == 1
    assert executor.execution_policy.snapshot()[-1].admitted_calls == 1


def test_nested_handler_requests_its_own_operator_approval(executor):
    calls = []
    executor.execution_policy = ExecutionPolicy(targets=("app.example.test",),
        allowed_tools=frozenset({"parent", "curl_get"}), mode=PolicyMode.APPROVED)
    executor._operator_approval = lambda tool, args: calls.append(tool) or True
    assert executor.execute("parent", ARGS)[0]
    assert calls == ["parent", "curl_get"] and len(executor.commands) == 1
    assert executor.execution_policy.snapshot()[-1].admitted_calls == 2
