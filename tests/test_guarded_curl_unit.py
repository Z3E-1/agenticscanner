"""Reviewable curl argv admission with fake local/SSH transports only."""

import ast
import asyncio
import logging
from pathlib import Path
import shlex
import re
from types import SimpleNamespace

import pytest

from agenticscanner.infra.execution_boundary import admitted_operation, make_transport_permit
from agenticscanner.infra.execution_policy import ExecutionPolicy
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.tools import base
from agenticscanner.tools.api_security_tool import APISecurityTool
from agenticscanner.tools.auth_attack_tool import AuthAttackTool


URL = "https://app.example.test/api"
ARGS = {"url": URL}


@pytest.fixture
def transport(monkeypatch):
    calls = []
    lookups = []
    remote = SimpleNamespace(is_configured=False)

    def local(cmd, **options):
        calls.append((cmd, options))
        return SimpleNamespace(stdout="403", stderr="", returncode=0)

    def local_process(cmd, **options):
        calls.append((cmd, options))
        return SimpleNamespace(returncode=0, communicate=lambda **_kwargs: ("403", ""),
                               poll=lambda: 0)

    def lookup():
        lookups.append(True)
        return remote

    monkeypatch.setattr(base, "_get_ssh_executor", lookup)
    monkeypatch.setattr(base.subprocess, "run", local)
    monkeypatch.setattr(base.subprocess, "Popen", local_process)
    return SimpleNamespace(calls=calls, lookups=lookups, remote=remote)


@pytest.fixture
def guarded(transport):
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"api_discover"}), max_requests=100)
    ex = SimpleNamespace(execution_policy=gate, _engine_ref=None)
    assert gate.admit("api_discover", ARGS).allowed
    with admitted_operation(ex, "api_discover", ARGS):
        permit = make_transport_permit(ex)
        yield SimpleNamespace(executor=ex, policy=gate, permit=permit, tool=base.BaseTool(request_guard=permit))


@pytest.mark.parametrize("argv", [
    ["curl", "-L", URL],
    ["curl", "--location-trusted", URL],
    ["curl", "--config", "private-config", URL],
    ["curl", "-d", "@private-file", URL],
    ["curl", "-H", "@private-headers", URL],
    ["curl", "-A", "fixture\r\nInjected: value", URL],
    ["curl", "-b", "private-cookies", URL],
    ["curl", "-c", "private-output", URL],
    ["curl", "-D", "private-output", URL],
    ["curl", "-o", "private-output", URL],
    ["curl", "-w", "@private-format", URL],
    ["curl", "-w", "%output{private-output}", URL],
    ["curl", "--proxy", "http://outside.test", URL],
    ["curl", "--next", URL],
    ["curl", URL, URL],
    ["curl", "-X", "GET", "-d", "body", URL],
    ["curl", "-X", "GET", "-X", "POST", URL],
    ["curl", "-H"],
    ["curl", "file:///private-file"],
    ["grpcurl", "-plaintext", "app.example.test", "list"],
])
def test_unreviewed_commands_fail_before_transport_lookup(guarded, transport, argv):
    with pytest.raises(PolicyBlockedError):
        guarded.tool._run_command(argv)
    assert not transport.calls and not transport.lookups
    assert not guarded.policy.request_snapshot()


@pytest.mark.parametrize("options", [{"cwd": "/tmp"}, {"sudo": True}, {"timeout": 0}])
def test_execution_options_cannot_escape_guarded_profile(guarded, transport, options):
    with pytest.raises(PolicyBlockedError):
        guarded.tool._run_command(["curl", URL], **options)
    assert not transport.calls and not transport.lookups


def test_scope_is_checked_on_actual_url_not_payload_or_headers(guarded, transport):
    payload = '{"callback":"https://outside.test","text":"$(id); quoted value"}'
    result = guarded.tool._run_command(["curl", "-X", "POST", "-d", payload, "-H", "Host: outside.test", URL])
    assert result.success
    argv = transport.calls[0][0]
    assert argv[1] == "-q" and "--globoff" in argv
    assert argv[argv.index("--noproxy") + 1] == "*"
    assert argv[argv.index("--max-redirs") + 1] == "0"
    assert argv[argv.index("--retry") + 1] == "0"
    assert argv[argv.index("-d") + 1] == payload
    assert guarded.policy.request_snapshot()[-1].method == "POST"


def test_outside_url_and_expired_permit_do_not_touch_transport(guarded, transport):
    with pytest.raises(PolicyBlockedError, match="out_of_scope"):
        guarded.tool._run_command(["curl", "https://outside.test/?allowed=app.example.test"])
    guarded.executor.execution_policy = None
    with pytest.raises(PolicyBlockedError, match="policy_changed"):
        guarded.tool._run_command(["curl", URL])
    assert not transport.lookups


def test_remote_shell_preserves_argv_and_redacts_command_metadata(guarded, transport, caplog):
    remote_commands = []
    transport.remote.is_configured = True
    transport.remote.execute = lambda command, **options: remote_commands.append(command) or ("200", "", 0)
    secret = "private-value-with-$(id); and 'quotes'"
    original = ["curl", "-X", "POST", "-d", secret, "-H", "Authorization: Bearer fixture", URL]
    with caplog.at_level(logging.INFO):
        result = guarded.tool._run_command(original)
    remote_argv = shlex.split(remote_commands[0])
    assert remote_argv[-len(original[1:]):] == original[1:]
    assert result.command == "[policy-guarded curl]"
    assert secret not in caplog.text
    assert "Bearer fixture" not in caplog.text


def test_guarded_remote_failure_cannot_fall_back_to_local(guarded, transport):
    transport.remote.is_configured = True
    transport.remote.execute = lambda *_args, **_options: ("", "private diagnostics", 7)
    with pytest.raises(PolicyBlockedError, match="guarded_transport_failed"):
        guarded.tool._run_command(["curl", URL])
    assert not transport.calls


@pytest.mark.parametrize("error,reason", [
    (base.subprocess.TimeoutExpired("curl", 1), "guarded_transport_timeout"),
    (FileNotFoundError("private path"), "guarded_transport_unavailable"),
])
def test_guarded_local_failures_stop_instead_of_becoming_empty_clean_responses(guarded, transport, monkeypatch, error, reason):
    def fail(*_args, **_options):
        raise error

    monkeypatch.setattr(base.subprocess, "Popen", fail)
    with pytest.raises(PolicyBlockedError, match=reason):
        guarded.tool._run_command(["curl", URL])


def test_request_budget_stops_real_api_discovery_loop(guarded, transport):
    guarded.policy.max_requests = 2
    tool = APISecurityTool(request_guard=guarded.permit)
    with pytest.raises(PolicyBlockedError, match="request_budget_exhausted"):
        tool.discover_spec(URL)
    assert len(transport.calls) == 2


def test_request_budget_stops_real_oauth_loop_before_false_accepted_result(guarded, transport):
    guarded.policy.max_requests = 1
    tool = AuthAttackTool(request_guard=guarded.permit)
    with pytest.raises(PolicyBlockedError, match="request_budget_exhausted"):
        tool.oauth_state_bypass(URL, "fixture-client", URL + "/callback")
    assert len(transport.calls) == 1


def test_transport_failure_stops_real_auth_detector(guarded, transport, monkeypatch):
    monkeypatch.setattr(base.subprocess, "Popen", lambda *_args, **_options:
                        SimpleNamespace(communicate=lambda **_kwargs: ("", "fixture failure"), returncode=7))
    tool = AuthAttackTool(request_guard=guarded.permit)
    with pytest.raises(PolicyBlockedError, match="guarded_transport_failed"):
        tool.oauth_state_bypass(URL, "fixture-client", URL + "/callback")


def test_guarded_local_process_is_killed_after_policy_stop(guarded, monkeypatch):
    killed = []
    class Process:
        returncode = None
        def poll(self):
            return self.returncode
        def kill(self):
            killed.append(True)
            self.returncode = -1
        def communicate(self, timeout=None):
            if self.returncode is not None:
                return "", ""
            guarded.policy.stop()
            raise base.subprocess.TimeoutExpired("curl", timeout)
    monkeypatch.setattr(base.subprocess, "Popen", lambda *_args, **_kwargs: Process())
    with pytest.raises(PolicyBlockedError, match="guarded_transport_cancelled:stopped"):
        guarded.tool._run_command(["curl", URL])
    assert killed == [True]


def test_guarded_availability_does_not_probe_ssh(guarded, transport):
    with pytest.raises(PolicyBlockedError, match="availability_probe"):
        _ = guarded.tool.is_available
    assert not transport.lookups


def test_async_command_keeps_explicit_permit_without_context_inheritance(guarded, transport):
    assert asyncio.run(guarded.tool._run_command_async(["curl", URL])).success
    assert len(transport.calls) == 1


def test_legacy_remote_argument_quoting_preserves_payloads_and_cwd(transport):
    commands = []
    transport.remote.is_configured = True
    transport.remote.execute = lambda command, **_options: commands.append(command) or ("ok", "", 0)
    tool = base.BaseTool()
    argv = ["curl", "-d", "literal $(id); a b", URL]
    assert tool._run_command(argv, cwd="/work with spaces").success
    tokens = shlex.split(commands[0])
    assert tokens[:3] == ["cd", "/work with spaces", "&&"]
    assert tokens[3:] == argv


def test_policy_tool_factories_do_not_reuse_expired_or_shared_permits(guarded):
    source = Path(__file__).resolve().parents[1] / "agenticscanner/agents/_tool_executor.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    names = {"_get_api_tool", "_get_auth_tool"}
    methods = [node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name in names]
    namespace = {"APISecurityTool": APISecurityTool, "AuthAttackTool": AuthAttackTool, "make_transport_permit": make_transport_permit}
    exec(compile(ast.fix_missing_locations(ast.Module(body=methods, type_ignores=[])), str(source), "exec"), namespace)
    ex = guarded.executor
    ex._api_tool = object()
    ex._auth_tool = object()
    for name in names:
        first = namespace[name](ex)
        second = namespace[name](ex)
        assert first is not second
        assert first.request_guard is not second.request_guard
        assert first.request_guard.check(URL) is None


@pytest.mark.parametrize("error", [PolicyBlockedError("request_budget_exhausted"), RuntimeError("private-handler-detail")])
@pytest.mark.parametrize("remove_policy", [False, True])
def test_dispatcher_returns_failure_without_logging_sensitive_arguments(guarded, caplog, error, remove_policy):
    source = Path(__file__).resolve().parents[1] / "agenticscanner/agents/_tool_executor.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    execute = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "execute")
    namespace = {"logger": logging.getLogger(__name__), "re": re, "admitted_operation": admitted_operation, "PolicyBlockedError": PolicyBlockedError}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[execute], type_ignores=[])), str(source), "exec"), namespace)
    ex = guarded.executor
    ex._normalize_args = lambda _name, args: dict(args)
    ex._check_scope = lambda _args: None
    ex._URL_UNSAFE_METACHARS = re.compile(r"[;|]")
    ex._SHELL_METACHARS = re.compile(r"[;|]")
    ex._HEAVY_AUTH_TOOLS = set()
    ex._auth_cookies = {}

    def fail(_args):
        if remove_policy:
            ex.execution_policy = None
        raise error

    ex._tool_api_discover = fail
    with caplog.at_level(logging.INFO):
        ok, output = namespace["execute"](ex, "api_discover", {**ARGS, "password": "private-password-value"})
    assert not ok
    assert "private-password-value" not in caplog.text
    assert "private-handler-detail" not in caplog.text + output
    if isinstance(error, PolicyBlockedError):
        assert "request_budget_exhausted" in output


def test_guarded_ssh_exception_is_sanitized_and_does_not_fall_back(guarded, transport):
    transport.remote.is_configured = True

    def fail(*_args, **_options):
        raise RuntimeError("private SSH details")

    transport.remote.execute = fail
    with pytest.raises(PolicyBlockedError, match="guarded_transport_failed") as failure:
        guarded.tool._run_command(["curl", URL])
    assert "private SSH details" not in str(failure.value)
    assert not transport.calls
