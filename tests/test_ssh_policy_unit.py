"""Global SSH boundaries using real driver source and fake Paramiko clients only."""

import ast
import asyncio
import builtins
from contextlib import contextmanager
from contextvars import copy_context
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import logging
from pathlib import Path
import queue
import threading
import time
from types import SimpleNamespace
from typing import Optional

import pytest

from agenticscanner.infra.execution_boundary import admitted_operation, guard_engine_scope, guard_registry_call, make_transport_permit, policy_session, reviewed_ssh_command, reviewed_ssh_error
from agenticscanner.infra.execution_policy import ExecutionPolicy
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.infra.ssh_policy import ssh_command_access, ssh_policy_active, ssh_policy_error, reject_unreviewed_ssh_operation
from agenticscanner.tools import base
from agenticscanner.tools.base import BaseTool
from agenticscanner.infra.execution_boundary import io_policy_error


ROOT = Path(__file__).resolve().parents[1]
ARGS = {"url": "https://app.example.test"}
COMMAND = "curl 'https://app.example.test'"


@pytest.fixture
def driver():
    clients = []

    class SSHError(Exception):
        pass

    class Client:
        def __init__(self):
            self.connected = False
            self.commands = []
            clients.append(self)

        def set_missing_host_key_policy(self, _policy):
            pass

        def connect(self, **_kwargs):
            self.connected = True

        def get_transport(self):
            return SimpleNamespace(is_active=lambda: self.connected, send_ignore=lambda: None)

        def exec_command(self, command, **_kwargs):
            self.commands.append(command)
            chunks = [b"fixture output"]
            channel = SimpleNamespace(status_event=SimpleNamespace(wait=lambda **_options: True), recv_exit_status=lambda: 0,
                                      recv_ready=lambda: bool(chunks), recv=lambda _size: chunks.pop(0),
                                      recv_stderr_ready=lambda: False, recv_stderr=lambda _size: b"", close=lambda: None)
            return None, SimpleNamespace(channel=channel, read=lambda: b"fixture output"), SimpleNamespace(read=lambda: b"")

        def close(self):
            self.connected = False

        def open_sftp(self):
            pytest.fail("SFTP must not be reached under policy")

    source = ROOT / "agenticscanner/tools/ssh_executor.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]
    namespace = {
        "__name__": __name__, "logging": logging, "time": time, "threading": threading,
        "queue": queue, "Optional": Optional, "dataclass": dataclass, "contextmanager": contextmanager,
        "paramiko": SimpleNamespace(SSHClient=Client, AutoAddPolicy=lambda: object(), SSHException=SSHError, AuthenticationException=type("AuthenticationError", (Exception,), {})),
        "logger": logging.getLogger(__name__), "ssh_policy_active": ssh_policy_active,
        "ssh_policy_error": ssh_policy_error, "reject_unreviewed_ssh_operation": reject_unreviewed_ssh_operation,
    }
    exec(compile(ast.fix_missing_locations(ast.Module(body=classes, type_ignores=[])), str(source), "exec"), namespace)
    config = namespace["SSHConfig"](host="runner.invalid", username="fixture", password="fixture-secret", enabled=True)
    executor = namespace["SSHExecutor"](config)
    executor._start_keepalive = lambda: None  # Avoid background threads in legacy-path tests.
    return SimpleNamespace(executor=executor, classes=namespace, clients=clients, config=config, error=SSHError)


@pytest.fixture
def operation():
    policy = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}))
    executor = SimpleNamespace(execution_policy=policy, _engine_ref=None)
    assert policy.admit("curl_get", ARGS).allowed
    with policy_session(policy), admitted_operation(executor, "curl_get", ARGS):
        yield SimpleNamespace(policy=policy, executor=executor, permit=make_transport_permit(executor))


def test_raw_global_execute_connect_and_heartbeat_are_denied_without_ticket(driver, operation):
    result = driver.executor.execute(COMMAND)
    assert result[2] != 0 and "ssh_command_not_admitted" in result[1]
    assert not driver.executor.connect()
    assert not driver.executor.is_connected
    assert driver.clients == []


def test_exact_ticket_is_single_use_and_binds_command_timeout_and_sudo(driver, operation):
    with ssh_command_access(operation.permit, COMMAND, timeout=5):
        assert "ssh_command_mismatch" in driver.executor.execute("different", timeout=5)[1]
        assert "ssh_command_mismatch" in driver.executor.execute(COMMAND, timeout=6)[1]
        assert "ssh_command_mismatch" in driver.executor.execute(COMMAND, timeout=5, sudo=True)[1]
        assert driver.executor.execute(COMMAND, timeout=5)[2] == 0
        assert "ssh_command_replayed" in driver.executor.execute(COMMAND, timeout=5)[1]
    assert len(driver.clients) == 1
    assert driver.clients[0].commands == [COMMAND]


def test_ticket_cannot_cross_threads_or_survive_its_scope(driver, operation):
    with ssh_command_access(operation.permit, COMMAND):
        copied = copy_context()
        stale = copy_context()
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(copied.run, driver.executor.execute, COMMAND).result()
        assert result[2] != 0
    assert stale.run(driver.executor.execute, COMMAND)[2] != 0
    assert not driver.clients


def test_ticket_cannot_be_borrowed_by_another_policy_session(driver, operation):
    other = ExecutionPolicy(targets=("other.example.test",), allowed_tools=frozenset({"curl_get"}))
    with ssh_command_access(operation.permit, COMMAND):
        with policy_session(other):
            assert "ssh_policy_mismatch" in driver.executor.execute(COMMAND)[1]
        assert driver.executor.execute(COMMAND)[2] == 0


def test_ticket_is_revoked_by_policy_replacement_or_stop(driver, operation):
    with ssh_command_access(operation.permit, COMMAND):
        operation.executor.execution_policy = None
        assert "policy_changed" in driver.executor.execute(COMMAND)[1]
        operation.executor.execution_policy = operation.policy
        operation.policy.stop()
        assert "stopped" in driver.executor.execute(COMMAND)[1]
    assert not driver.clients


@pytest.mark.parametrize("method,args", [
    ("upload_file", ("local", "remote")), ("download_file", ("remote", "local")),
    ("get_pool", ()), ("execute_parallel", ([COMMAND],)),
    ("check_tool", ("curl",)), ("get_remote_tools", ()), ("test_connection", ()),
])
def test_file_pool_and_discovery_apis_fail_before_transport(driver, operation, method, args):
    with pytest.raises(PolicyBlockedError, match="ssh_operation_unreviewed"):
        getattr(driver.executor, method)(*args)
    assert not driver.clients


def test_configure_and_pool_objects_are_not_escape_hatches(driver, operation):
    with pytest.raises(PolicyBlockedError):
        driver.executor.configure(driver.config)
    pool = driver.classes["SSHPool"](driver.config)
    for callback in (pool.initialize, lambda: pool.execute_parallel([COMMAND])):
        with pytest.raises(PolicyBlockedError):
            callback()
    with pytest.raises(PolicyBlockedError):
        with pool.get_connection():
            pytest.fail("A pool connection must not be yielded")
    assert not driver.clients


def test_low_level_connection_requires_its_own_exact_ticket(driver, operation):
    connection = driver.classes["SSHConnection"](driver.config)
    assert not connection.connect()
    assert connection.execute(COMMAND)[2] != 0
    with ssh_command_access(operation.permit, COMMAND):
        assert connection.execute(COMMAND)[2] == 0
        assert connection.execute(COMMAND)[2] != 0
    assert driver.clients[0].commands == [COMMAND]


def test_deadline_is_rechecked_after_waiting_for_command_lock(driver):
    now = [1.0]
    policy = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}), clock=lambda: now[0], duration_seconds=1)
    executor = SimpleNamespace(execution_policy=policy, _engine_ref=None)

    @contextmanager
    def delayed_lock():
        now[0] = 2.0
        yield

    driver.executor._exec_lock = delayed_lock()
    with admitted_operation(executor, "curl_get", ARGS):
        with ssh_command_access(make_transport_permit(executor), COMMAND):
            assert "time_budget_exhausted" in driver.executor.execute(COMMAND)[1]
    assert len(driver.clients) == 1 and driver.clients[0].commands == []


def test_policy_connection_failure_does_not_disable_shared_legacy_driver(driver, operation):
    factory = driver.classes["paramiko"].SSHClient

    def failed_client():
        client = factory()

        def fail(**_kwargs):
            raise RuntimeError("timeout fixture private details")

        client.connect = fail
        return client

    driver.classes["paramiko"].SSHClient = failed_client
    for _ in range(3):
        with ssh_command_access(operation.permit, COMMAND):
            assert driver.executor.execute(COMMAND)[2] != 0
    assert not getattr(driver.executor, "_disabled", False)


def test_guarded_ssh_logging_omits_command_body(driver, operation, caplog):
    secret_command = "literal-private-command-value"
    with caplog.at_level(logging.INFO), ssh_command_access(operation.permit, secret_command):
        assert driver.executor.execute(secret_command)[2] == 0
    assert secret_command not in caplog.text


def test_guarded_and_legacy_tasks_do_not_share_policy_flags(driver):
    policy = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}))

    async def run():
        entered = asyncio.Event()
        done = asyncio.Event()

        async def guarded():
            with policy_session(policy):
                entered.set()
                await done.wait()
                return driver.executor.execute("guarded raw command")[2]

        async def legacy():
            await entered.wait()
            result = driver.executor.execute("legacy fixture command")[2]
            done.set()
            return result

        return await asyncio.gather(guarded(), legacy())

    assert asyncio.run(run()) == [-1, 0]
    assert driver.clients[0].commands == ["legacy fixture command"]
    assert not ssh_policy_active()


def test_engine_scope_decorator_covers_positional_constructor_and_resets_on_exit(driver):
    class Engine:
        @guard_engine_scope
        def __init__(self, execution_policy=None):
            self.executor = SimpleNamespace(execution_policy=execution_policy)
            self.constructor_guarded = ssh_policy_active()

        @guard_engine_scope
        async def run(self):
            await asyncio.sleep(0)
            return driver.executor.execute(COMMAND)

    policy = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}))
    assert Engine(policy).constructor_guarded
    assert asyncio.run(Engine(policy).run())[2] == -1
    assert not ssh_policy_active()
    assert not Engine().constructor_guarded
    assert asyncio.run(Engine().run())[2] == 0


def test_unguarded_base_tool_cannot_escape_via_async_worker(operation):
    tool = BaseTool()
    with pytest.raises(PolicyBlockedError, match="unguarded_command_profile"):
        tool._run_command(["curl", ARGS["url"]])
    with pytest.raises(PolicyBlockedError, match="unguarded_command_profile"):
        asyncio.run(tool._run_command_async(["curl", ARGS["url"]]))


@pytest.mark.parametrize("explicit_policy", [False, True])
def test_registry_constructor_branch_is_skipped_under_policy(operation, explicit_policy):
    source = ROOT / "agenticscanner/agents/_tool_executor.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    init = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "__init__")
    branches = [node for node in init.body if any(isinstance(child, ast.ImportFrom) and child.module == "agenticscanner.tools.registry" for child in ast.walk(node))]
    assert len(branches) == 1
    # Any import would attempt unreviewed registry discovery; execute the real branch.
    imports = []

    def blocked_import(*args, **_kwargs):
        imports.append(args[0])
        raise RuntimeError("unreviewed import")

    namespace = {"self": SimpleNamespace(_tool_registry=None), "execution_policy": operation.policy if explicit_policy else None,
                 "ssh_policy_active": ssh_policy_active, "logger": logging.getLogger(__name__),
                 "__builtins__": {**vars(builtins), "__import__": blocked_import}}
    exec(compile(ast.fix_missing_locations(ast.Module(body=branches, type_ignores=[])), str(source), "exec"), namespace)
    assert namespace["self"]._tool_registry is None
    assert imports == []


def test_validated_base_curl_passes_exact_ticket_to_real_ssh_driver(driver, operation, monkeypatch):
    monkeypatch.setattr(base, "_get_ssh_executor", lambda: driver.executor)
    tool = BaseTool(request_guard=operation.permit)
    result = tool._run_command(["curl", ARGS["url"]], timeout=5)
    assert result.success and result.remote
    assert len(driver.clients[0].commands) == 1
    assert driver.clients[0].commands[0].startswith("curl -q ")
    assert operation.policy.request_snapshot()[-1].admitted_requests == 1


def test_async_base_adapter_issues_a_new_ticket_in_worker_thread(driver, operation, monkeypatch):
    monkeypatch.setattr(base, "_get_ssh_executor", lambda: driver.executor)
    tool = BaseTool(request_guard=operation.permit)
    result = asyncio.run(tool._run_command_async(["curl", ARGS["url"]], timeout=5))
    assert result.success and result.remote
    assert len(driver.clients) == 1 and len(driver.clients[0].commands) == 1


def test_native_executor_ssh_adapter_passes_ticket_to_real_driver(driver, operation):
    source = ROOT / "agenticscanner/agents/_tool_executor.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "_ssh")
    namespace = {"logger": logging.getLogger(__name__), "ssh_executor": driver.executor,
                 "io_policy_error": io_policy_error, "ssh_command_access": ssh_command_access,
                 "make_transport_permit": make_transport_permit, "reviewed_ssh_error": reviewed_ssh_error,
                 "PolicyBlockedError": PolicyBlockedError}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), str(source), "exec"), namespace)
    ex = operation.executor
    ex._cb_registry = None
    ex._rate_limiter = None
    with pytest.raises(PolicyBlockedError, match="ssh_command_profile_unreviewed"):
        namespace["_ssh"](ex, COMMAND, timeout=5)
    with reviewed_ssh_command(ex, COMMAND):
        with pytest.raises(PolicyBlockedError, match="ssh_command_profile_unreviewed"):
            namespace["_ssh"](ex, "different", timeout=5)
        assert namespace["_ssh"](ex, COMMAND, timeout=5)[2] == 0
    assert driver.clients[0].commands == [COMMAND]


def test_guarded_active_ssh_channel_closes_on_operator_stop(driver, operation):
    channels = []

    def execute(_command, **_kwargs):
        channel = SimpleNamespace(closed=False)
        def wait(**_options):
            operation.policy.stop()
            return False
        channel.status_event = SimpleNamespace(wait=wait)
        channel.close = lambda: setattr(channel, "closed", True)
        channels.append(channel)
        return None, SimpleNamespace(channel=channel), SimpleNamespace()

    assert driver.executor.connect() is False
    with ssh_command_access(operation.permit, COMMAND):
        assert driver.executor.connect()
        driver.clients[0].exec_command = execute
        result = driver.executor.execute(COMMAND, timeout=300)
    assert result[2] == -125 and "stopped" in result[1]
    assert len(channels) == 1 and channels[0].closed


def test_guarded_ssh_timeout_closes_channel_without_partial_success(driver, operation):
    channels = []
    def execute(_command, **_kwargs):
        channel = SimpleNamespace(closed=False)
        channel.status_event = SimpleNamespace(wait=lambda **_options: False)
        channel.close = lambda: setattr(channel, "closed", True)
        channels.append(channel)
        return None, SimpleNamespace(channel=channel), SimpleNamespace()
    times = iter([0.0, 301.0])
    driver.classes["time"] = SimpleNamespace(monotonic=lambda: next(times))
    with ssh_command_access(operation.permit, COMMAND):
        assert driver.executor.connect()
        driver.clients[0].exec_command = execute
        result = driver.executor.execute(COMMAND)
    assert result == ("", "Guarded SSH transport timed out", -124)
    assert channels[0].closed


def test_ambient_scope_suppresses_engine_raw_startup_probe(operation):
    source = ROOT / "agenticscanner/agents/_engine.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "AgenticPentestEngine")
    run = next(node for node in cls.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "run")
    probes = [node for node in ast.walk(run) if isinstance(node, ast.If) and any(
        isinstance(child, ast.Import) and any(alias.name == "socket" for alias in child.names) for child in ast.walk(node)
    )]
    assert len(probes) == 1
    imports = []

    def blocked_import(*args, **_kwargs):
        imports.append(args[0])
        raise RuntimeError("unreviewed import")

    namespace = {"ssh_policy_active": ssh_policy_active,
                 "_kcfg": SimpleNamespace(ssh=SimpleNamespace(enabled=True, host="runner.invalid", port=22)),
                 "self": SimpleNamespace(executor=SimpleNamespace(execution_policy=None)),
                 "logger": logging.getLogger(__name__),
                 "__builtins__": {**vars(builtins), "__import__": blocked_import}}
    exec(compile(ast.fix_missing_locations(ast.Module(body=probes, type_ignores=[])), str(source), "exec"), namespace)
    assert imports == []


@pytest.mark.parametrize("explicit_policy", [False, True])
def test_registry_does_not_even_inspect_plugin_metadata(operation, explicit_policy):
    source = ROOT / "agenticscanner/agents/_tool_executor.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "_execute_via_registry")
    namespace = {"Optional": Optional, "guard_registry_call": guard_registry_call,
                 "PolicyBlockedError": PolicyBlockedError, "ssh_policy_active": ssh_policy_active}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), str(source), "exec"), namespace)

    class Executor:
        execution_policy = operation.policy if explicit_policy else None
        _engine_ref = None

        def _normalize_args(self, _name, args):
            return dict(args)

        def _check_scope(self, _args):
            return None

        @property
        def _tool_registry(self):
            pytest.fail("Unreviewed plugin metadata must not be inspected")

    if explicit_policy:
        ok, output = namespace["_execute_via_registry"](Executor(), "curl_get", ARGS)
        assert not ok and "registry_plugin_unreviewed" in output
    else:
        ok, output = namespace["_execute_via_registry"](Executor(), "curl_get", ARGS)
        assert not ok and "policy_required" in output


def test_no_background_keepalive_is_started_for_guarded_ticket(driver, operation):
    # Call the real class method, bypassing the fixture's no-thread override.
    with ssh_command_access(operation.permit, COMMAND):
        driver.classes["SSHExecutor"]._start_keepalive(driver.executor)
    assert driver.executor._keepalive_thread is None


def test_guarded_output_never_uses_buffered_read_after_exit_status(driver, operation):
    driver.executor._client = driver.classes["paramiko"].SSHClient()
    driver.executor._client.connected = True
    driver.executor._connected = True
    closed = []
    chunks = [b"fixture output"]
    channel = SimpleNamespace(status_event=SimpleNamespace(wait=lambda **_: True), recv_exit_status=lambda: 0,
                              recv_ready=lambda: bool(chunks), recv=lambda _: chunks.pop(0),
                              recv_stderr_ready=lambda: False, recv_stderr=lambda _: b"", close=lambda: closed.append(True))
    def forbidden_read():
        pytest.fail("buffered read could hang after exit status")
    driver.executor._client.exec_command = lambda *_, **__: (None, SimpleNamespace(channel=channel, read=forbidden_read),
                                                            SimpleNamespace(read=forbidden_read))
    with ssh_command_access(operation.permit, COMMAND):
        out, err, code = driver.executor.execute(COMMAND)
    assert code == 0 and out == "fixture output" and closed == [True]


def test_existing_shared_connection_is_not_heartbeated_without_ticket(driver, operation):
    touched = []

    def transport():
        touched.append("transport lookup")
        return SimpleNamespace(is_active=lambda: True, send_ignore=lambda: touched.append("heartbeat"))

    driver.executor._client = SimpleNamespace(get_transport=transport, close=lambda: None)
    assert not driver.executor.is_connected
    assert touched == []
