"""Policy checkpoints and constructor preflight; only temporary local files are used."""

import copy
import ast
import asyncio
import json
import logging
from datetime import datetime
from pathlib import Path
import sys
import time
import re
import subprocess
import threading
import sqlite3
from urllib.parse import urlparse
from types import SimpleNamespace

import pytest

from agenticscanner.infra.execution_boundary import _SESSION, guard_engine_scope
from agenticscanner.infra.execution_policy import ExecutionPolicy, PolicyMode
from agenticscanner.intel import memory
from agenticscanner.intel.memory import ScanSession, SessionManager
from agenticscanner.infra.session_policy import close_engine_session, release_engine_session, restore_engine_session
from agenticscanner.infra.scope import ScopeManager


URL = "https://app.example.test/start"
ARGS = {"url": URL}


def policy(**kwargs):
    config = dict(targets=("app.example.test",), excludes=("https://app.example.test/private",),
                  allowed_tools=frozenset({"curl_get"}), max_calls=3, max_requests=3,
                  duration_seconds=100)
    config.update(kwargs)
    return ExecutionPolicy(**config)


def checkpoint():
    gate = policy(clock=lambda: 10)
    assert gate.admit("curl_get", ARGS).allowed
    assert gate.admit_request(URL, "GET").allowed
    return gate.export_state(wall_clock=lambda: 1000)


def test_checkpoint_preserves_scope_usage_and_counts_offline_time():
    state = checkpoint()
    now = [50.0]
    gate = ExecutionPolicy.from_state(state, clock=lambda: now[0], wall_clock=lambda: 1010)
    assert gate.targets == ("app.example.test",)
    assert gate.excludes == ("https://app.example.test/private",)
    assert gate.admit("curl_get", ARGS).admitted_calls == 2
    assert gate.admit_request(URL, "GET").admitted_requests == 2
    assert gate.admit("curl_get", ARGS).allowed
    assert gate.admit_request(URL, "GET").allowed
    assert gate.admit("curl_get", ARGS).reason == "call_budget_exhausted"
    assert gate.admit_request(URL, "GET").reason == "request_budget_exhausted"
    now[0] += 90
    assert gate.continuation_error() == "time_budget_exhausted"


def test_approval_arguments_and_audit_are_not_saved_or_replayed():
    gate = policy(mode=PolicyMode.APPROVED, clock=lambda: 10)
    private_args = {**ARGS, "password": "fixture-private-password"}
    gate.approve("curl_get", private_args)
    state = gate.export_state(wall_clock=lambda: 1000)
    assert "fixture-private-password" not in json.dumps(state)
    assert "approvals" not in state and "decisions" not in state
    restored = ExecutionPolicy.from_state(state, clock=lambda: 10, wall_clock=lambda: 1000)
    assert restored.admit("curl_get", private_args).reason == "operator_approval_required"


def test_stopped_policy_stays_stopped_after_restore():
    gate = policy()
    gate.stop()
    state = gate.export_state(wall_clock=lambda: 1000)
    restored = ExecutionPolicy.from_state(state, wall_clock=lambda: 1000)
    assert restored.continuation_error() == "stopped"


@pytest.mark.parametrize("field,value", [
    ("schema_version", 2), ("schema_version", True), ("calls", -1), ("calls", True),
    ("calls", 4), ("requests", 4), ("requests", "0"), ("elapsed_seconds", -1),
    ("elapsed_seconds", float("nan")), ("saved_at", float("inf")),
    ("stopped", "false"), ("mode", "unknown"), ("targets", "app.example.test"),
    ("allowed_tools", "curl_get"), ("duration_seconds", True),
])
def test_invalid_checkpoint_is_rejected(field, value):
    state = checkpoint()
    state[field] = value
    with pytest.raises(ValueError):
        ExecutionPolicy.from_state(state, wall_clock=lambda: 1000)


def test_checkpoint_rejects_missing_extra_keys_and_backwards_wall_clock():
    for state in [{k: v for k, v in checkpoint().items() if k != "calls"},
                  {**checkpoint(), "approvals": []}]:
        with pytest.raises(ValueError):
            ExecutionPolicy.from_state(state, wall_clock=lambda: 1000)
    with pytest.raises(ValueError):
        ExecutionPolicy.from_state(checkpoint(), wall_clock=lambda: 999)


@pytest.fixture
def sessions(tmp_path, monkeypatch):
    monkeypatch.setattr(memory, "SESSIONS_DIR", tmp_path)
    return SessionManager()


def save(sessions, session_id="wanted", target=URL, **options):
    state = policy().export_state()
    session = ScanSession(session_id=session_id, target=target, execution_policy=state,
                          policy_required=True, **options)
    sessions.save(session)
    return session


def constructor():
    class Engine:
        @restore_engine_session
        @guard_engine_scope
        def __init__(self, target, session_id=None, resume=False, execution_policy=None,
                     max_iterations=50, output_dir="reports"):
            assert _SESSION.get() is execution_policy
            self.target = target
            self.session_id = session_id
            self.executor = SimpleNamespace(execution_policy=execution_policy)
    return Engine


def test_resume_restores_exact_requested_session_before_constructor(sessions):
    saved = save(sessions)
    save(sessions, session_id="zzz-other", iteration=99)
    engine = constructor()(URL, session_id="wanted", resume=True)
    assert engine._resume_session.session_id == saved.session_id
    assert engine.session_id == "wanted" and engine._resume_session.iteration == 0
    assert engine.executor.execution_policy.targets == ("app.example.test",)
    assert _SESSION.get() is None


@pytest.mark.parametrize("options", [
    {"target": "https://outside.test/"}, {"status": "completed"},
    {"execution_policy": {}}, {"execution_policy": None},
    {"policy_required": "false"},
])
def test_bad_resume_never_enters_constructor(sessions, options):
    session = save(sessions)
    for key, value in options.items():
        setattr(session, key, value)
    sessions.save(session)
    with pytest.raises(ValueError):
        constructor()(URL, session_id="wanted", resume=True)


def test_resume_cannot_replace_saved_policy_to_reset_budgets(sessions):
    save(sessions)
    with pytest.raises(ValueError):
        constructor()(URL, session_id="wanted", resume=True, execution_policy=policy())


@pytest.mark.parametrize("change", ["stopped", "expired"])
def test_stopped_or_expired_checkpoint_rejects_resume_before_constructor(sessions, change):
    session = save(sessions)
    if change == "stopped":
        session.execution_policy["stopped"] = True
    else:
        session.execution_policy["elapsed_seconds"] = 101
    sessions.save(session)
    with pytest.raises(ValueError):
        constructor()(URL, session_id="wanted", resume=True)


def test_latest_selection_requires_exact_target_and_resumable_status(sessions):
    save(sessions, session_id="aaa-correct")
    save(sessions, session_id="zzz-wrong", target=URL + ".evil", iteration=90)
    save(sessions, session_id="zzz-completed", status="completed")
    engine = constructor()(URL, resume=True)
    assert engine.session_id == "aaa-correct"


def test_legacy_session_remains_legacy_and_new_constructor_is_unchanged(sessions):
    sessions.save(ScanSession(session_id="old", target=URL))
    engine = constructor()(URL, session_id="old", resume=True)
    assert engine.executor.execution_policy is None
    fresh = constructor()(URL, execution_policy=policy())
    assert fresh.executor.execution_policy is not None


def test_missing_or_corrupt_requested_session_fails_before_constructor(sessions):
    with pytest.raises(ValueError):
        constructor()(URL, session_id="absent", resume=True)
    sessions._session_path("bad").write_text('{"broken":', encoding="utf-8")
    with pytest.raises(ValueError):
        constructor()(URL, session_id="bad", resume=True)


def test_atomic_save_failure_preserves_previous_policy(sessions, monkeypatch):
    session = save(sessions)
    path = sessions._session_path(session.session_id)
    previous = path.read_bytes()
    session.iteration = 99

    def fail(*_args):
        raise OSError("fixture replace failure")

    monkeypatch.setattr(memory.os, "replace", fail)
    with pytest.raises(OSError):
        sessions.save(session)
    assert path.read_bytes() == previous
    assert list(sessions.sessions_dir.glob("*.tmp")) == []


@pytest.mark.parametrize("session_id", ["../outside", "..\\outside", "", "x/y", "x\\y", "x:stream", "x\0y"])
def test_session_paths_cannot_escape_storage(sessions, session_id):
    with pytest.raises(ValueError):
        sessions.save(ScanSession(session_id=session_id))


def engine_method(name):
    path = Path(__file__).resolve().parents[1] / "agenticscanner/agents/_engine.py"
    cls = next(n for n in ast.parse(path.read_text(encoding="utf-8")).body
               if isinstance(n, ast.ClassDef) and n.name == "AgenticPentestEngine")
    method = copy.deepcopy(next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == name))
    method.decorator_list = []
    namespace = dict(datetime=datetime, time=time, logger=logging.getLogger(__name__))
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), str(path), "exec"), namespace)
    return namespace[name]


def test_real_engine_checkpoint_records_usage_and_pinned_restore_does_not_reload(sessions):
    gate = policy()
    gate.admit("curl_get", ARGS)
    gate.admit_request(URL, "GET")
    kb = SimpleNamespace(technologies=[], open_ports=[], services={}, urls_discovered=[],
                         parameters_found=[], forms_found=[], findings=[], actions_taken=[],
                         failed_actions=[], notes=[], _action_hashes=set())
    engine = SimpleNamespace(_session_mgr=sessions, session_id="real", target=URL,
                             iteration=7, max_iterations=20, start_time=None, kb=kb,
                             executor=SimpleNamespace(execution_policy=gate), _waf=None, _token_mgr=None)
    engine_method("_save_session")(engine)
    saved = sessions.load("real")
    assert saved.policy_required and saved.execution_policy["calls"] == 1
    assert saved.execution_policy["requests"] == 1
    # Later edits to the file must not substitute a different KB after policy preflight.
    saved.iteration = 11
    engine._resume_session = saved
    engine.iteration = 0
    engine._session_mgr = SimpleNamespace(load=lambda *_: pytest.fail("must use pinned snapshot"),
                                           list_sessions=lambda **_: pytest.fail("must not reselect"))
    engine_method("_try_resume")(engine)
    assert engine.iteration == 11 and engine.session_id == "real"


@pytest.mark.parametrize("guarded", [False, True])
def test_real_cli_resume_does_not_connect_before_policy_preflight(sessions, monkeypatch, guarded):
    if guarded:
        save(sessions)
    else:
        sessions.save(ScanSession(session_id="wanted", target=URL))
    calls = []
    Engine = constructor()

    async def run(engine):
        calls.append(engine.executor.execution_policy)
        return {"findings": []}

    Engine.run = run
    monkeypatch.setitem(sys.modules, "agenticscanner.agents.agentic_pentest",
                        SimpleNamespace(AgenticPentestEngine=Engine))
    path = Path(__file__).resolve().parents[1] / "agenticscanner/cli.py"
    method = next(n for n in ast.parse(path.read_text(encoding="utf-8")).body
                  if isinstance(n, ast.FunctionDef) and n.name == "resume")
    method.decorator_list = []
    method.args.defaults = []

    class Exit(Exception):
        pass

    namespace = dict(setup_logging=lambda *_: None, console=SimpleNamespace(print=lambda *_: None),
                     BANNER="", typer=SimpleNamespace(Exit=Exit), asyncio=asyncio,
                     _ensure_ssh=lambda: pytest.fail("CLI must not connect before restored constructor"),
                     _attach_cli_approval=lambda _engine: None, track_cli_resource=lambda _close: None,
                     _check_policy_result=lambda _result: None, _require_resume_policy=lambda *_: None)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), str(path), "exec"), namespace)
    namespace["resume"]("wanted", 3, "unused", False, not guarded)
    assert len(calls) == 1
    assert (calls[0] is not None) is guarded


def test_final_engine_session_save_also_includes_policy_checkpoint():
    path = Path(__file__).resolve().parents[1] / "agenticscanner/agents/_engine.py"
    cls = next(n for n in ast.parse(path.read_text(encoding="utf-8")).body
               if isinstance(n, ast.ClassDef) and n.name == "AgenticPentestEngine")
    report = next(n for n in cls.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "_generate_report")
    call = next(n for n in ast.walk(report) if isinstance(n, ast.Call)
                and isinstance(n.func, ast.Name) and n.func.id == "ScanSession")
    gate = policy()
    gate.admit("curl_get", ARGS)
    engine = SimpleNamespace(executor=SimpleNamespace(execution_policy=gate))
    # Execute the real final-save expressions without invoking reporting integrations.
    values = {kw.arg: eval(compile(ast.Expression(kw.value), str(path), "eval"), {"self": engine})
              for kw in call.keywords if kw.arg in {"execution_policy", "policy_required"}}
    assert values["policy_required"] is True
    assert values["execution_policy"]["calls"] == 1


def test_engine_scope_uses_saved_policy_rules_without_host_broadening():
    path = Path(__file__).resolve().parents[1] / "agenticscanner/agents/_engine.py"
    cls = next(n for n in ast.parse(path.read_text(encoding="utf-8")).body
               if isinstance(n, ast.ClassDef) and n.name == "AgenticPentestEngine")
    init = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "__init__")
    scope_setup = next(n for n in init.body if isinstance(n, ast.Try) and any(
        isinstance(child, ast.ImportFrom) and child.module == "agenticscanner.infra.scope"
        for child in ast.walk(n)))
    gate = policy(targets=("https://app.example.test/app", "api.example.test"),
                  excludes=("https://app.example.test/app/logout",))
    engine = SimpleNamespace()
    namespace = dict(self=engine, target="https://app.example.test/app", execution_policy=gate,
                     urlparse=urlparse)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[scope_setup], type_ignores=[])), str(path), "exec"), namespace)
    assert isinstance(engine._scope, ScopeManager)
    assert engine._scope.is_in_scope("https://app.example.test/app/item")
    assert engine._scope.is_in_scope("https://api.example.test/item")
    assert not engine._scope.is_in_scope("https://app.example.test/admin")
    assert not engine._scope.is_in_scope("https://app.example.test/app/logout")


def test_default_engine_session_identifier_can_be_saved_for_target_with_port(sessions):
    path = Path(__file__).resolve().parents[1] / "agenticscanner/agents/_engine.py"
    cls = next(n for n in ast.parse(path.read_text(encoding="utf-8")).body
               if isinstance(n, ast.ClassDef) and n.name == "AgenticPentestEngine")
    init = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "__init__")
    assignment = next(n for n in init.body if isinstance(n, ast.Assign) and any(
        isinstance(t, ast.Attribute) and t.attr == "session_id" for t in n.targets))
    engine = SimpleNamespace()
    namespace = dict(self=engine, target="https://app.example.test:8443/app?item=1", session_id=None,
                     datetime=datetime, re=re)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[assignment], type_ignores=[])), str(path), "exec"), namespace)
    sessions.save(ScanSession(session_id=engine.session_id, target=URL))
    assert sessions.load(engine.session_id).target == URL


def test_usage_survives_abrupt_process_exit_without_later_checkpoint(sessions):
    script = """
import os, sys
from pathlib import Path
from agenticscanner.intel import memory
from agenticscanner.infra.execution_policy import ExecutionPolicy
from agenticscanner.infra.session_policy import restore_engine_session
memory.SESSIONS_DIR = Path(sys.argv[1])
class Engine:
    @restore_engine_session
    def __init__(self, target, session_id=None, resume=False, execution_policy=None):
        self.policy = execution_policy
p = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}),
                    max_calls=3, max_requests=3, duration_seconds=300)
e = Engine("https://app.example.test/start", session_id="crash", execution_policy=p)
assert p.admit("curl_get", {"url": "https://app.example.test/start"}).allowed
assert p.admit_request("https://app.example.test/start", "GET").allowed
os._exit(0)
"""
    result = subprocess.run([sys.executable, "-c", script, str(sessions.sessions_dir)],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert sessions.load("crash").execution_policy["calls"] == 0
    engine = constructor()(URL, session_id="crash", resume=True)
    try:
        gate = engine.executor.execution_policy
        assert gate.admit("curl_get", ARGS).admitted_calls == 2
        assert gate.admit_request(URL, "GET").admitted_requests == 2
    finally:
        close_engine_session(engine)


def test_second_process_cannot_resume_until_owner_releases(sessions):
    save(sessions)
    owner = constructor()(URL, session_id="wanted", resume=True)
    script = """
import sys
from pathlib import Path
from agenticscanner.intel import memory
from agenticscanner.infra.session_policy import restore_engine_session, close_engine_session
memory.SESSIONS_DIR = Path(sys.argv[1])
class Engine:
    @restore_engine_session
    def __init__(self, target, session_id=None, resume=False, execution_policy=None):
        pass
try:
    engine = Engine("https://app.example.test/start", session_id="wanted", resume=True)
except RuntimeError:
    sys.exit(7)
close_engine_session(engine)
"""
    def attempt():
        return subprocess.run([sys.executable, "-c", script, str(sessions.sessions_dir)],
                              capture_output=True, text=True, timeout=30)
    try:
        blocked = attempt()
        assert blocked.returncode == 7, blocked.stderr
    finally:
        close_engine_session(owner)
    allowed = attempt()
    assert allowed.returncode == 0, allowed.stderr


def test_journal_failure_closes_admission_before_usage(sessions, monkeypatch):
    gate = policy()
    engine = constructor()(URL, session_id="journal-failure", execution_policy=gate)
    def fail(_state):
        raise OSError("disk failure")
    monkeypatch.setattr(getattr(engine, "_session_journal"), "append", fail)
    try:
        with pytest.raises(OSError):
            gate.admit("curl_get", ARGS)
        assert gate.admit("curl_get", ARGS).reason == "journal_unavailable"
        assert gate.admit_request(URL, "GET").reason == "journal_unavailable"
    finally:
        close_engine_session(engine)


def test_uncertain_commit_is_not_refunded_on_resume(sessions, monkeypatch):
    gate = policy()
    engine = constructor()(URL, session_id="uncertain", execution_policy=gate)
    journal = getattr(engine, "_session_journal")
    append = journal.append
    def commit_then_fail(state):
        append(state)
        raise OSError("uncertain commit")
    monkeypatch.setattr(journal, "append", commit_then_fail)
    with pytest.raises(OSError, match="uncertain"):
        gate.admit("curl_get", ARGS)
    close_engine_session(engine)
    resumed = constructor()(URL, session_id="uncertain", resume=True)
    try:
        assert resumed.executor.execution_policy.admit("curl_get", ARGS).admitted_calls == 2
    finally:
        close_engine_session(resumed)


def test_missing_required_journal_rejects_resume(sessions):
    gate = policy()
    engine = constructor()(URL, session_id="missing-journal", execution_policy=gate)
    journal_path = getattr(engine, "_session_journal").path
    close_engine_session(engine)
    journal_path.unlink()
    with pytest.raises(ValueError, match="journal is missing"):
        constructor()(URL, session_id="missing-journal", resume=True)


def test_windowed_policy_is_preserved_in_session_journal(sessions):
    now = time.time()
    engine = constructor()(URL, session_id="windowed",
                           execution_policy=policy(window_start=now - 10, window_end=now + 60))
    assert engine.executor.execution_policy.admit("curl_get", ARGS).allowed
    close_engine_session(engine)
    resumed = constructor()(URL, session_id="windowed", resume=True)
    try:
        gate = resumed.executor.execution_policy
        assert gate.window_start == now - 10 and gate.window_end == now + 60
        assert gate.admit("curl_get", ARGS).admitted_calls == 2
    finally:
        close_engine_session(resumed)


def test_session_release_on_run_failure_and_no_reuse(sessions):
    class Engine(constructor()):
        @release_engine_session
        async def run(self):
            with pytest.raises(RuntimeError, match="running session"):
                close_engine_session(self)
            raise RuntimeError("run failed")

    engine = Engine(URL, session_id="run-failure", execution_policy=policy())
    with pytest.raises(RuntimeError, match="run failed"):
        asyncio.run(engine.run())
    with pytest.raises(RuntimeError, match="already been closed"):
        asyncio.run(engine.run())
    resumed = constructor()(URL, session_id="run-failure", resume=True)
    close_engine_session(resumed)


def test_stopped_and_corrupt_journal_fail_closed(sessions):
    gate = policy()
    engine = constructor()(URL, session_id="stopped-journal", execution_policy=gate)
    gate.stop()
    close_engine_session(engine)
    with pytest.raises(ValueError, match="no longer permits"):
        constructor()(URL, session_id="stopped-journal", resume=True)

    engine = constructor()(URL, session_id="corrupt-journal", execution_policy=policy())
    journal_path = getattr(engine, "_session_journal").path
    close_engine_session(engine)
    journal_path.write_bytes(b"not a sqlite database")
    with pytest.raises(sqlite3.DatabaseError, match="database"):
        constructor()(URL, session_id="corrupt-journal", resume=True)


def test_fresh_checkpoint_and_journal_binding_are_atomic_for_threads(sessions, monkeypatch):
    gate = policy()
    saving = threading.Event()
    release = threading.Event()
    admitted = threading.Event()
    engines, errors = [], []
    real_save = SessionManager.save

    def blocked_save(manager, session):
        saving.set()
        if not release.wait(10):
            raise RuntimeError("test timed out")
        return real_save(manager, session)

    def create():
        try:
            engines.append(constructor()(URL, session_id="threaded", execution_policy=gate))
        except Exception as exc:
            errors.append(exc)

    def admit():
        gate.admit("curl_get", ARGS)
        admitted.set()

    monkeypatch.setattr(SessionManager, "save", blocked_save)
    creator = threading.Thread(target=create)
    creator.start()
    assert saving.wait(10)
    worker = threading.Thread(target=admit)
    worker.start()
    try:
        assert not admitted.wait(0.1)
    finally:
        release.set()
        creator.join(10)
        worker.join(10)
    assert not errors and admitted.is_set() and len(engines) == 1
    close_engine_session(engines[0])
    monkeypatch.setattr(SessionManager, "save", real_save)
    resumed = constructor()(URL, session_id="threaded", resume=True)
    try:
        assert resumed.executor.execution_policy.admit("curl_get", ARGS).admitted_calls == 2
    finally:
        close_engine_session(resumed)


def test_legacy_resume_cannot_install_policy_without_durable_journal(sessions):
    sessions.save(ScanSession(session_id="legacy-upgrade", target=URL))
    engine = None
    try:
        with pytest.raises(ValueError, match="resumed policy|new policy"):
            engine = constructor()(URL, session_id="legacy-upgrade", resume=True,
                                   execution_policy=policy())
    finally:
        if engine is not None:
            close_engine_session(engine)
    saved = sessions.load("legacy-upgrade")
    assert saved.execution_policy is None and saved.policy_required is False
    # A rejected upgrade must release the OS lock and leave the legacy record usable.
    resumed = constructor()(URL, session_id="legacy-upgrade", resume=True)
    close_engine_session(resumed)
