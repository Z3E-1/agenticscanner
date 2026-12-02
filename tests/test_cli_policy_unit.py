"""Offline CLI policy option and engine wiring tests."""

import sys
import time
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from agenticscanner import cli
from agenticscanner.infra.execution_policy import PolicyMode
from agenticscanner.infra.scan_control import ScanControl
from agenticscanner.infra.operator_approval import admit_with_operator


@pytest.mark.parametrize("mode,expected", [("observe", PolicyMode.OBSERVE), ("bounded", PolicyMode.BOUNDED), ("approved", PolicyMode.APPROVED)])
def test_scan_cli_builds_explicit_policy_before_ssh_and_engine(tmp_path, monkeypatch, mode, expected):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "setup_logging", lambda *_args: None)
    monkeypatch.setattr(cli, "_startup_health_check", lambda **_kwargs: None)
    calls = []
    approvals = []
    monkeypatch.setattr(cli, "_operator_terminal_available", lambda: True)
    monkeypatch.setattr(cli.Prompt, "ask", lambda *args, **_kwargs: approvals.append(args) or "y")
    monkeypatch.setattr(cli, "_ensure_ssh", lambda *, connect=True: calls.append(("ssh", connect)))

    class Engine:
        def __init__(self, **kwargs):
            calls.append(("engine", kwargs))
            self.session_id = "fixture"
            self._scope = None
            self._control = ScanControl()
            self.executor = SimpleNamespace(execution_policy=kwargs["execution_policy"],
                                            _engine_ref=self, _check_scope=lambda _: None)

        async def run(self):
            if mode == "approved":
                assert admit_with_operator(self.executor, "curl_get", {"url": "https://app.example.test/start"}).allowed
            return {"findings": []}

    monkeypatch.setitem(sys.modules, "agenticscanner.agents.agentic_pentest",
                        SimpleNamespace(AgenticPentestEngine=Engine))
    monkeypatch.setitem(sys.modules, "agenticscanner.ai.provider",
                        SimpleNamespace(AIProvider=object))
    now = time.time()
    result = CliRunner().invoke(cli.app, [
        "scan", "https://app.example.test/start", "--yes", "--no-rag",
        "--scope", "api.example.test,!https://app.example.test/private",
        "--policy-mode", mode, "--policy-tools", "curl_get,browser_crawl",
        "--policy-max-calls", "3", "--policy-max-requests", "5",
        "--policy-duration", "30", "--policy-start", str(now - 5),
        "--policy-end", str(now + 60),
    ])
    assert result.exit_code == 0, result.output
    assert calls[0] == ("ssh", False)
    gate = calls[1][1]["execution_policy"]
    assert gate.mode == expected
    assert gate.targets == ("https://app.example.test/start", "api.example.test")
    assert gate.excludes == ("https://app.example.test/private",)
    assert gate.max_calls == 3 and gate.max_requests == 5
    assert "not a sandbox" in " ".join(result.output.split())
    assert len(approvals) == (1 if mode == "approved" else 0)


def test_policy_cli_rejects_incomplete_or_unsupported_configuration_before_ssh(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "setup_logging", lambda *_args: None)
    monkeypatch.setattr(cli, "_startup_health_check", lambda **_kwargs: None)
    monkeypatch.setattr(cli, "_ensure_ssh", lambda **_kwargs: (_ for _ in ()).throw(AssertionError("SSH called")))
    runner = CliRunner()
    incomplete = runner.invoke(cli.app, ["scan", "https://app.example.test", "--yes",
                                          "--policy-mode", "observe"])
    assert incomplete.exit_code == 1
    assert "Policy requires" in incomplete.output
    invalid = runner.invoke(cli.app, ["scan", "https://app.example.test", "--yes",
                                       "--policy-mode", "unbounded"])
    assert invalid.exit_code == 1
    assert "observe, bounded or approved" in invalid.output
    without_mode = runner.invoke(cli.app, ["scan", "https://app.example.test", "--yes",
                                            "--policy-max-calls", "5"])
    assert without_mode.exit_code == 1
    assert "require --policy-mode" in without_mode.output


def test_cli_policy_rejects_expired_window_and_excluded_target():
    now = time.time()
    with pytest.raises(ValueError, match="outside_test_window"):
        cli._scan_execution_policy("https://app.example.test", "", "observe", "curl_get",
                                   2, 2, 20, now - 20, now - 1)
    with pytest.raises(ValueError, match="out_of_scope"):
        cli._scan_execution_policy("https://app.example.test", "!app.example.test", "bounded", "curl_get",
                                   2, 2, 20, now - 1, now + 20)


def test_approved_cli_requires_terminal_and_resume_releases_session_on_failure(monkeypatch):
    monkeypatch.setattr(cli, "_operator_terminal_available", lambda: False)
    now = time.time()
    with pytest.raises(ValueError, match="interactive terminal"):
        cli._scan_execution_policy("https://app.example.test", "", "approved", "curl_get",
                                   2, 2, 20, now - 1, now + 20)
    closed = []
    engine = SimpleNamespace(executor=SimpleNamespace(execution_policy=SimpleNamespace(mode="approved")),
                             close_session=lambda: closed.append(True))
    with pytest.raises(ValueError, match="interactive terminal"):
        cli._attach_cli_approval(engine)
    assert closed == [True]


def test_resume_attaches_fresh_operator_prompt_to_restored_approved_policy(tmp_path, monkeypatch):
    from agenticscanner.intel import memory
    from agenticscanner.infra.execution_policy import ExecutionPolicy
    monkeypatch.setattr(memory, "SESSIONS_DIR", tmp_path)
    monkeypatch.setattr(cli, "setup_logging", lambda *_: None)
    monkeypatch.setattr(cli, "_operator_terminal_available", lambda: True)
    gate = ExecutionPolicy(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}),
                           mode=PolicyMode.APPROVED)
    saved = memory.ScanSession(session_id="approval-resume", target="https://app.example.test/start",
                                execution_policy=gate.export_state(), policy_required=True)
    memory.SessionManager().save(saved)
    prompts = []
    monkeypatch.setattr(cli.Prompt, "ask", lambda *_args, **_kwargs: prompts.append(True) or "y")

    class Engine:
        def __init__(self, **kwargs):
            assert kwargs["resume"] is True
            self._control = ScanControl()
            self.executor = SimpleNamespace(execution_policy=ExecutionPolicy.from_state(saved.execution_policy),
                                            _engine_ref=self, _check_scope=lambda _: None)

        async def run(self):
            assert admit_with_operator(self.executor, "curl_get", {"url": saved.target}).allowed
            return {"findings": []}

    monkeypatch.setitem(sys.modules, "agenticscanner.agents.agentic_pentest",
                        SimpleNamespace(AgenticPentestEngine=Engine))
    result = CliRunner().invoke(cli.app, ["resume", "approval-resume"])
    assert result.exit_code == 0, result.output
    assert prompts == [True]


@pytest.mark.parametrize("args", [
    ["scan", "https://app.example.test", "--yes"],
    ["hunt", "https://app.example.test"], ["scope", "https://app.example.test"],
    ["zap", "https://app.example.test"], ["burp", "https://app.example.test"],
    ["bounty", "--platform", "hackerone", "--program", "fixture"],
])
def test_target_scanning_commands_cannot_silently_use_legacy(args, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "setup_logging", lambda *_: None)
    monkeypatch.setattr(cli, "_startup_health_check", lambda **_: None)
    monkeypatch.setattr(cli, "_ensure_ssh", lambda **_: pytest.fail("must reject before SSH"))
    result = CliRunner().invoke(cli.app, args)
    assert result.exit_code == 1 and "--legacy" in result.output


@pytest.mark.parametrize("phase", ["constructor", "run", "incomplete"])
def test_cli_startup_and_run_failures_release_target_and_engine_ownership(tmp_path, monkeypatch, phase):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "setup_logging", lambda *_: None)
    monkeypatch.setattr(cli, "_startup_health_check", lambda **_: None)
    monkeypatch.setattr(cli, "_ensure_ssh", lambda **_: None)
    created, closed = [], []
    class Engine:
        def __init__(self, **kwargs):
            created.append(True)
            if phase == "constructor":
                raise RuntimeError("fixture constructor failure")
            self.session_id = "fixture"
            self._scope = None
            self.executor = SimpleNamespace(execution_policy=kwargs["execution_policy"])
        def close_session(self):
            closed.append(True)
        async def run(self):
            if phase == "run":
                raise RuntimeError("fixture run failure")
            return {"findings": [], "execution_policy": {"status": "incomplete"}}
    monkeypatch.setitem(sys.modules, "agenticscanner.agents.agentic_pentest", SimpleNamespace(AgenticPentestEngine=Engine))
    monkeypatch.setitem(sys.modules, "agenticscanner.ai.provider", SimpleNamespace(AIProvider=object))
    now = time.time()
    args = ["scan", "https://app.example.test", "--yes", "--no-rag", "--policy-mode", "observe",
            "--policy-tools", "curl_get", "--policy-max-calls", "5", "--policy-max-requests", "10",
            "--policy-duration", "30", "--policy-start", str(now - 1), "--policy-end", str(now + 60)]
    for _ in range(2):
        result = CliRunner().invoke(cli.app, args)
        assert result.exit_code == (2 if phase == "incomplete" else 1), result.output
        assert "Cannot acquire target lock" not in result.output
        assert "Scan complete:" not in result.output
    assert len(created) == 2
    assert len(closed) == (0 if phase == "constructor" else 2)


def test_resume_cannot_silently_drop_or_omit_policy():
    with pytest.raises(ValueError, match="explicit --legacy"):
        cli._require_resume_policy(False, SimpleNamespace(execution_policy=None))
    with pytest.raises(ValueError, match="cannot discard"):
        cli._require_resume_policy(True, SimpleNamespace(execution_policy={"fixture": True}))
