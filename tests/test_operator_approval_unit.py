"""Operator approval with fake prompts/handlers; no terminal input or target I/O."""

from concurrent.futures import ThreadPoolExecutor
import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

from agenticscanner.infra.execution_policy import ExecutionPolicy, PolicyMode
from agenticscanner.infra.scan_control import ScanControl
from agenticscanner.infra.operator_approval import ApprovalPrompt, admit_with_operator


ARGS = {"url": "https://app.example.test/path?token=private-query", "password": "private-password"}


def executor(callback, **options):
    config = dict(targets=("app.example.test",), allowed_tools=frozenset({"curl_get"}),
                  mode=PolicyMode.APPROVED)
    config.update(options)
    return SimpleNamespace(execution_policy=ExecutionPolicy(**config),
                           _engine_ref=SimpleNamespace(_control=ScanControl()),
                           _operator_approval=callback, _check_scope=lambda _: None)


def test_approval_is_per_call_and_denial_spends_no_budget():
    calls = []
    answers = iter([True, False, True])
    ex = executor(lambda tool, args: calls.append((tool, args)) or next(answers))
    assert admit_with_operator(ex, "curl_get", ARGS).allowed
    assert not admit_with_operator(ex, "curl_get", ARGS).allowed
    assert admit_with_operator(ex, "curl_get", ARGS).admitted_calls == 2
    assert len(calls) == 3
    ex._operator_approval = None
    assert ex.execution_policy.admit("curl_get", ARGS).reason == "operator_approval_required"


@pytest.mark.parametrize("blocked", ["scope", "tool", "paused", "stopped", "budget"])
def test_blocked_actions_never_ask_operator(blocked):
    ex = executor(lambda *_: pytest.fail("denied actions must not prompt"))
    args, tool = ARGS, "curl_get"
    if blocked == "scope":
        args = {"url": "https://outside.test/"}
    elif blocked == "tool":
        tool = "unknown_tool"
    elif blocked == "paused":
        ex._engine_ref._control.pause()
    elif blocked == "stopped":
        ex._engine_ref._control.stop()
    else:
        ex.execution_policy.max_calls = 1
        ex.execution_policy.approve(tool, args)
        assert ex.execution_policy.admit(tool, args).allowed
    assert not admit_with_operator(ex, tool, args).allowed


@pytest.mark.parametrize("change", ["pause", "stop", "expiry", "policy", "arguments", "preview"])
def test_waiting_approval_rechecks_live_state_without_leaving_a_token(change):
    args = dict(ARGS)
    ex = executor(None)
    original = ex.execution_policy

    def confirm(_tool, preview):
        if change == "pause":
            ex._engine_ref._control.pause()
        elif change == "stop":
            ex._engine_ref._control.stop()
        elif change == "expiry":
            original._started -= original.duration_seconds
        elif change == "policy":
            ex.execution_policy = executor(None).execution_policy
        elif change == "arguments":
            args["url"] = "https://app.example.test/changed"
        else:
            preview["url"] = "https://app.example.test/changed"
        return True

    ex._operator_approval = confirm
    assert not admit_with_operator(ex, "curl_get", args).allowed
    assert not any(original._approvals.values())
    assert original._calls == 0


def test_operator_exception_fails_closed_and_manual_approval_does_not_prompt():
    def fail(*_):
        raise EOFError("private transport details")
    ex = executor(fail)
    assert not admit_with_operator(ex, "curl_get", ARGS).allowed
    ex.execution_policy.approve("curl_get", ARGS)
    assert admit_with_operator(ex, "curl_get", ARGS).allowed


def test_bounded_mode_cannot_use_prompt_to_override_high_impact_policy():
    ex = executor(lambda *_: pytest.fail("bounded mode cannot request approved-mode admission"),
                  mode=PolicyMode.BOUNDED, allowed_tools=frozenset({"sqlmap_dump"}))
    assert admit_with_operator(ex, "sqlmap_dump", ARGS).reason == "operator_approval_required"


def test_concurrent_approved_actions_still_share_atomic_budget():
    ex = executor(lambda *_: True, max_calls=1)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: admit_with_operator(ex, "curl_get", ARGS), range(8)))
    assert sum(result.allowed for result in results) == 1
    assert not any(ex.execution_policy._approvals.values())


def test_concurrent_terminal_requests_recheck_budget_before_another_prompt():
    prompts = []
    callback = ApprovalPrompt(render=lambda _: None, ask=lambda: prompts.append(True) or "y", stop=lambda: None)
    ex = executor(callback, max_calls=1)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: admit_with_operator(ex, "curl_get", ARGS), range(8)))
    assert sum(result.allowed for result in results) == 1
    assert prompts == [True]


def test_decline_is_recorded_without_argument_bodies():
    ex = executor(lambda *_: False)
    assert admit_with_operator(ex, "curl_get", ARGS).reason == "operator_declined"
    assert ex.execution_policy.snapshot()[-1].reason == "operator_declined"
    assert "private" not in str(ex.execution_policy.snapshot())


def test_prompt_summarizes_sensitive_arguments_and_stop_is_explicit():
    shown, stopped = [], []
    args = {**ARGS, "headers": {"Authorization": "private-header"},
            "data": "password=private-body", "command": "private-command", "method": "GET"}
    prompt = ApprovalPrompt(render=shown.append, ask=lambda: "stop", stop=lambda: stopped.append(True))
    assert prompt("curl_get", args) is False
    assert stopped == [True]
    text = shown[0]
    for value in ("private-query", "private-password", "private-header", "private-body", "private-command"):
        assert value not in text
    assert "curl_get" in text and "GET" in text and "app.example.test/path" in text


@pytest.mark.parametrize("answer,allowed", [("y", True), ("n", False), ("yes", False), ("", False)])
def test_prompt_accepts_only_explicit_yes(answer, allowed):
    prompt = ApprovalPrompt(render=lambda _: None, ask=lambda: answer, stop=lambda: None)
    assert prompt("curl_get", ARGS) is allowed


def test_failed_durable_admission_leaves_no_approval_or_budget_charge():
    def fail(_state):
        raise OSError("fixture journal failure")
    ex = executor(lambda *_: True)
    ex.execution_policy.bind_journal(SimpleNamespace(append=fail, record_event=lambda _: None))
    with pytest.raises(OSError):
        admit_with_operator(ex, "curl_get", ARGS)
    assert ex.execution_policy._calls == 0
    assert not any(ex.execution_policy._approvals.values())
    assert admit_with_operator(ex, "curl_get", ARGS).reason == "journal_unavailable"


def test_prompt_masks_query_on_host_and_domain_arguments():
    shown = []
    prompt = ApprovalPrompt(render=shown.append, ask=lambda: "n", stop=lambda: None)
    prompt("curl_get", {"host": "app.example.test?token=private-host",
                        "domain": "https://app.example.test/?token=private-domain"})
    assert "private-host" not in shown[0] and "private-domain" not in shown[0]


@pytest.mark.parametrize("interactive_approval", [False, True])
def test_engine_does_not_start_competing_stdin_listener(interactive_approval):
    path = Path(__file__).resolve().parents[1] / "agenticscanner/agents/_engine.py"
    cls = next(n for n in ast.parse(path.read_text(encoding="utf-8")).body
               if isinstance(n, ast.ClassDef) and n.name == "AgenticPentestEngine")
    run = next(n for n in cls.body if isinstance(n, ast.AsyncFunctionDef) and n.name == "run")
    branch = next(n for n in run.body if isinstance(n, ast.Try) and any(
        isinstance(child, ast.Call) and isinstance(child.func, ast.Name)
        and child.func.id == "start_stdin_listener" for child in ast.walk(n)))
    calls = []
    engine = SimpleNamespace(executor=SimpleNamespace(_operator_approval=object() if interactive_approval else None),
                             _control=object())
    namespace = {"self": engine, "start_stdin_listener": calls.append}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[branch], type_ignores=[])), str(path), "exec"), namespace)
    assert len(calls) == (0 if interactive_approval else 1)
