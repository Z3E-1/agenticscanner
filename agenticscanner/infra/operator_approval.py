"""Operator-only prompt adapter. No model access, transport I/O or persisted consent."""

import hashlib
import json
import threading
from contextlib import nullcontext
from urllib.parse import urlsplit, urlunsplit

from agenticscanner.infra.execution_policy import PolicyDecision, PolicyMode


def admit_with_operator(executor, tool: str, args: dict) -> PolicyDecision:
    callback = getattr(executor, "_operator_approval", None)
    lock = getattr(callback, "admission_lock", None)
    with lock if lock is not None else nullcontext():
        return _admit_with_operator(executor, tool, args)


def _admit_with_operator(executor, tool: str, args: dict) -> PolicyDecision:
    from agenticscanner.infra.execution_boundary import _control
    from agenticscanner.infra.policy_profiles import profile_error
    policy = executor.execution_policy
    error = profile_error(executor, tool)
    if error:
        return policy._operator_denial(tool, error)

    def admit():
        stopped, paused = _control(executor)
        return policy.admit(tool, args, stopped=stopped, paused=paused)

    decision = admit()
    callback = getattr(executor, "_operator_approval", None)
    if (decision.allowed or decision.reason != "operator_approval_required"
            or policy.mode != PolicyMode.APPROVED or not callable(callback)):
        return decision

    def deny(reason):
        return policy._operator_denial(tool, reason)

    if executor._check_scope(args):
        return deny("executor_scope_denied")
    key = policy._approval_key(tool, args)
    snapshot = json.loads(json.dumps(args, allow_nan=False))
    try:
        accepted = callback(tool, snapshot)
    except Exception:
        return deny("operator_prompt_failed")
    if accepted is not True:
        return deny("operator_declined")
    if executor.execution_policy is not policy:
        return deny("policy_changed")
    if policy._approval_key(tool, args) != key or policy._approval_key(tool, snapshot) != key:
        return deny("approval_arguments_changed")
    stopped, paused = _control(executor)
    return policy.admit_operator_approved(tool, args, stopped=stopped, paused=paused)


def _preview(args):
    visible = {"url", "target", "host", "domain", "method", "param", "port", "timeout",
               "max_pages", "max_depth", "max_points", "head", "follow"}
    summary = {}
    for name, value in args.items():
        if name not in visible or not isinstance(value, (str, bool, int, float, type(None))):
            summary[name] = "<hidden>"
        elif isinstance(value, str) and name in {"url", "target", "host", "domain"}:
            has_scheme = "://" in value
            parts = urlsplit(value if has_scheme else "//" + value)
            summary[name] = urlunsplit((parts.scheme, parts.netloc.rsplit("@", 1)[-1], parts.path,
                                       "<hidden>" if parts.query else "", ""))
            if not has_scheme:
                summary[name] = summary[name].removeprefix("//")
        else:
            summary[name] = value
    return summary


class ApprovalPrompt:
    """Serialize terminal prompts; summarize opaque bodies/commands instead of printing secrets."""

    def __init__(self, *, render, ask, stop):
        self._render = render
        self._ask = ask
        self._stop = stop
        self.admission_lock = threading.RLock()

    def __call__(self, tool, args):
        with self.admission_lock:
            fingerprint = hashlib.sha256(json.dumps([tool, args], sort_keys=True, allow_nan=False).encode()).hexdigest()
            self._render(json.dumps({"tool": tool, "arguments": _preview(args),
                                     "argument_fingerprint": fingerprint}, ensure_ascii=True, indent=2))
            answer = self._ask()
            if answer == "stop":
                self._stop()
            return answer == "y"
