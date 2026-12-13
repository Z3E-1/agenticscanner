"""Carry a dispatcher admission into its synchronous handler and transport calls.

Context is executor/policy/thread-specific. A one-use handoff avoids charging the
dispatcher and its handler twice; nested handler calls need their own admission.
This is an application guard, not a sandbox for arbitrary Python or shell code.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import wraps
import inspect
import threading

from agenticscanner.infra.guarded_curl import PolicyBlockedError


@dataclass
class _Operation:
    owner: object
    policy: object
    tool: str
    key: str
    thread: int
    handoff: bool
    active: bool = True
    failures: set[str] = field(default_factory=set)
    dispatched: bool = False


_ACTIVE: ContextVar[_Operation | None] = ContextVar("scanner_execution_operation", default=None)
_SESSION: ContextVar[object | None] = ContextVar("scanner_policy_session", default=None)
_REVIEWED_SSH: ContextVar[tuple[object, object, str] | None] = ContextVar("scanner_reviewed_ssh", default=None)


@contextmanager
def policy_session(policy):
    """Keep legacy calls inside a guarded engine scope from losing its policy marker."""
    if policy is None:
        yield
        return
    token = _SESSION.set(policy)
    try:
        yield
    finally:
        _SESSION.reset(token)


def guard_engine_scope(method):
    """Scope constructor/startup/reporting as well as individual admitted handlers."""
    signature = inspect.signature(method)

    def policy_for(self, args, kwargs):
        if method.__name__ == "__init__":
            return signature.bind(self, *args, **kwargs).arguments.get("execution_policy")
        return getattr(getattr(self, "executor", None), "execution_policy", None)

    if inspect.iscoroutinefunction(method):
        @wraps(method)
        async def async_scoped(self, *args, **kwargs):
            with policy_session(policy_for(self, args, kwargs)):
                return await method(self, *args, **kwargs)
        return async_scoped

    @wraps(method)
    def scoped(self, *args, **kwargs):
        with policy_session(policy_for(self, args, kwargs)):
            return method(self, *args, **kwargs)
    return scoped


def _control(executor) -> tuple[bool, bool]:
    control = getattr(getattr(executor, "_engine_ref", None), "_control", None)
    return bool(control and control.is_stopped), bool(control and control.is_paused)


def _matching_operation(executor, policy) -> _Operation | None:
    frame = _ACTIVE.get()
    if frame is not None and frame.active and frame.owner is executor and frame.policy is policy and frame.thread == threading.get_ident():
        return frame
    return None


@contextmanager
def admitted_operation(executor, tool: str, args: dict, *, handoff: bool = True):
    """Bind an already admitted call; callers must admit before entering."""
    policy = getattr(executor, "execution_policy", None)
    if policy is None:
        yield
        return
    frame = _Operation(executor, policy, tool, policy._approval_key(tool, args), threading.get_ident(), handoff, dispatched=handoff)
    token = _ACTIVE.set(frame)
    try:
        yield
    finally:
        frame.active = False
        _ACTIVE.reset(token)


def io_policy_error(executor, target: str | None = None) -> str | None:
    policy = getattr(executor, "execution_policy", None)
    if policy is None:
        return "policy_required" if _SESSION.get() is not None or _ACTIVE.get() is not None else None
    if _matching_operation(executor, policy) is None:
        return "unadmitted_operation"
    stopped, paused = _control(executor)
    return policy.continuation_error(target, stopped=stopped, paused=paused)


def record_transport_failure(executor, reason):
    frame = _ACTIVE.get()
    if frame is not None and frame.active and frame.owner is executor and frame.thread == threading.get_ident():
        frame.failures.add(reason)


def guarded_command_errors(method):
    @wraps(method)
    def call(self, *args, **kwargs):
        try:
            return method(self, *args, **kwargs)
        except PolicyBlockedError as error:
            guard = getattr(self, "request_guard", None)
            if guard is not None:
                guard.deny(error.reason)
            raise
    return call


@contextmanager
def reviewed_ssh_command(executor, command: str):
    """Bind a reviewed command to its originating admission and thread."""
    policy = getattr(executor, "execution_policy", None)
    if policy is None:
        yield
        return
    frame = _matching_operation(executor, policy)
    if frame is None:
        raise RuntimeError("Reviewed SSH command requires an admitted operation")
    token = _REVIEWED_SSH.set((executor, frame, command))
    try:
        yield
    finally:
        _REVIEWED_SSH.reset(token)


def reviewed_ssh_error(executor, command: str) -> str | None:
    if getattr(executor, "execution_policy", None) is None:
        return None
    reviewed = _REVIEWED_SSH.get()
    frame = _matching_operation(executor, executor.execution_policy)
    if reviewed is None or reviewed[0] is not executor or reviewed[1] is not frame or reviewed[2] != command:
        return "ssh_command_profile_unreviewed"
    return None


async def await_policy_io(permit, start):
    """Cancel an integrated async transport when its operation is revoked."""
    error = permit.continuation_error()
    if error:
        raise PolicyBlockedError(error)
    task = asyncio.create_task(start())
    try:
        while not task.done():
            await asyncio.wait({task}, timeout=0.2)
            if not task.done():
                error = permit.continuation_error()
                if error and error != "paused":
                    raise PolicyBlockedError(error)
        return await task
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)


class TransportPermit:
    """Explicit, revocable delegation to an async transport running in another thread.

    Only the transport receives this object. It expires with its admitting operation
    and rechecks live control, policy identity and target on every request.
    """

    def __init__(self, executor, policy, frame):
        self._executor = executor
        self._policy = policy
        self._frame = frame

    def _error(self) -> str | None:
        if self._frame is None or not self._frame.active:
            return "unadmitted_operation"
        if getattr(self._executor, "execution_policy", None) is not self._policy:
            return "policy_changed"
        return None

    def deny(self, reason):
        if self._frame is not None and self._frame.active:
            self._frame.failures.add(reason)
        return reason

    def check(self, target: str, method: str = "GET") -> str | None:
        if not isinstance(target, str) or not target or not isinstance(method, str):
            return "invalid_request"
        error = self._error()
        if error:
            return self.deny(error)
        stopped, paused = _control(self._executor)
        error = self._policy.continuation_error(target, stopped=stopped, paused=paused)
        if not error and self._policy.mode == "observe" and method.upper() not in {"GET", "HEAD"}:
            return "observation_mode"
        return self.deny(error) if error else None

    def continuation_error(self) -> str | None:
        error = self._error()
        if error:
            return self.deny(error)
        stopped, paused = _control(self._executor)
        return self._policy.continuation_error(stopped=stopped, paused=paused)

    def admit(self, target: str, method: str = "GET") -> str | None:
        error = self._error()
        if error:
            return self.deny(error)
        stopped, paused = _control(self._executor)
        decision = self._policy.admit_request(target, method, stopped=stopped, paused=paused)
        return None if decision.allowed else self.deny(decision.reason)


def make_transport_permit(executor) -> TransportPermit | None:
    policy = getattr(executor, "execution_policy", None)
    return None if policy is None else TransportPermit(executor, policy, _matching_operation(executor, policy))


def _invoke(executor, tool: str, args: dict, callback):
    policy = getattr(executor, "execution_policy", None)
    if policy is None:
        if _SESSION.get() is not None or _ACTIVE.get() is not None:
            return False, "BLOCKED by execution policy: policy_required"
        return callback(args)
    def checked(arguments):
        try:
            result = callback(arguments)
        except PolicyBlockedError as error:
            record_transport_failure(executor, error.reason)
            result = False, str(error)
        current = _matching_operation(executor, policy)
        if current is not None and current.failures:
            if not current.dispatched:
                policy.record_result(tool, False)
            return False, "INCOMPLETE by execution policy: " + ",".join(sorted(current.failures))
        if current is None or not current.dispatched:
            policy.record_result(tool, isinstance(result, tuple) and len(result) > 0 and result[0] is True)
        return result
    normalized = executor._normalize_args(tool, args)
    frame = _matching_operation(executor, policy)
    if frame is not None and frame.handoff and frame.tool == tool and frame.key == policy._approval_key(tool, normalized):
        frame.handoff = False
        error = io_policy_error(executor)
        return (False, f"BLOCKED by execution policy: {error}") if error else checked(normalized)
    from agenticscanner.infra.operator_approval import admit_with_operator
    decision = admit_with_operator(executor, tool, normalized)
    if not decision.allowed:
        record_transport_failure(executor, decision.reason)
        policy.record_result(tool, False)
        return False, f"BLOCKED by execution policy: {decision.reason}"
    scope_error = executor._check_scope(normalized)
    if scope_error:
        return False, scope_error
    with admitted_operation(executor, tool, normalized, handoff=False):
        return checked(normalized)


def guard_tool_handlers(cls):
    """Guard direct method calls without exposing internal handlers to the AI."""
    def wrap(tool, method):
        @wraps(method)
        def guarded(self, args):
            return _invoke(self, tool, args, lambda normalized: method(self, normalized))
        return guarded

    for name, method in list(vars(cls).items()):
        if name.startswith("_tool_") and callable(method):
            setattr(cls, name, wrap(name[len("_tool_"):], method))
    execute = getattr(cls, "execute", None)
    if execute is not None:
        @wraps(execute)
        def dispatched(self, tool, args):
            policy = getattr(self, "execution_policy", None)
            try:
                result = execute(self, tool, args)
            except BaseException:
                if policy is not None:
                    policy.record_result(tool, False)
                raise
            if policy is not None:
                policy.record_result(tool, isinstance(result, tuple) and result[0] is True)
            return result
        cls.execute = dispatched
    return cls


def guard_registry_call(method):
    @wraps(method)
    def guarded(self, tool_name, args):
        return _invoke(self, tool_name, args, lambda normalized: method(self, tool_name, normalized))
    return guarded
