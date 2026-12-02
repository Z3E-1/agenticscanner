"""Resolve resume state before engine initialization or any target transport setup."""

from functools import wraps
from contextlib import ExitStack
from contextvars import ContextVar
import inspect
import re
from datetime import datetime

from agenticscanner.infra.execution_policy import ExecutionPolicy
from agenticscanner.infra.session_journal import SessionJournal

_CLI_RESOURCES = ContextVar("scanner_cli_resources", default=None)


def own_cli_resources(method):
    @wraps(method)
    def call(*args, **kwargs):
        with ExitStack() as resources:
            token = _CLI_RESOURCES.set(resources)
            try:
                return method(*args, **kwargs)
            finally:
                _CLI_RESOURCES.reset(token)
    return call


def track_cli_resource(close):
    resources = _CLI_RESOURCES.get()
    if resources is not None and callable(close):
        resources.callback(close)


def close_engine_session(engine):
    if getattr(engine, "_session_running", False):
        raise RuntimeError("Cannot close a running session")
    journal = getattr(engine, "_session_journal", None)
    if journal is not None:
        policy = getattr(engine, "_session_policy", None)
        if policy is not None:
            policy.close_journal()
        else:
            journal.close()
        engine._session_journal = None
        engine._session_closed = True


def release_engine_session(method):
    @wraps(method)
    async def run(self, *args, **kwargs):
        if getattr(self, "_session_closed", False):
            raise RuntimeError("Session has already been closed")
        if getattr(self, "_session_running", False):
            raise RuntimeError("Session is already running")
        self._session_running = True
        try:
            result = await method(self, *args, **kwargs)
            policy = getattr(self, "_session_policy", None)
            if policy is not None and isinstance(result, dict):
                result["execution_policy"] = policy.summary()
                if result.get("error") or getattr(self, "_interrupted", False):
                    result["execution_policy"]["status"] = "incomplete"
            return result
        finally:
            self._session_running = False
            close_engine_session(self)
    return run


def restore_engine_session(method):
    """Pin one exact checkpoint and restore its policy before the inner scope guard."""
    signature = inspect.signature(method)

    @wraps(method)
    def restore(self, *args, **kwargs):
        bound = signature.bind(self, *args, **kwargs)
        bound.apply_defaults()
        self._resume_session = None
        self._session_journal = None
        self._session_policy = None
        self._session_closed = False
        self._session_running = False
        resume = bound.arguments.get("resume")
        policy = bound.arguments.get("execution_policy")
        if resume and policy is not None:
            raise ValueError("A resumed policy cannot be replaced or installed; start a new session")
        if resume or policy is not None:
            from agenticscanner.intel.memory import ScanSession, SessionManager
            manager = SessionManager()
            target = bound.arguments["target"]
            session_id = bound.arguments.get("session_id")
            if resume and not session_id:
                candidates = [s for s in manager.list_sessions()
                              if s["target"] == target and s["status"] in {"running", "paused"}]
                if not candidates:
                    raise ValueError("No resumable session for exact target")
                session_id = candidates[0]["session_id"]
            if not session_id:
                session_id = (f"{re.sub(r'[^A-Za-z0-9_.-]', '_', target.replace('http://', '').replace('https://', ''))}"
                              f"_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
            journal = SessionJournal(manager, session_id)
            self._session_journal = journal
            try:
                loaded = manager.load(session_id) if resume else None
                if resume:
                    if (loaded is None or loaded.session_id != session_id or loaded.target != target
                            or loaded.status not in {"running", "paused"}):
                        raise ValueError("Invalid or unavailable resume checkpoint")
                    if type(loaded.policy_required) is not bool or type(loaded.policy_journal_required) is not bool:
                        raise ValueError("Invalid checkpoint policy requirement")
                    if loaded.execution_policy is not None:
                        state = loaded.execution_policy
                    elif loaded.policy_required or loaded.policy_journal_required or journal.path.exists():
                        raise ValueError("Required execution policy is missing")
                    else:
                        state = None
                else:
                    if manager._session_path(session_id).exists() or journal.path.exists():
                        raise ValueError("Session identifier already exists")
                    if policy is None:
                        raise ValueError("Execution policy is required")
                    if policy.continuation_error(target):
                        raise ValueError("Policy does not permit this session")
                    def initialize(state):
                        session = ScanSession(session_id=session_id, target=target,
                                              execution_policy=state, policy_required=True,
                                              policy_journal_required=True)
                        manager.save(session)
                        journal.initialize(state, required=False)
                    policy.bind_journal(journal, initialize)
                    self._session_policy = policy
                    state = None
                if state is not None:
                    if loaded is None:
                        raise ValueError("Missing resume checkpoint")
                    required = loaded.policy_journal_required
                    if not required:
                        loaded.policy_journal_required = True
                        manager.save(loaded)
                    state = journal.initialize(state, required=required)
                    if resume:
                        policy = ExecutionPolicy.from_state(state)
                    if policy is None:
                        raise ValueError("Execution policy is required")
                    if policy.continuation_error(target):
                        raise ValueError("Saved policy no longer permits this session")
                    policy.bind_journal(journal)
                    self._session_policy = policy
                    bound.arguments["execution_policy"] = policy
                bound.arguments["session_id"] = session_id
                self._resume_session = loaded if resume else None
                return method(*bound.args, **bound.kwargs)
            except BaseException:
                close_engine_session(self)
                raise
        return method(*bound.args, **bound.kwargs)

    return restore
