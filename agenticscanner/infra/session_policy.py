"""Resolve resume state before engine initialization or any target transport setup."""

from functools import wraps
from contextlib import ExitStack
from contextvars import ContextVar
import inspect
import re
from datetime import datetime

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
            return result
        finally:
            self._session_running = False
            close_engine_session(self)
    return run


def restore_engine_session(method):
    """Restore session state for resume functionality (no policy)."""
    signature = inspect.signature(method)

    @wraps(method)
    def restore(self, *args, **kwargs):
        bound = signature.bind(self, *args, **kwargs)
        bound.apply_defaults()
        self._resume_session = None
        self._session_journal = None
        self._session_closed = False
        self._session_running = False
        resume = bound.arguments.get("resume")
        # execution_policy is no longer used; legacy mode only
        bound.arguments.pop("execution_policy", None)
        
        if resume:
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
                bound.arguments["session_id"] = session_id
                self._resume_session = loaded if resume else None
                return method(*bound.args, **bound.kwargs)
            except BaseException:
                close_engine_session(self)
                raise
        return method(*bound.args, **bound.kwargs)

    return restore
