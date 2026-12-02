"""Task-local, single-command SSH capabilities for integrated execution boundaries.

This does not inspect shell effects or sandbox arbitrary Python/OS networking.
Legacy calls outside guarded scopes remain independent of concurrent guarded scans.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import json
import threading

from agenticscanner.infra.execution_boundary import _ACTIVE, _SESSION
from agenticscanner.infra.guarded_curl import PolicyBlockedError


@dataclass
class _SSHGrant:
    permit: object
    key: str
    thread: int
    active: bool = True
    used: bool = False


_GRANT: ContextVar[_SSHGrant | None] = ContextVar("scanner_ssh_grant", default=None)


def ssh_policy_active() -> bool:
    return _SESSION.get() is not None or _ACTIVE.get() is not None or _GRANT.get() is not None


def _command_key(command: str, timeout, sudo: bool) -> str:
    return hashlib.sha256(json.dumps([command, timeout, sudo], allow_nan=False).encode("utf-8")).hexdigest()


@contextmanager
def ssh_command_access(permit, command: str, *, timeout=300, sudo=False):
    """Issue one exact command ticket after the caller's existing admission."""
    if permit is None:
        yield
        return
    error = permit.continuation_error()
    if error:
        raise PolicyBlockedError(error)
    if sudo or not isinstance(command, str) or not command:
        raise PolicyBlockedError("ssh_command_profile_unreviewed")
    grant = _SSHGrant(permit, _command_key(command, timeout, sudo), threading.get_ident())
    token = _GRANT.set(grant)
    try:
        yield
    finally:
        grant.active = False
        _GRANT.reset(token)


def ssh_policy_error(command: str | None = None, *, timeout=300, sudo=False, consume=False) -> str | None:
    """Check before connection/channel work; consume only at command entry."""
    if not ssh_policy_active():
        return None
    grant = _GRANT.get()
    if grant is None or not grant.active or grant.thread != threading.get_ident():
        return "ssh_command_not_admitted"
    if _SESSION.get() is not None and _SESSION.get() is not grant.permit._policy:
        return "ssh_policy_mismatch"
    if _ACTIVE.get() is not None and _ACTIVE.get() is not grant.permit._frame:
        return "ssh_operation_mismatch"
    error = grant.permit.continuation_error()
    if error:
        return error
    if command is not None:
        if sudo or grant.key != _command_key(command, timeout, sudo):
            return "ssh_command_mismatch"
        if consume:
            if grant.used:
                return "ssh_command_replayed"
            grant.used = True
    return None


def reject_unreviewed_ssh_operation():
    if ssh_policy_active():
        raise PolicyBlockedError("ssh_operation_unreviewed")
