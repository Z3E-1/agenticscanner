"""SSH policy for legacy mode (policy system removed)."""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import hashlib
import json
import threading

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
    # Policy system removed - always return False for legacy mode
    return False


def _command_key(command: str, timeout, sudo: bool) -> str:
    return hashlib.sha256(json.dumps([command, timeout, sudo], allow_nan=False).encode("utf-8")).hexdigest()


@contextmanager
def ssh_command_access(permit, command: str, *, timeout=300, sudo=False):
    """Issue one exact command ticket after the caller's existing admission."""
    if permit is None:
        yield
        return
    # Policy system removed - no continuation error check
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
    # Policy system removed - no SSH policy in legacy mode
    return None


def reject_unreviewed_ssh_operation():
    # Policy system removed - no SSH policy in legacy mode
    pass
