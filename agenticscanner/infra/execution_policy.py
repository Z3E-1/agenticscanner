"""Dispatcher admission policy. No I/O, DNS resolution, or target probing.

Admissions count tool calls, not HTTP requests made inside a handler. Direct HTTP,
browser redirects and generated code need their own integration before this can
serve as a whole-engine policy.
"""

from __future__ import annotations

from collections import Counter, deque
from dataclasses import dataclass
from enum import Enum
import hashlib
import ipaddress
import json
import math
import posixpath
import threading
import time
from typing import Callable
from urllib.parse import unquote, urlsplit


def _scope_path(path: str) -> str:
    for _ in range(5):
        decoded = unquote(path)
        if decoded == path:
            return posixpath.normpath(path.replace("\\", "/"))
        path = decoded
    raise ValueError("Ambiguous encoded scope path")


def _address(value: str) -> tuple[str, str, int | None, str]:
    if not isinstance(value, str) or not value or any(char.isspace() for char in value):
        raise ValueError("Invalid target")
    try:
        return "", str(ipaddress.ip_address(value)), None, ""
    except ValueError:
        pass
    parsed = urlsplit(value if "://" in value else "//" + value)
    if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Unsupported target scheme")
    if parsed.username is not None or parsed.password is not None or not parsed.hostname:
        raise ValueError("Invalid target authority")
    host = parsed.hostname.rstrip(".").encode("idna").decode("ascii").lower()
    if not host or any(char not in "abcdefghijklmnopqrstuvwxyz0123456789.-:" for char in host):
        raise ValueError("Invalid target hostname")
    port = parsed.port
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Invalid target port")
    return parsed.scheme.lower(), host, port, parsed.path


def target_matches(target: str, rule: str) -> bool:
    """Match exact hosts, label-boundary wildcards, CIDRs or URL path boundaries."""
    if not isinstance(target, str) or not isinstance(rule, str):
        return False
    try:
        if "/" in rule and "://" not in rule:
            try:
                network = ipaddress.ip_network(rule, strict=False)
            except ValueError:
                network = None
            if network is not None:
                if "/" in target and "://" not in target:
                    return ipaddress.ip_network(target, strict=False).subnet_of(network)
                return ipaddress.ip_address(_address(target)[1]) in network
        scheme, host, port, path = _address(target)
        if rule.startswith("*."):
            if any(char in rule[2:] for char in "/:*?@#"):
                return False
            _, base, base_port, base_path = _address(rule[2:])
            return not base_path and base_port is None and (host == base or host.endswith("." + base))
        expected_scheme, expected_host, expected_port, expected_path = _address(rule)
        if host != expected_host:
            return False
        if expected_scheme:
            defaults = {"http": 80, "https": 443}
            if scheme != expected_scheme or (port or defaults.get(scheme)) != (expected_port or defaults.get(expected_scheme)):
                return False
        elif expected_port is not None and port != expected_port:
            return False
        if not expected_path or expected_path == "/":
            return True
        prefix = _scope_path(expected_path).rstrip("/")
        actual_path = _scope_path(path)
        return actual_path == prefix or actual_path.startswith(prefix + "/")
    except (ValueError, UnicodeError, TypeError):
        return False


class PolicyMode(str, Enum):
    OBSERVE = "observe"
    APPROVED = "approved"
    BOUNDED = "bounded"


READ_TOOLS = frozenset({"curl_get", "fetch_page", "security_headers", "js_analyze", "whatweb", "http2_check", "api_spec", "api_discover", "browser_crawl"})
LOCAL_TOOLS = frozenset({"add_finding", "add_note", "finish", "set_auth"})
HIGH_IMPACT_TOOLS = frozenset({
    "ssh_command", "execute_exploit_chain", "privesc_enum", "sqlmap_dump", "hydra_brute",
    "stored_xss_test", "file_upload_test", "web_audit", "curl_post", "cmdi_test", "ssrf_test",
    "xxe_test", "cache_poison_test", "api_bola", "api_bfla", "api_ratelimit", "api_mass_assign",
    "api_full_scan", "auth_oauth_state", "auth_pwd_reset", "auth_2fa_bypass", "auth_session_fix",
    "auth_jwt_none", "auth_jwt_alg",
})
TARGET_KEYS = frozenset({"url", "target", "host", "domain", "check_url", "protected_url", "redirect_uri", "urls"})


@dataclass(frozen=True)
class PolicyDecision:
    tool: str
    allowed: bool
    reason: str
    admitted_calls: int


@dataclass(frozen=True)
class RequestDecision:
    method: str
    allowed: bool
    reason: str
    admitted_requests: int


class ExecutionPolicy:
    """Thread-safe, explicit tool allowlist with one-use exact-argument approvals."""

    def __init__(
        self, *, targets: tuple[str, ...], allowed_tools: frozenset[str],
        mode: PolicyMode = PolicyMode.BOUNDED, excludes: tuple[str, ...] = (),
        max_calls: int = 100, duration_seconds: float = 900, max_requests: int = 1000,
        clock: Callable[[], float] = time.monotonic,
        window_start: float | None = None, window_end: float | None = None,
        wall_clock: Callable[[], float] = time.time,
    ):
        if not targets or any(not isinstance(target, str) for target in targets):
            raise ValueError("Explicit valid target scope required")
        for rule in (*targets, *excludes):
            if not isinstance(rule, str) or not target_matches(rule[2:] if rule.startswith("*.") else rule, rule):
                raise ValueError("Invalid scope rule")
        if not allowed_tools or any(not isinstance(tool, str) or not tool.isidentifier() for tool in allowed_tools):
            raise ValueError("Explicit tool allowlist required")
        if type(max_calls) is not int or max_calls < 1 or not math.isfinite(duration_seconds) or duration_seconds <= 0:
            raise ValueError("Positive finite call and duration budgets required")
        if type(max_requests) is not int or max_requests < 1:
            raise ValueError("Positive integer request budget required")
        if (window_start is None) != (window_end is None):
            raise ValueError("Both test window boundaries are required")
        if window_start is not None and window_end is not None:
            if (type(window_start) not in (int, float) or type(window_end) not in (int, float)
                    or not math.isfinite(window_start) or not math.isfinite(window_end)
                    or window_start < 0 or window_end <= window_start):
                raise ValueError("Invalid test window")
        self.targets = tuple(targets)
        self.excludes = tuple(excludes)
        self.allowed_tools = frozenset(allowed_tools)
        self.mode = PolicyMode(mode)
        self.max_calls = max_calls
        self.duration_seconds = duration_seconds
        self.max_requests = max_requests
        self.window_start = window_start
        self.window_end = window_end
        self._wall_clock = wall_clock
        self._clock = clock
        self._started = clock()
        self._lock = threading.Lock()
        self._calls = 0
        self._requests = 0
        self._stopped = False
        self._approvals: Counter[str] = Counter()
        self._decisions: deque[PolicyDecision] = deque(maxlen=1000)
        self._request_decisions: deque[RequestDecision] = deque(maxlen=1000)
        self._journal = None
        self._journal_failed = False
        self._failed_results = 0
        self._result_count = 0

    def bind_journal(self, journal, initialize: Callable[[dict], None] | None = None) -> None:
        """Bind durable admission storage before this policy is used by an engine."""
        with self._lock:
            if self._journal is not None or self._journal_failed:
                raise ValueError("Policy already has a session journal")
            if initialize is not None:
                initialize(self._export_state(time.time))
            self._journal = journal

    def close_journal(self) -> None:
        with self._lock:
            self._journal_failed = True
            if self._journal is not None:
                self._journal.close()
                self._journal = None

    def _persist(self, *, calls: int, requests: int, stopped: bool) -> None:
        if self._journal_failed:
            raise RuntimeError("Policy journal is unavailable")
        if self._journal is not None:
            try:
                state = self._export_state(time.time)
                state.update(calls=calls, requests=requests, stopped=stopped)
                self._journal.append(state)
            except Exception:
                self._journal_failed = True
                raise

    @staticmethod
    def _approval_key(tool: str, args: dict) -> str:
        serialized = json.dumps([tool, args], sort_keys=True, allow_nan=False)
        return hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    def approve(self, tool: str, args: dict) -> None:
        """Operator API; one approval admits one call with exactly these arguments."""
        key = self._approval_key(tool, args)
        with self._lock:
            self._approvals[key] += 1

    def stop(self) -> None:
        with self._lock:
            self._persist(calls=self._calls, requests=self._requests, stopped=True)
            self._audit({"kind": "control", "action": "stop"})
            self._stopped = True

    def admit(self, tool: str, args: dict, *, stopped: bool = False, paused: bool = False) -> PolicyDecision:
        with self._lock:
            return self._admit_locked(tool, args, stopped, paused)

    def admit_operator_approved(self, tool: str, args: dict, *, stopped=False, paused=False) -> PolicyDecision:
        """Consume a fresh operator answer atomically, leaving no deferred approval."""
        with self._lock:
            key = self._approval_key(tool, args)
            previous = self._approvals[key]
            self._approvals[key] += 1
            try:
                return self._admit_locked(tool, args, stopped, paused)
            finally:
                # A pause, expired budget or failed durable write cannot leave a ticket.
                if self._approvals[key] > previous:
                    self._approvals[key] -= 1

    def _admit_locked(self, tool, args, stopped, paused) -> PolicyDecision:
        reason = self._deny_reason(tool, args, stopped, paused)
        if not reason:
            self._persist(calls=self._calls + 1, requests=self._requests, stopped=self._stopped)
            if self.mode == PolicyMode.APPROVED:
                self._approvals[self._approval_key(tool, args)] -= 1
            self._calls += 1
        decision = PolicyDecision(tool, not reason, reason or "allowed", self._calls)
        self._audit({"kind": "tool_decision", "tool": tool, "allowed": decision.allowed,
                     "reason": decision.reason, "calls": self._calls})
        self._decisions.append(decision)
        return decision

    def _operator_denial(self, tool, reason) -> PolicyDecision:
        with self._lock:
            decision = PolicyDecision(tool, False, reason, self._calls)
            self._audit({"kind": "tool_decision", "tool": tool, "allowed": False,
                         "reason": reason, "calls": self._calls})
            self._decisions.append(decision)
            return decision

    def _audit(self, event):
        if self._journal is not None and not self._journal_failed:
            try:
                self._journal.record_event(event)
            except Exception:
                self._journal_failed = True
                raise

    def record_result(self, tool, success):
        with self._lock:
            self._result_count += 1
            if not success:
                self._failed_results += 1
            self._audit({"kind": "tool_result", "tool": tool, "success": bool(success),
                         "calls": self._calls, "requests": self._requests})

    def summary(self):
        with self._lock:
            failed = self._failed_results
            results = self._result_count
            if self._journal is not None and not self._journal_failed:
                results, failed = self._journal.result_counts()
            pending = max(0, self._calls - results)
            return {"mode": self.mode.value, "calls": self._calls, "requests": self._requests,
                    "max_calls": self.max_calls, "max_requests": self.max_requests,
                    "status": "incomplete" if failed or pending or self._stopped or self._journal_failed else "completed_profile_actions",
                    "failed_results": failed, "pending_results": pending, "journal_available": not self._journal_failed}

    def _deny_reason(self, tool: str, args: dict, stopped: bool, paused: bool) -> str:
        if self._stopped or stopped:
            return "stopped"
        if self._journal_failed:
            return "journal_unavailable"
        if paused:
            return "paused"
        window_error = self._window_error()
        if window_error:
            return window_error
        if self._clock() - self._started >= self.duration_seconds:
            return "time_budget_exhausted"
        if self._calls >= self.max_calls:
            return "call_budget_exhausted"
        if tool not in self.allowed_tools:
            return "tool_not_allowed"
        if not isinstance(args, dict):
            return "invalid_arguments"
        targets = []
        for key in TARGET_KEYS & args.keys():
            value = args[key]
            if isinstance(value, str) and value:
                targets.extend(value.replace(",", " ").split() if key == "urls" else [value])
            elif isinstance(value, list) and value and all(isinstance(item, str) and item for item in value):
                targets.extend(value)
            elif value not in (None, ""):
                return "invalid_target"
        if not targets and tool not in LOCAL_TOOLS:
            return "target_required"
        for target in targets:
            if any(target_matches(target, rule) for rule in self.excludes) or not any(target_matches(target, rule) for rule in self.targets):
                return "out_of_scope"
        if self.mode == PolicyMode.OBSERVE and tool not in READ_TOOLS | LOCAL_TOOLS:
            return "observation_mode"
        if self.mode == PolicyMode.BOUNDED and tool in HIGH_IMPACT_TOOLS:
            return "operator_approval_required"
        if self.mode == PolicyMode.APPROVED:
            try:
                if not self._approvals[self._approval_key(tool, args)]:
                    return "operator_approval_required"
            except (ValueError, TypeError):
                return "invalid_arguments"
        return ""

    def snapshot(self) -> tuple[PolicyDecision, ...]:
        with self._lock:
            return tuple(self._decisions)

    def continuation_error(self, target: str | None = None, *, stopped: bool = False, paused: bool = False) -> str | None:
        """Recheck an admitted operation without spending another call/approval."""
        with self._lock:
            return self._continuation_error(target, stopped, paused)

    def _continuation_error(self, target: str | None, stopped: bool, paused: bool) -> str | None:
        if self._stopped or stopped:
            return "stopped"
        if self._journal_failed:
            return "journal_unavailable"
        if paused:
            return "paused"
        window_error = self._window_error()
        if window_error:
            return window_error
        if self._clock() - self._started >= self.duration_seconds:
            return "time_budget_exhausted"
        if target is not None and (
            any(target_matches(target, rule) for rule in self.excludes)
            or not any(target_matches(target, rule) for rule in self.targets)
        ):
            return "out_of_scope"
        return None

    def _window_error(self) -> str | None:
        if self.window_start is None or self.window_end is None:
            return None
        now = self._wall_clock()
        if type(now) not in (int, float) or not math.isfinite(now):
            return "invalid_wall_clock"
        if now < self.window_start or now >= self.window_end:
            return "outside_test_window"
        return None

    def admit_request(self, target: str, method: str, *, stopped: bool = False, paused: bool = False) -> RequestDecision:
        """Reserve one request on integrated transports, before performing I/O."""
        with self._lock:
            valid = isinstance(target, str) and bool(target) and isinstance(method, str) and bool(method) and len(method) <= 32 and all(char in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-" for char in method)
            reason = self._continuation_error(target, stopped, paused) if valid else "invalid_request"
            method = method.upper() if valid else "INVALID"
            if not reason and self.mode == PolicyMode.OBSERVE and method not in {"GET", "HEAD"}:
                reason = "observation_mode"
            if not reason and self._requests >= self.max_requests:
                reason = "request_budget_exhausted"
            if not reason:
                self._persist(calls=self._calls, requests=self._requests + 1, stopped=self._stopped)
                self._requests += 1
            decision = RequestDecision(method, not reason, reason or "allowed", self._requests)
            self._audit({"kind": "request_decision", "method": method, "allowed": decision.allowed,
                         "reason": decision.reason, "requests": self._requests})
            self._request_decisions.append(decision)
            return decision

    def request_snapshot(self) -> tuple[RequestDecision, ...]:
        with self._lock:
            return tuple(self._request_decisions)

    def export_state(self, *, wall_clock: Callable[[], float] = time.time) -> dict:
        """Checkpoint configuration/usage only; never persist approvals or arguments."""
        with self._lock:
            return self._export_state(wall_clock)

    def _export_state(self, wall_clock: Callable[[], float]) -> dict:
        elapsed = self._clock() - self._started
        saved_at = wall_clock()
        if not math.isfinite(elapsed) or elapsed < 0 or not math.isfinite(saved_at):
            raise ValueError("Invalid checkpoint clock")
        state = {
            "schema_version": 2 if self.window_start is not None else 1, "targets": list(self.targets),
            "excludes": list(self.excludes), "allowed_tools": sorted(self.allowed_tools),
            "mode": self.mode.value, "max_calls": self.max_calls,
            "max_requests": self.max_requests, "duration_seconds": self.duration_seconds,
            "calls": self._calls, "requests": self._requests,
            "elapsed_seconds": elapsed, "saved_at": saved_at, "stopped": self._stopped,
        }
        if self.window_start is not None:
            state["window_start"] = self.window_start
            state["window_end"] = self.window_end
        return state

    @classmethod
    def from_state(cls, state: dict, *, clock: Callable[[], float] = time.monotonic,
                   wall_clock: Callable[[], float] = time.time) -> ExecutionPolicy:
        """Restore without replenishing budgets; downtime counts toward duration."""
        fields = {"schema_version", "targets", "excludes", "allowed_tools", "mode",
                  "max_calls", "max_requests", "duration_seconds", "calls", "requests",
                  "elapsed_seconds", "saved_at", "stopped"}
        if not isinstance(state, dict):
            raise ValueError("Invalid policy checkpoint fields")
        version = state.get("schema_version")
        if type(version) is not int or version not in (1, 2):
            raise ValueError("Unsupported policy checkpoint version")
        if version == 2:
            fields |= {"window_start", "window_end"}
        if set(state) != fields:
            raise ValueError("Invalid policy checkpoint fields")
        if version == 2 and (state["window_start"] is None or state["window_end"] is None):
            raise ValueError("Invalid checkpoint test window")
        for field in ("targets", "excludes", "allowed_tools"):
            if not isinstance(state[field], list) or any(not isinstance(v, str) for v in state[field]):
                raise ValueError("Invalid policy checkpoint list")
        for field in ("max_calls", "max_requests", "calls", "requests"):
            if type(state[field]) is not int or state[field] < 0:
                raise ValueError("Invalid policy checkpoint counter")
        for field in ("duration_seconds", "elapsed_seconds", "saved_at"):
            value = state[field]
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise ValueError("Invalid policy checkpoint time")
        if type(state["stopped"]) is not bool or not isinstance(state["mode"], str):
            raise ValueError("Invalid policy checkpoint mode or stop state")
        if state["calls"] > state["max_calls"] or state["requests"] > state["max_requests"]:
            raise ValueError("Policy checkpoint exceeds configured budget")
        now = wall_clock()
        if type(now) not in (int, float) or not math.isfinite(now) or now < state["saved_at"]:
            raise ValueError("Checkpoint wall clock moved backwards")
        elapsed = state["elapsed_seconds"] + now - state["saved_at"]
        if not math.isfinite(elapsed):
            raise ValueError("Invalid policy checkpoint elapsed time")
        policy = cls(targets=tuple(state["targets"]), excludes=tuple(state["excludes"]),
                     allowed_tools=frozenset(state["allowed_tools"]), mode=PolicyMode(state["mode"]),
                     max_calls=state["max_calls"], max_requests=state["max_requests"],
                     duration_seconds=state["duration_seconds"], clock=clock, wall_clock=wall_clock,
                     window_start=state.get("window_start"), window_end=state.get("window_end"))
        policy._started -= elapsed
        policy._calls = state["calls"]
        policy._requests = state["requests"]
        policy._stopped = state["stopped"]
        return policy
