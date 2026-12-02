"""Pure engine identity work planning; persisted records contain no requests.

Baseline HTTP access observations and injection-test completion are independent.
Restored observations are historical, and never restore a live login proof.
"""

from collections.abc import Mapping
from copy import deepcopy
import re
from urllib.parse import urljoin, urlsplit, urlunsplit

from agenticscanner.infra.identity_coverage import IdentityCoverage


_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,47}\Z")
_HASH = re.compile(r"[a-f0-9]{64}\Z")
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_MAX_OPERATIONS = 5000
_MAX_OBSERVATIONS = 20000


def _validate_state(state):
    if (not isinstance(state, Mapping) or set(state) != {"schema_version", "generation", "operations", "observations"}
            or type(state["schema_version"]) is not int or state["schema_version"] != 1
            or type(state["generation"]) is not int or not 1 <= state["generation"] < 10**9
            or not isinstance(state["operations"], list) or len(state["operations"]) > _MAX_OPERATIONS
            or not isinstance(state["observations"], list) or len(state["observations"]) > _MAX_OBSERVATIONS):
        raise ValueError("Invalid identity planner checkpoint")
    operations = {}
    for operation in state["operations"]:
        if (not isinstance(operation, Mapping) or set(operation) != {"operation_id", "method"}
                or not isinstance(operation["operation_id"], str) or not _HASH.fullmatch(operation["operation_id"])
                or not isinstance(operation["method"], str) or operation["method"] not in _METHODS
                or operation["operation_id"] in operations):
            raise ValueError("Invalid or duplicate checkpoint operation")
        operations[operation["operation_id"]] = operation["method"]
    seen = set()
    for observation in state["observations"]:
        if (not isinstance(observation, Mapping)
                or set(observation) != {"generation", "operation_id", "method", "identity", "role", "status", "status_code"}
                or type(observation["generation"]) is not int or not 1 <= observation["generation"] <= state["generation"]
                or not isinstance(observation["operation_id"], str) or observation["operation_id"] not in operations
                or observation["method"] != operations[observation["operation_id"]]
                or not isinstance(observation["identity"], str) or not _LABEL.fullmatch(observation["identity"])
                or observation["role"] != observation["identity"]
                or not isinstance(observation["status"], str) or observation["status"] not in {"allowed", "denied", "error", "unverified"}):
            raise ValueError("Invalid checkpoint observation")
        code, status = observation["status_code"], observation["status"]
        if code is not None and (type(code) is not int or not 100 <= code <= 599):
            raise ValueError("Invalid checkpoint HTTP status")
        if status != "error" and (code is None or ("allowed" if 200 <= code < 300 else "denied" if code in {401, 403} else "unverified") != status):
            raise ValueError("Inconsistent checkpoint access observation")
        key = (observation["generation"], observation["operation_id"], observation["identity"])
        if key in seen:
            raise ValueError("Duplicate checkpoint observation")
        seen.add(key)
    return deepcopy(dict(state))


class EngineIdentityPlanner:
    """Plan declared operations for exactly the caller's current live identity."""

    def __init__(self, target, *, history=None, allowed=None):
        if allowed is not None and not callable(allowed):
            raise ValueError("Scope decision must be callable")
        if not isinstance(target, str):
            raise ValueError("Invalid planner target")
        try:
            parsed = urlsplit(target)
            origin = urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))
            validator = IdentityCoverage(origin, {"anonymous": {"role": "anonymous", "verified": False}},
                                         [{"url": target, "method": "GET", "expected_access": {"anonymous": "unknown"}}])
            validator.operation_id(target, "GET")
        except (ValueError, TypeError):
            raise ValueError("Invalid planner target") from None
        self._target, self._origin, self._allowed = target, origin, allowed
        saved = _validate_state(history) if history is not None else None
        if saved and saved["generation"] >= 10**9 - 1:
            raise ValueError("Identity planner generation limit reached")
        self.generation = saved["generation"] + 1 if saved else 1
        self._known_operations = {row["operation_id"]: row["method"] for row in saved["operations"]} if saved else {}
        self._observations = saved["observations"] if saved else []
        self._bindings = {}
        self._coverage = None
        self._identity = None
        self._role = "user"
        self._auth_configured = True
        self._skipped = {"invalid_operation": 0, "outside_scope": 0}

    @property
    def current_identity(self):
        return self._identity

    def activate(self, *, active_identity=None, auth_configured=False):
        if type(auth_configured) is not bool:
            raise ValueError("Authentication state must be boolean")
        if active_identity is not None and (not isinstance(active_identity, Mapping)
                or set(active_identity) != {"role", "verified"}
                or type(active_identity["verified"]) is not bool
                or not isinstance(active_identity["role"], str) or not _LABEL.fullmatch(active_identity["role"])):
            raise ValueError("Invalid live identity proof")
        if not auth_configured:
            if active_identity and active_identity["verified"] and active_identity["role"] != "anonymous":
                raise ValueError("Authenticated identity requires configured authentication")
            identity, role = "anonymous", "anonymous"
        else:
            role = active_identity["role"] if active_identity else "user"
            if role == "anonymous":
                raise ValueError("Configured authentication requires an authenticated role label")
            identity = role if active_identity and active_identity["verified"] else None
        self._auth_configured, self._identity, self._role = auth_configured, identity, role
        self._rebuild()
        return self.report()

    def _validator(self, url, method):
        return IdentityCoverage(self._origin, {"anonymous": {"role": "anonymous", "verified": False}},
                                [{"url": url, "method": method, "expected_access": {"anonymous": "unknown"}}])

    def discover(self, urls, forms):
        if not isinstance(urls, list) or not isinstance(forms, list) or len(urls) + len(forms) > _MAX_OPERATIONS:
            raise ValueError("Discovery requires bounded URL and form lists")
        candidates = [(url, "GET") for url in urls]
        for form in forms:
            if not isinstance(form, Mapping) or not isinstance(form.get("url", form.get("action")), str):
                self._skipped["invalid_operation"] += 1
                continue
            candidates.append((form.get("url", form.get("action")), form.get("method", "GET")))
        for value, method in candidates:
            try:
                if not isinstance(value, str) or not value:
                    raise ValueError("Invalid discovery URL")
                url = urljoin(self._target, value)
                validator = self._validator(url, method)
                operation_id = validator.operation_id(url, method)
            except (ValueError, TypeError):
                self._skipped["invalid_operation"] += 1
                continue
            if self._allowed is not None:
                try:
                    in_scope = self._allowed(url) is True
                except Exception:
                    in_scope = False
                if not in_scope:
                    self._skipped["outside_scope"] += 1
                    continue
            if operation_id not in self._known_operations and len(self._known_operations) >= _MAX_OPERATIONS:
                raise ValueError("Identity planner operation limit reached")
            normalized_method = method.upper()
            self._bindings[operation_id] = (url, normalized_method)
            self._known_operations[operation_id] = normalized_method
        self._rebuild()
        return self.report()

    def _rebuild(self):
        if not self._bindings:
            self._coverage = None
            return
        identity = self._identity or "unverified_identity"
        operations = [{"url": url, "method": method, "expected_access": {identity: "unknown"}}
                      for url, method in self._bindings.values()]
        self._coverage = IdentityCoverage(self._origin,
            {identity: {"role": self._role, "verified": self._identity is not None and identity != "anonymous"}}, operations)
        if self._identity is not None:
            for observation in self._observations:
                operation_id = observation["operation_id"]
                if observation["generation"] == self.generation and observation["identity"] == self._identity and operation_id in self._bindings:
                    url, method = self._bindings[operation_id]
                    self._coverage.record(self._identity, url, method, status_code=observation["status_code"], error=observation["status"] == "error")

    def operation_id(self, url, method):
        if self._coverage is None:
            raise ValueError("Unknown operation")
        return self._coverage.operation_id(urljoin(self._target, url), method)

    def eligible(self, url, method):
        if self._identity is None:
            return False
        try:
            operation_id = self.operation_id(url, method)
        except (ValueError, TypeError):
            return False
        if self._allowed is not None:
            try:
                if self._allowed(self._bindings[operation_id][0]) is not True:
                    return False
            except Exception:
                return False
        return operation_id in self._bindings

    def pending(self):
        return [] if self._coverage is None or self._identity is None else [
            {**cell, "generation": self.generation} for cell in self._coverage.worklist()
            if self.eligible(*self._bindings[cell["operation_id"]])]

    def observe(self, identity, url, method, status_code, error=False):
        if identity != self._identity or not self.eligible(url, method):
            raise ValueError("No eligible live identity operation")
        if len(self._observations) >= _MAX_OBSERVATIONS:
            raise ValueError("Identity planner observation limit reached")
        cell = self._coverage.record(identity, urljoin(self._target, url), method, status_code=status_code, error=error)
        self._observations.append({"generation": self.generation,
            **{key: cell[key] for key in ("operation_id", "method", "identity", "role", "status", "status_code")}})
        return {**cell, "generation": self.generation}

    def export_state(self):
        return deepcopy({"schema_version": 1, "generation": self.generation,
            "operations": [{"operation_id": key, "method": value} for key, value in sorted(self._known_operations.items())],
            "observations": sorted(self._observations, key=lambda row: (row["generation"], row["operation_id"], row["identity"]))})

    def report(self):
        cells = [{**cell, "generation": self.generation} for cell in self._coverage.report()["cells"]] if self._coverage else []
        return {"schema_version": 1, "generation": self.generation,
                "current_identity": self._identity, "auth_configured": self._auth_configured,
                "cells": cells, "pending_cells": len(self.pending()),
                "historical_observations": deepcopy([row for row in self._observations
                    if row["generation"] < self.generation or row["identity"] != self._identity
                    or row["operation_id"] not in self._bindings]),
                "skipped": dict(self._skipped),
                "identity_proof_independently_verified": False}
