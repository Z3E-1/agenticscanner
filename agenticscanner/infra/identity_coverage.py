"""Validated identity/operation observations. No I/O or vulnerability inference."""

from collections import Counter
from collections.abc import Mapping
from copy import deepcopy
import hashlib
import ipaddress
import posixpath
import re
import threading
from urllib.parse import unquote, urlsplit, urlunsplit


_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_ACCESS = frozenset({"allowed", "denied", "unknown"})
_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,47}\Z")


def identity_operation_id(url, method):
    """Shared opaque operation reference used by native HTTP observations."""
    canonical, _origin = _url(url)
    return hashlib.sha256((_method(method) + "\0" + canonical).encode()).hexdigest()


def _url(value):
    if (not isinstance(value, str) or not value or len(value) > 8192
            or any(ord(char) <= 32 or ord(char) == 127 for char in value) or "\\" in value):
        raise ValueError("Invalid operation URL")
    try:
        parsed = urlsplit(value)
        if (parsed.scheme not in {"http", "https"} or not parsed.hostname or parsed.fragment
                or parsed.username is not None or parsed.password is not None):
            raise ValueError("Invalid operation URL")
        port = parsed.port
        if port is None:
            port = 443 if parsed.scheme == "https" else 80
        if not 1 <= port <= 65535:
            raise ValueError("Invalid operation URL")
        host = parsed.hostname.lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            host = host.encode("idna").decode("ascii")
            if len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split(".")):
                raise ValueError("Invalid operation URL")
            authority = host
        else:
            host = str(address)
            authority = "[" + host + "]" if address.version == 6 else host
        if port != (443 if parsed.scheme == "https" else 80):
            authority += ":" + str(port)
        path = parsed.path or "/"
        if (re.search(r"%(?![0-9A-Fa-f]{2})", path)
                or re.search(r"%(?:2f|5c|25)", path, re.I)
                or any(ord(char) < 32 or ord(char) == 127 for char in unquote(path, errors="strict"))):
            raise ValueError("Ambiguous operation path")
        # Normalize unreserved encoded characters and dot segments for cell keys.
        path = re.sub(r"%([0-9A-Fa-f]{2})", lambda match: chr(int(match[1], 16))
                      if re.fullmatch(r"[A-Za-z0-9_.~-]", chr(int(match[1], 16))) else match[0].upper(), path)
        trailing = path.endswith("/")
        path = posixpath.normpath("/" + path.lstrip("/"))
        if trailing and path != "/":
            path += "/"
        return urlunsplit((parsed.scheme, authority, path, parsed.query, "")), (parsed.scheme, host, port)
    except (ValueError, UnicodeError):
        raise ValueError("Invalid operation URL") from None


def _method(value):
    if not isinstance(value, str) or value.upper() not in _METHODS:
        raise ValueError("Unsupported operation method")
    return value.upper()


class IdentityCoverage:
    """One-use observations for a caller-declared matrix of expected access.

    Identity verification is supplied by the caller; this class cannot attest it.
    Reports contain opaque operation IDs rather than request URLs or path values.
    """

    def __init__(self, origin, identities, operations):
        canonical_origin, self._origin = _url(origin)
        parsed_origin = urlsplit(canonical_origin)
        if parsed_origin.path != "/" or parsed_origin.query:
            raise ValueError("Expected an origin without path or query")
        if not isinstance(identities, Mapping) or not identities:
            raise ValueError("Explicit identities are required")
        self._identities = {}
        for name, identity in identities.items():
            if (not isinstance(name, str) or not _LABEL.fullmatch(name)
                    or not isinstance(identity, Mapping) or set(identity) != {"verified", "role"}
                    or type(identity["verified"]) is not bool or not isinstance(identity["role"], str)
                    or not _LABEL.fullmatch(identity["role"])
                    or (name == "anonymous") != (identity["role"] == "anonymous")):
                raise ValueError("Invalid identity proof metadata")
            self._identities[name] = dict(identity)
        if not isinstance(operations, list) or not operations:
            raise ValueError("Explicit operations are required")
        self._operations = {}
        self._cells = {}
        self._recorded = set()
        self._lock = threading.RLock()
        for operation in operations:
            if not isinstance(operation, Mapping) or set(operation) != {"url", "method", "expected_access"}:
                raise ValueError("Invalid operation definition")
            url, operation_origin = _url(operation["url"])
            method = _method(operation["method"])
            expected = operation["expected_access"]
            if operation_origin != self._origin:
                raise ValueError("Operation must share the declared origin")
            if (not isinstance(expected, Mapping) or set(expected) != set(self._identities)
                    or any(not isinstance(value, str) or value not in _ACCESS for value in expected.values())):
                raise ValueError("Each identity requires an explicit access expectation")
            key = (url, method)
            if key in self._operations:
                raise ValueError("Duplicate operation")
            operation_id = identity_operation_id(url, method)
            self._operations[key] = operation_id
            for name, identity in self._identities.items():
                eligible = name == "anonymous" or identity["verified"]
                self._cells[(name, operation_id)] = {
                    "operation_id": operation_id, "method": method, "identity": name,
                    "role": identity["role"], "identity_verified": identity["verified"],
                    "status": "not_attempted", "reason": "not_attempted" if eligible else "identity_unverified",
                    "status_code": None, "expected_access": expected[name], "expectation_match": None,
                }

    def operation_id(self, url, method):
        normalized, origin = _url(url)
        key = (normalized, _method(method))
        if origin != self._origin or key not in self._operations:
            raise ValueError("Unknown operation")
        return self._operations[key]

    def worklist(self):
        """Return eligible unrecorded cells only; never includes request values."""
        with self._lock:
            return deepcopy(sorted((cell for key, cell in self._cells.items()
                                    if key not in self._recorded and cell["reason"] != "identity_unverified"),
                                   key=lambda cell: (cell["operation_id"], cell["identity"])))

    def record(self, identity, url, method, *, status_code=None, error=False, covered=True):
        operation_id = self.operation_id(url, method)
        if not isinstance(identity, str) or identity not in self._identities:
            raise ValueError("Unknown identity")
        if type(error) is not bool or type(covered) is not bool:
            raise ValueError("Observation flags must be booleans")
        if type(status_code) is int and status_code == 0 and error:
            status_code = None
        if status_code is not None and (type(status_code) is not int or not 100 <= status_code <= 599):
            raise ValueError("Invalid observed HTTP status")
        if not covered and (status_code is not None or error):
            raise ValueError("An unattempted cell cannot contain an HTTP observation")
        if covered and status_code is None and not error:
            raise ValueError("An attempted cell requires a status or explicit error")
        key = (identity, operation_id)
        with self._lock:
            if key in self._recorded:
                raise ValueError("Cell already recorded")
            cell = self._cells[key]
            if cell["reason"] == "identity_unverified":
                raise ValueError("Unverified identity cannot record a request")
            self._recorded.add(key)
            if not covered:
                cell["reason"] = "explicitly_not_attempted"
            elif error:
                cell.update(status="error", reason="request_error", status_code=status_code)
            else:
                if 200 <= status_code < 300:
                    status, reason = "allowed", "http_success"
                elif status_code in {401, 403}:
                    status, reason = "denied", "explicit_http_denial"
                else:
                    status, reason = "unverified", "redirect_unverified" if 300 <= status_code < 400 else "inconclusive_http_status"
                cell.update(status=status, reason=reason, status_code=status_code)
                if status in {"allowed", "denied"} and cell["expected_access"] != "unknown":
                    cell["expectation_match"] = status == cell["expected_access"]
            return deepcopy(cell)

    def report(self):
        with self._lock:
            cells = deepcopy(sorted(self._cells.values(), key=lambda cell: (cell["operation_id"], cell["identity"])))
        counts = Counter(cell["status"] for cell in cells)
        matches = [cell["expectation_match"] for cell in cells if cell["expectation_match"] is not None]
        return {"schema_version": 1, "evidence_kind": "caller_supplied_identity_observations",
                "identity_proof_independently_verified": False,
                "cells": cells, "summary": {
                    "total_cells": len(cells),
                    "status_counts": {name: counts[name] for name in ("not_attempted", "allowed", "denied", "error", "unverified")},
                    "attempted_cells": len(cells) - counts["not_attempted"],
                    "not_attempted_cells": counts["not_attempted"],
                    "expectations_evaluated": len(matches), "expectations_matched": sum(matches),
                    "expectations_mismatched": len(matches) - sum(matches),
                }}
