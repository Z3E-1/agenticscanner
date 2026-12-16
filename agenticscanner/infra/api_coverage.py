"""Local OpenAPI declaration matching and caller-supplied runtime observations.

This module never executes examples or makes requests. Only bounded local
request-presence metadata references are read.
"""

from collections import Counter
from collections.abc import Mapping
from copy import deepcopy
import hashlib
import ipaddress
import json
import posixpath
import re
from urllib.parse import urljoin, urlsplit, urlunsplit

from agenticscanner.infra.identity_coverage import IdentityCoverage
from agenticscanner.infra.api_requirements import compile_requirements, assess_requirements


_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"})
_LABEL = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,47}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_MAX = 10000
_SOURCES = frozenset({"caller", "web_audit", "api_audit", "api_bola", "api_bfla", "api_ratelimit", "api_mass_assign", "api_full_scan", "api_hpp"})


def _hash(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _method(value):
    if not isinstance(value, str) or value.upper() not in _METHODS:
        raise ValueError("Unsupported API operation method")
    return value.upper()


def _url(value):
    if not isinstance(value, str):
        raise ValueError("Invalid API URL")
    try:
        parsed = urlsplit(value)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        validator = IdentityCoverage(origin, {"anonymous": {"verified": False, "role": "anonymous"}},
                                     [{"url": value, "method": "GET", "expected_access": {"anonymous": "unknown"}}])
        validator.operation_id(value, "GET")
        host = parsed.hostname.lower()
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            authority = host.encode("idna").decode("ascii")
        else:
            authority = "[" + str(address) + "]" if address.version == 6 else str(address)
        port = parsed.port
        if port is not None and port != (443 if parsed.scheme == "https" else 80):
            authority += ":" + str(port)
        path = parsed.path or "/"
        path = re.sub(r"%([0-9A-Fa-f]{2})", lambda match: chr(int(match[1], 16))
                      if re.fullmatch(r"[A-Za-z0-9_.~-]", chr(int(match[1], 16))) else match[0].upper(), path)
        trailing = path.endswith("/")
        path = posixpath.normpath("/" + path.lstrip("/"))
        if trailing and path != "/":
            path += "/"
        canonical = urlunsplit((parsed.scheme, authority, path, parsed.query, ""))
        parts = urlsplit(canonical)
        return canonical, f"{parts.scheme}://{parts.netloc}", parts.path
    except (ValueError, TypeError):
        raise ValueError("Invalid API URL") from None


def _within(path, root):
    root = root.rstrip("/")
    return not root or path == root or path.startswith(root + "/")


def _check_refs(value, depth=0):
    if depth > 64:
        raise ValueError("API schema nesting limit exceeded")
    if isinstance(value, dict):
        for key, child in value.items():
            if not isinstance(key, str):
                raise ValueError("API schema keys must be strings")
            if key == "$ref" and (not isinstance(child, str) or not child.startswith("#/")):
                raise ValueError("External API references are unsupported")
            _check_refs(child, depth + 1)
    elif isinstance(value, list):
        for child in value:
            _check_refs(child, depth + 1)


class ApiCoverage:
    def __init__(self, spec: dict, base_url: str, allowed=None):
        if not isinstance(spec, dict) or allowed is not None and not callable(allowed):
            raise ValueError("Invalid API coverage inputs")
        _check_refs(spec)
        try:
            encoded = json.dumps(spec, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError, RecursionError):
            raise ValueError("API schema must contain finite JSON values") from None
        if len(encoded) > 8 * 1024 * 1024:
            raise ValueError("API schema size limit exceeded")
        self.spec_sha256 = _hash(encoded)
        self._base, self._origin, self._base_path = _url(base_url)
        if urlsplit(self._base).query:
            raise ValueError("API base URL cannot contain query data")
        self._allowed = allowed
        if not self._in_scope(self._base):
            raise ValueError("API base URL is outside scope")
        if "openapi" in spec and "swagger" not in spec and isinstance(spec["openapi"], str) and re.fullmatch(r"3\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?", spec["openapi"]):
            self._format = "openapi3"
            servers = self._servers(spec.get("servers"))
        elif spec.get("swagger") == "2.0" and "openapi" not in spec:
            self._format = "swagger2"
            if "host" in spec:
                if not isinstance(spec["host"], str) or "/" in spec["host"] or "@" in spec["host"]:
                    raise ValueError("Invalid Swagger host")
                if _url(urlsplit(self._base).scheme + "://" + spec["host"])[1] != self._origin:
                    raise ValueError("Swagger host differs from scoped origin")
            if "schemes" in spec and (not isinstance(spec["schemes"], list) or not spec["schemes"] or any(not isinstance(value, str) or value not in {"http", "https"} for value in spec["schemes"]) or urlsplit(self._base).scheme not in spec["schemes"]):
                raise ValueError("Swagger scheme differs from scoped base")
            base_path = spec.get("basePath", self._base_path)
            if not isinstance(base_path, str) or not base_path.startswith("/"):
                raise ValueError("Invalid Swagger base path")
            servers = self._servers([{"url": self._origin + base_path}])
        else:
            raise ValueError("Expected an OpenAPI 3.x or Swagger 2.0 schema")
        paths = spec.get("paths")
        if not isinstance(paths, dict) or len(paths) > _MAX:
            raise ValueError("Invalid API paths")
        self._operations = {}
        patterns = set()
        for path, item in paths.items():
            if not isinstance(path, str) or not path.startswith("/") or len(path) > 4096 or any(char in path for char in "%?#\\") or not isinstance(item, dict) or "$ref" in item:
                raise ValueError("Invalid or unresolved API path item")
            path_servers = self._servers(item["servers"]) if "servers" in item else servers
            for name, operation in item.items():
                if name in {"parameters", "summary", "description", "servers"} or name.startswith("x-"):
                    continue
                method = _method(name)
                if not isinstance(operation, dict) or "$ref" in operation:
                    raise ValueError("Invalid or unresolved API operation")
                operation_servers = self._servers(operation["servers"]) if "servers" in operation else path_servers
                for server in operation_servers:
                    full_path = urlsplit(server).path.rstrip("/") + path
                    # Validate literal metadata without resolving path parameters.
                    literal = re.sub(r"\{[^{}]+\}", "fixture", full_path)
                    _, origin, checked_path = _url(self._origin + literal)
                    if origin != self._origin or not _within(checked_path, self._base_path) or not self._in_scope(self._origin + literal):
                        raise ValueError("Declared API operation outside scoped base")
                    tokens = re.findall(r"\{([^{}]+)\}", full_path)
                    if len(tokens) != len(set(tokens)) or any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", token) for token in tokens):
                        raise ValueError("Invalid API path template")
                    stripped = re.sub(r"\{[^{}]+\}", "", full_path)
                    if "{" in stripped or "}" in stripped or "//" in full_path or "/./" in full_path or "/../" in full_path or full_path.endswith(("/.", "/..")):
                        raise ValueError("Ambiguous API path template")
                    pattern = "^" + "[^/]+".join(re.escape(part) for part in re.split(r"\{[^{}]+\}", full_path)) + "$"
                    key = (method, pattern)
                    operation_id = _hash(method + "\0" + self._origin + full_path)
                    if operation_id in self._operations:
                        continue  # Duplicate identical server declarations add no coverage.
                    if key in patterns:
                        raise ValueError("Equivalent API templates are ambiguous")
                    patterns.add(key)
                    self._operations[operation_id] = {"operation_id": operation_id, "method": method,
                        "template": full_path,
                        "requirements": compile_requirements(spec, item, operation, self._format == "openapi3", tokens),
                        "pattern": re.compile(pattern), "specificity": (not tokens,
                            sum(bool(segment) and "{" not in segment for segment in full_path.split("/")))}
                    if len(self._operations) > _MAX:
                        raise ValueError("API operation count limit exceeded")
        self._discoveries = {}
        self._observations = {}
        self._applicability = {}

    def _in_scope(self, url):
        if self._allowed is None:
            return True
        try:
            return self._allowed(url) is True
        except Exception:
            return False

    def _servers(self, servers):
        if servers is None:
            return [self._base]
        if not isinstance(servers, list) or not servers or len(servers) > 32:
            raise ValueError("Invalid API server declarations")
        result = []
        for server in servers:
            if not isinstance(server, dict) or not isinstance(server.get("url"), str) or not server["url"] or any(char in server["url"] for char in "{}"):
                raise ValueError("Unresolved API server variables")
            url, origin, path = _url(urljoin(self._base.rstrip("/") + "/", server["url"]))
            if origin != self._origin or urlsplit(url).query or not _within(path, self._base_path) or not self._in_scope(url):
                raise ValueError("API server outside scoped base")
            result.append(url)
        return result

    def match(self, url, method):
        """Match metadata without recording discovery or a request attempt."""
        method = _method(method)
        canonical, origin, path = _url(url)
        runtime_id = _hash(method + "\0" + canonical)
        reason, operation_id = "runtime_path_not_declared", None
        if origin != self._origin or not _within(path, self._base_path) or not self._in_scope(canonical):
            reason = "outside_scoped_base"
        else:
            path_matches = [operation for operation in self._operations.values() if operation["pattern"].fullmatch(path)]
            if path_matches:
                # Concrete path precedence applies before method selection. A
                # missing method on /users/me must not fall back to /users/{id}.
                best = max(operation["specificity"] for operation in path_matches)
                path_matches = [operation for operation in path_matches if operation["specificity"] == best]
                if len({operation["pattern"].pattern for operation in path_matches}) > 1:
                    reason = "ambiguous_path_template"
                else:
                    matches = [operation for operation in path_matches if operation["method"] == method]
                    if len(matches) == 1:
                        reason, operation_id = "declared_operation", matches[0]["operation_id"]
                    else:
                        reason = "method_not_declared"
        result = {"runtime_id": runtime_id, "operation_id": operation_id, "method": method,
                  "matched": operation_id is not None, "reason": reason}
        return result

    def discover(self, url, method):
        result = self.match(url, method)
        runtime_id = result["runtime_id"]
        if runtime_id not in self._discoveries and len(self._discoveries) >= _MAX:
            raise ValueError("API discovery count limit exceeded")
        self._discoveries[runtime_id] = result
        return deepcopy(result)

    def assess_request(self, url, method, *, headers=None, body=None,
                       headers_complete=False, body_complete=True):
        """Record presence assessment only, never a discovery or HTTP attempt."""
        if type(headers_complete) is not bool or type(body_complete) is not bool:
            raise ValueError("Invalid request metadata completeness")
        match = self.match(url, method)
        if match["matched"]:
            assessment = assess_requirements(self._operations[match["operation_id"]]["requirements"], url,
                headers=headers, body=body, headers_complete=headers_complete, body_complete=body_complete)
        else:
            assessment = {"status": "unmatched", "checked": 0, "missing": 0, "unknown": 0,
                          "reasons": ["operation_unmatched"]}
        row = {**match, **assessment}
        assessment_id = _hash(json.dumps(row, sort_keys=True))
        if assessment_id not in self._applicability and len(self._applicability) >= _MAX:
            raise ValueError("API applicability count limit exceeded")
        self._applicability[assessment_id] = row
        return deepcopy(row)

    def observe(self, url, method, status_code, error=False, identity="anonymous", identity_verified=False, source="caller"):
        if not isinstance(source, str) or source not in _SOURCES:
            raise ValueError("Invalid API observation source")
        if not isinstance(identity, str) or not _LABEL.fullmatch(identity) or type(identity_verified) is not bool or type(error) is not bool:
            raise ValueError("Invalid API identity observation")
        if type(status_code) is int and status_code == 0 and error:
            status_code = None
        if status_code is not None and (type(status_code) is not int or not 100 <= status_code <= 599) or status_code is None and not error:
            raise ValueError("Invalid observed HTTP status")
        if len(self._observations) >= _MAX:
            raise ValueError("API observation count limit exceeded")
        discovery = self.discover(url, method)
        identity_verified = identity_verified if identity != "anonymous" else False
        key = (discovery["runtime_id"], identity, identity_verified, source, status_code, error)
        if key in self._observations:
            raise ValueError("API identity/runtime observation already recorded")
        if error:
            status, reason = "error", "request_error"
        elif identity != "anonymous" and not identity_verified:
            status, reason = "unverified", "identity_unverified"
        elif 200 <= status_code < 300:
            status, reason = "allowed", "http_success"
        elif status_code in {401, 403}:
            status, reason = "denied", "explicit_http_denial"
        elif status_code == 404:
            status, reason = "not_found", "http_not_found"
        elif status_code == 405:
            status, reason = "method_not_allowed", "http_method_not_allowed"
        else:
            status, reason = "unverified", "redirect_inconclusive" if 300 <= status_code < 400 else "http_inconclusive"
        result = {**discovery, "identity": identity, "identity_verified": identity_verified, "source": source,
                  "status_code": status_code, "status": status, "observation_reason": reason}
        self._observations[key] = result
        return deepcopy(result)

    def export_state(self):
        return {"schema_version": 3, "spec_sha256": self.spec_sha256,
                "request_applicability": deepcopy(sorted(self._applicability.values(), key=lambda row: json.dumps(row, sort_keys=True))),
                "operations": [{"operation_id": key, "method": value["method"]} for key, value in sorted(self._operations.items())],
                "discoveries": deepcopy(sorted(self._discoveries.values(), key=lambda row: row["runtime_id"])),
                "observations": deepcopy(sorted(self._observations.values(), key=lambda row: json.dumps(row, sort_keys=True)))}

    def report(self):
        return _report(self.export_state())

    def operation_templates(self):
        """Explicit local display lookup; templates never enter coverage state."""
        return {key: value["template"] for key, value in self._operations.items()}

    @staticmethod
    def historical_report(state):
        checked = _validate_state(state)
        return {"historical": True, "eligible_for_live_coverage": False, "report": _report(checked)}


def _report(state):
    discovered = {row["operation_id"] for row in state["discoveries"] if row["matched"]}
    attempted = {row["operation_id"] for row in state["observations"] if row["matched"]}
    statuses = Counter(row["status"] for row in state["observations"])
    applicability = state.get("request_applicability", [])
    return {"schema_version": 3, "spec_sha256": state["spec_sha256"],
            "request_applicability": {"evidence_kind": "request_requirement_presence", "assessments": deepcopy(applicability),
                "status_counts": {status: sum(row["status"] == status for row in applicability)
                                  for status in ("requirements_met", "requirements_missing", "unknown", "unmatched")}},
            "evidence_kind": "caller_supplied_runtime_observations", "lab_verified": False,
            "operations": [{**row, "discovered": row["operation_id"] in discovered,
                            "attempted": row["operation_id"] in attempted} for row in state["operations"]],
            "observations": deepcopy(state["observations"]), "discoveries": deepcopy(state["discoveries"]),
            "summary": {"declared": len(state["operations"]), "discovered": len(discovered), "attempted": len(attempted),
                "declared_not_discovered": len(state["operations"]) - len(discovered),
                "declared_untested": len(state["operations"]) - len(attempted), "observed": len(state["observations"]),
                "errors": statuses["error"], "unmatched_runtime": sum(not row["matched"] for row in state["discoveries"]),
                "status_counts": {key: statuses[key] for key in ("allowed", "denied", "not_found", "method_not_allowed", "error", "unverified")}}}


def _validate_match(row, operations):
    reasons = {"declared_operation", "outside_scoped_base", "runtime_path_not_declared", "ambiguous_path_template", "method_not_declared"}
    if (not isinstance(row["runtime_id"], str) or not _HASH.fullmatch(row["runtime_id"])
            or _method(row["method"]) != row["method"] or type(row["matched"]) is not bool
            or not isinstance(row["reason"], str) or row["reason"] not in reasons
            or (row["operation_id"] is not None and (not isinstance(row["operation_id"], str) or row["operation_id"] not in operations))):
        raise ValueError("Invalid checkpoint match")
    if (row["matched"] != (row["operation_id"] is not None) or row["matched"] != (row["reason"] == "declared_operation")
            or row["matched"] and operations[row["operation_id"]] != row["method"]):
        raise ValueError("Inconsistent checkpoint match")


def _validate_state(state):
    base_fields = {"schema_version", "spec_sha256", "operations", "discoveries", "observations"}
    if (not isinstance(state, Mapping) or "schema_version" not in state
            or type(state["schema_version"]) is not int or state["schema_version"] not in (1, 2, 3)
            or set(state) != (base_fields if state["schema_version"] == 1 else base_fields | {"request_applicability"})
            or not isinstance(state["spec_sha256"], str) or not _HASH.fullmatch(state["spec_sha256"])
            or any(not isinstance(state[key], list) or len(state[key]) > _MAX for key in ("operations", "discoveries", "observations"))):
        raise ValueError("Invalid API coverage checkpoint")
    operations, discoveries, seen = {}, {}, set()
    for row in state["operations"]:
        if (not isinstance(row, dict) or set(row) != {"operation_id", "method"} or not isinstance(row["operation_id"], str)
                or not _HASH.fullmatch(row["operation_id"]) or row["operation_id"] in operations or _method(row["method"]) != row["method"]):
            raise ValueError("Invalid checkpoint declaration")
        operations[row["operation_id"]] = row["method"]
    assessments = state.get("request_applicability", [])
    if not isinstance(assessments, list) or len(assessments) > _MAX:
        raise ValueError("Invalid checkpoint applicability")
    allowed_reasons = {"unsupported_requirement", "request_metadata_missing", "required_parameter_missing",
        "required_body_missing", "media_type_mismatch", "required_body_field_missing", "request_body_unreadable", "operation_unmatched"}
    assessment_keys = {"runtime_id", "operation_id", "method", "matched", "reason", "status", "checked", "missing", "unknown", "reasons"}
    seen_assessments = set()
    for row in assessments:
        if (not isinstance(row, dict) or set(row) != assessment_keys
                or any(type(row[key]) is not int or not 0 <= row[key] <= _MAX for key in ("checked", "missing", "unknown"))
                or not isinstance(row["reasons"], list) or any(not isinstance(reason, str) or reason not in allowed_reasons for reason in row["reasons"])
                or row["reasons"] != sorted(set(row["reasons"]))):
            raise ValueError("Invalid checkpoint applicability")
        _validate_match(row, operations)
        expected = "unmatched" if not row["matched"] else "requirements_missing" if row["missing"] else "unknown" if row["unknown"] else "requirements_met"
        if (row["status"] != expected or row["missing"] > row["checked"]
                or not row["matched"] and (row["checked"] or row["missing"] or row["unknown"] or row["reasons"] != ["operation_unmatched"])
                or row["matched"] and "operation_unmatched" in row["reasons"]):
            raise ValueError("Inconsistent checkpoint applicability")
        missing_reasons = {"required_parameter_missing", "required_body_missing", "media_type_mismatch", "required_body_field_missing"}
        unknown_reasons = {"unsupported_requirement", "request_metadata_missing", "request_body_unreadable"}
        if (bool(row["missing"]) != bool(missing_reasons.intersection(row["reasons"]))
                or bool(row["unknown"]) != bool(unknown_reasons.intersection(row["reasons"]))):
            raise ValueError("Inconsistent checkpoint applicability reasons")
        fingerprint = json.dumps(row, sort_keys=True)
        if fingerprint in seen_assessments:
            raise ValueError("Duplicate checkpoint applicability")
        seen_assessments.add(fingerprint)
    fields = {"runtime_id", "operation_id", "method", "matched", "reason"}
    for row in state["discoveries"]:
        if not isinstance(row, dict) or set(row) != fields:
            raise ValueError("Invalid checkpoint discovery")
        _validate_match(row, operations)
        if row["runtime_id"] in discoveries:
            raise ValueError("Duplicate checkpoint discovery")
        discoveries[row["runtime_id"]] = row
    for row in state["observations"]:
        observation_fields = fields | {"identity", "identity_verified", "status_code", "status", "observation_reason"}
        if state["schema_version"] == 3:
            observation_fields |= {"source"}
        if (not isinstance(row, dict) or set(row) != observation_fields
                or not isinstance(row["runtime_id"], str) or row["runtime_id"] not in discoveries
                or any(row[key] != discoveries[row["runtime_id"]][key] for key in fields)
                or not isinstance(row["identity"], str) or not _LABEL.fullmatch(row["identity"])
                or type(row["identity_verified"]) is not bool or row["identity"] == "anonymous" and row["identity_verified"]):
            raise ValueError("Invalid checkpoint observation")
        if state["schema_version"] == 3 and (not isinstance(row["source"], str) or row["source"] not in _SOURCES):
            raise ValueError("Invalid checkpoint observation source")
        code, status = row["status_code"], row["status"]
        if code is not None and (type(code) is not int or not 100 <= code <= 599):
            raise ValueError("Invalid checkpoint HTTP status")
        if status == "error":
            expected = ("error", "request_error")
        elif code is None:
            raise ValueError("Missing checkpoint HTTP status")
        elif row["identity"] != "anonymous" and not row["identity_verified"]:
            expected = ("unverified", "identity_unverified")
        elif 200 <= code < 300:
            expected = ("allowed", "http_success")
        elif code in {401, 403}:
            expected = ("denied", "explicit_http_denial")
        elif code in {404, 405}:
            expected = ("not_found", "http_not_found") if code == 404 else ("method_not_allowed", "http_method_not_allowed")
        else:
            expected = ("unverified", "redirect_inconclusive" if 300 <= code < 400 else "http_inconclusive")
        if (status, row["observation_reason"]) != expected:
            raise ValueError("Inconsistent checkpoint outcome")
        key = (row["runtime_id"], row["identity"], row["identity_verified"])
        if state["schema_version"] == 3:
            key += (row["source"], code, status == "error")
        if key in seen:
            raise ValueError("Duplicate checkpoint observation")
        seen.add(key)
    return deepcopy(dict(state))
