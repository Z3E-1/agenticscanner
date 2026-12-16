"""Native API metadata/observation bridge. Importing a spec never sends requests."""
from copy import deepcopy
from contextlib import contextmanager
import hashlib
import json
from urllib.parse import urlsplit

from agenticscanner.infra.api_coverage import ApiCoverage
from agenticscanner.infra.identity_coverage import identity_operation_id
from agenticscanner.infra.identity_session import identity_context


def parse_api_spec_json(text):
    if not isinstance(text, str) or len(text) > 2_000_000:
        raise ValueError("Invalid API contract size")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate API contract field")
            result[key] = value
        return result
    def invalid_constant(_value):
        raise ValueError("Invalid API contract number")
    try:
        return json.loads(text, object_pairs_hook=unique, parse_constant=invalid_constant)
    except (RecursionError, json.JSONDecodeError) as exc:
        raise ValueError("Invalid API contract JSON") from None


def register_api_spec(executor, spec, base_url):
    scope = getattr(executor, "_check_scope", None)
    model = ApiCoverage(spec, base_url, allowed=(lambda url: scope({"url": url}) is None) if scope else None)
    models = getattr(executor, "_api_coverage_models", None)
    if models is None:
        models = executor._api_coverage_models = {}
    base_id = identity_operation_id(base_url.rstrip("/"), "GET")
    key = hashlib.sha256((base_id + "\0" + model.spec_sha256).encode()).hexdigest()
    if len(models) >= 30 and key not in models:
        raise ValueError("API specification limit reached")
    models.setdefault(key, model)
    origins = getattr(executor, "_api_coverage_origins", None)
    if origins is None:
        origins = executor._api_coverage_origins = {}
    origins[key] = _origin(base_url)
    return models[key].report()


def register_api_audit_coverage(executor, base_url, model):
    """Publish an executed audit's live model to the normal report/session pipeline."""
    if not isinstance(model, ApiCoverage) or not isinstance(base_url, str):
        raise ValueError("Invalid executed API coverage")
    # Validate before retaining caller-controlled state.
    ApiCoverage.historical_report(model.export_state())
    models = getattr(executor, "_api_coverage_models", None)
    if models is None:
        models = executor._api_coverage_models = {}
    origins = getattr(executor, "_api_coverage_origins", None)
    if origins is None:
        origins = executor._api_coverage_origins = {}
    base_id = identity_operation_id(base_url.rstrip("/"), "GET")
    key = hashlib.sha256((base_id + "\0" + model.spec_sha256).encode()).hexdigest()
    if len(models) >= 30 and key not in models:
        raise ValueError("API specification limit reached")
    models[key] = model
    origins[key] = _origin(base_url)
    return model.report()


def _origin(url):
    parsed = urlsplit(url)
    host = (parsed.hostname or "").encode("idna").decode("ascii").lower()
    return parsed.scheme, host, parsed.port or (443 if parsed.scheme == "https" else 80)


def _api_identity(executor, context):
    if getattr(executor, "_api_identity_fingerprint", None) != context["fingerprint"]:
        executor._api_identity_generation = getattr(executor, "_api_identity_generation", 0) + 1
        executor._api_identity_fingerprint = context["fingerprint"]
    return f"{context['role']}_g{executor._api_identity_generation}" if context["auth_configured"] else "anonymous"


def _auth_sent(executor, headers):
    if not isinstance(headers, dict):
        return False
    lowered = {}
    for name, value in headers.items():
        if not isinstance(name, str) or name.lower() in lowered:
            return False
        lowered[name.lower()] = value
    if any(lowered.get(name.lower()) != value for name, value in (getattr(executor, "_auth_headers", {}) or {}).items()):
        return False
    expected_cookies = getattr(executor, "_auth_cookies", {}) or {}
    sent = str(lowered.get("cookie", ""))
    pairs = dict(part.strip().split("=", 1) for part in sent.split(";") if "=" in part)
    return all(pairs.get(name) == str(value) for name, value in expected_cookies.items())


@contextmanager
def capture_api_runtime(executor, target, source):
    """Bind actual wrapper events to the credential epoch; retain no raw events."""
    from agenticscanner.infra.api_runtime import observe_api_events
    bound = identity_context(executor, target)
    summary = {"observed": 0, "errors": 0, "incomplete": False}
    def receive(kind, event):
        if identity_context(executor)["fingerprint"] != bound["fingerprint"]:
            summary["incomplete"] = True
            return
        try:
            if kind == "contract":
                register_api_spec(executor, event["document"], event["base_url"])
                return
            summary["observed"] += 1
            summary["errors"] += int(event["error"])
            summary["incomplete"] |= event["error"]
            if not isinstance(event["method"], str) or event["method"] != event["method"].upper():
                raise ValueError("Noncanonical HTTP method")
            context = identity_context(executor, event["url"])
            verified = context["verified"] and _auth_sent(executor, event["headers"])
            identity = _api_identity(executor, bound)
            if not bound["auth_configured"] and any(str(name).lower() in {
                    "authorization", "cookie", "proxy-authorization", "x-api-key"} for name in event["headers"]):
                identity, verified = "unverified_identity", False
            seen = getattr(executor, "_api_observed", None)
            if seen is None:
                seen = executor._api_observed = set()
            for key, model in getattr(executor, "_api_coverage_models", {}).items():
                if _origin(event["url"]) != executor._api_coverage_origins[key]:
                    continue
                # Supplied headers are positive evidence; curl adds defaults.
                model.assess_request(event["url"], event["method"], headers=event["headers"],
                                     body=event["body"], headers_complete=False)
                stamp = (key, identity_operation_id(event["url"], event["method"]), identity,
                         verified, source, event["status_code"], event["error"])
                if stamp not in seen:
                    model.observe(event["url"], event["method"], event["status_code"],
                        error=event["error"], identity=identity, identity_verified=verified, source=source)
                    seen.add(stamp)
        except (ValueError, TypeError, KeyError):
            summary["incomplete"] = True
    with observe_api_events(receive):
        try:
            yield summary
        finally:
            if identity_context(executor)["fingerprint"] != bound["fingerprint"]:
                summary["incomplete"] = True


def record_api_audit(executor, bound_context, result, operations):
    if identity_context(executor)["fingerprint"] != bound_context["fingerprint"]:
        return False
    models = getattr(executor, "_api_coverage_models", {})
    if not models:
        return True
    identity = _api_identity(executor, bound_context)
    index = {}
    for operation in operations:
        try:
            index.setdefault(identity_operation_id(operation["url"], operation["method"]), []).append(operation)
        except (KeyError, TypeError, ValueError):
            continue
    seen = getattr(executor, "_api_observed", None)
    if seen is None:
        seen = executor._api_observed = set()
    for key, model in models.items():
        scoped = {operation_id: candidates for operation_id, candidates in index.items()
                  if _origin(candidates[0]["url"]) == executor._api_coverage_origins[key]}
        for candidates in scoped.values():
            for operation in candidates:
                if operation.get("observed") is True:
                    model.discover(operation["url"], operation["method"])
        for point in result.get("coverage", {}).get("active", {}).get("points", []):
            candidates = scoped.get(point.get("operation_id"), [])
            failed_baseline = point.get("reason") == "baseline_failed"
            if not candidates or "baseline_status" not in point and not failed_baseline:
                continue
            matched = [candidate for candidate in candidates if point.get("request_id") is not None
                       and candidate.get("request_id") == point["request_id"]]
            if len(matched) == 1:
                operation = matched[0]
            elif not matched and len(candidates) == 1 and "request_id" not in candidates[0]:
                operation = candidates[0]  # Older callers have no shape metadata.
            else:
                # Body/header provenance is ambiguous; retain only the URL/method.
                operation = {"url": candidates[0]["url"], "method": candidates[0]["method"]}
            model.assess_request(operation["url"], operation["method"],
                headers=operation.get("headers"), body=operation.get("body"),
                body_complete="body" in operation)
            target_verified = identity_context(executor, operation["url"])["verified"]
            code = point.get("baseline_status", 0)
            error = failed_baseline or point.get("baseline_error", False)
            stamp = (key, point["operation_id"], identity, target_verified, "web_audit", code, error)
            if stamp in seen:
                continue
            model.observe(operation["url"], operation["method"], point.get("baseline_status", 0),
                          error=failed_baseline or point.get("baseline_error", False),
                          identity=identity, identity_verified=target_verified, source="web_audit")
            seen.add(stamp)
    return True


def restore_api_history(executor, states):
    if not isinstance(states, list) or len(states) > 100:
        raise ValueError("Invalid API coverage history")
    for state in states:
        ApiCoverage.historical_report(state)
    executor._api_coverage_history = deepcopy(states)
    executor._api_coverage_models = {}
    executor._api_coverage_origins = {}
    executor._api_observed = set()
    executor._api_identity_fingerprint = None
    executor._api_identity_generation = 0


def export_api_history(executor):
    states = deepcopy(getattr(executor, "_api_coverage_history", []))
    states.extend(model.export_state() for model in getattr(executor, "_api_coverage_models", {}).values())
    if len(states) > 100:
        raise ValueError("API coverage history limit reached")
    for state in states:
        ApiCoverage.historical_report(state)
    return states


def api_coverage_report(executor):
    return {"schema_version": 1,
        "current": [model.report() for model in getattr(executor, "_api_coverage_models", {}).values()],
        "historical": [ApiCoverage.historical_report(state) for state in getattr(executor, "_api_coverage_history", [])],
        "historical_specs_require_reimport": bool(getattr(executor, "_api_coverage_history", []))}
