"""Native API metadata/observation bridge. Importing a spec never sends requests."""
from copy import deepcopy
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


def _origin(url):
    parsed = urlsplit(url)
    host = (parsed.hostname or "").encode("idna").decode("ascii").lower()
    return parsed.scheme, host, parsed.port or (443 if parsed.scheme == "https" else 80)


def record_api_audit(executor, bound_context, result, operations):
    if identity_context(executor)["fingerprint"] != bound_context["fingerprint"]:
        return False
    models = getattr(executor, "_api_coverage_models", {})
    if not models:
        return True
    if getattr(executor, "_api_identity_fingerprint", None) != bound_context["fingerprint"]:
        executor._api_identity_generation = getattr(executor, "_api_identity_generation", 0) + 1
        executor._api_identity_fingerprint = bound_context["fingerprint"]
    identity = (f"{bound_context['role']}_g{executor._api_identity_generation}"
                if bound_context["auth_configured"] else "anonymous")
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
            stamp = (key, point["operation_id"], identity, target_verified)
            if stamp in seen:
                continue
            model.observe(operation["url"], operation["method"], point.get("baseline_status", 0),
                          error=failed_baseline or point.get("baseline_error", False),
                          identity=identity, identity_verified=target_verified)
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
