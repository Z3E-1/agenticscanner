"""Bind advisory identity coverage to live engine state without performing I/O."""
import hashlib
import json
from urllib.parse import urlsplit

from agenticscanner.infra.auth_verification import validate_login_verification
from agenticscanner.infra.execution_policy import target_matches
from agenticscanner.infra.identity_planner import EngineIdentityPlanner


def identity_context(executor, target=None):
    cookies = getattr(executor, "_auth_cookies", {}) or {}
    headers = getattr(executor, "_auth_headers", {}) or {}
    stored = getattr(executor, "_auth_login", {}) or {}
    configured = bool(cookies or headers)
    verified = False
    role = "user" if configured else "anonymous"
    if configured and getattr(executor, "_last_authenticated", False):
        try:
            proof = validate_login_verification(stored.get("url"), stored.get("verify_url"),
                                               stored.get("success_marker"), stored.get("role", "user"))
            role, verified = proof["role"], True
        except (ValueError, AttributeError):
            pass
    # In-memory only: prevent another account with the same role inheriting observations.
    fingerprint = hashlib.sha256(json.dumps([cookies, headers, stored, verified],
        sort_keys=True, default=lambda _: "invalid-state").encode()).hexdigest()
    if target is not None and verified:
        try:
            def origin(url):
                parsed = urlsplit(url)
                return parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80)
            verified = origin(target) == origin(stored["url"])
        except (ValueError, TypeError, KeyError):
            verified = False
    if configured and role in {"anonymous", "unverified_identity"}:
        role, verified = "user", False
    return {"role": role, "verified": verified, "auth_configured": configured, "fingerprint": fingerprint}


def _allowed(engine, url):
    policy = getattr(engine.executor, "execution_policy", None)
    if policy is not None:
        return (any(target_matches(url, target) for target in policy.targets)
                and not any(target_matches(url, excluded) for excluded in policy.excludes))
    scope = getattr(engine, "_scope", None)
    if scope is not None:
        return bool(scope.is_in_scope(url))
    return bool(engine._cell_in_scope(url))


def sync_identity_planner(engine, extra_operations=None):
    context = identity_context(engine.executor, engine.target)
    planner = getattr(engine, "_identity_planner", None)
    previous = getattr(engine, "_identity_fingerprint", None)
    target = engine.target if "://" in engine.target else "http://" + engine.target
    if planner is None or previous is not None and previous != context["fingerprint"]:
        planner = EngineIdentityPlanner(target, history=planner.export_state() if planner else None,
                                        allowed=lambda url: _allowed(engine, url))
        engine._identity_planner = planner
    engine._identity_fingerprint = context["fingerprint"]
    planner.activate(active_identity={"role": context["role"], "verified": context["verified"]},
                     auth_configured=context["auth_configured"])
    kb = engine.kb
    urls = [target, *(getattr(kb, "urls_discovered", []) or [])]
    forms = []
    for form in list(getattr(kb, "forms_found", []) or []):
        if isinstance(form, dict):
            forms.append(form)
        elif isinstance(form, str) and " " in form:
            method, url = form.split(" ", 1)
            forms.append({"url": url, "method": method})
    for parameter in list(getattr(kb, "parameters_found", []) or []):
        if not isinstance(parameter, str):
            continue
        if parameter.startswith("POST ") and " -> " in parameter:
            forms.append({"url": parameter[5:].split(" -> ", 1)[0], "method": "POST"})
        elif "://" in parameter and "?" in parameter:
            urls.append(parameter)
    forms.extend(extra_operations or [])
    planner.discover(urls, forms)
    return planner


def restore_identity_history(engine, state):
    target = engine.target if "://" in engine.target else "http://" + engine.target
    engine._identity_planner = EngineIdentityPlanner(target, history=state,
                                                    allowed=lambda url: _allowed(engine, url))
    engine._identity_fingerprint = None
    # Historical coverage is never a live login, nor a recipe for automatic re-login.
    engine.executor._last_authenticated = False
    engine.executor._auth_login = {}
    # Fresh operator-supplied credentials may remain configured, but unverified.


def export_identity_history(engine):
    return sync_identity_planner(engine).export_state()


def identity_plan_report(engine):
    return sync_identity_planner(engine).report()


def planner_attempt_key(engine, key):
    planner = getattr(engine, "_identity_planner", None)
    if planner is None or getattr(engine, "_identity_fingerprint", None) != identity_context(engine.executor)["fingerprint"]:
        planner = sync_identity_planner(engine)
    method = key[3] if len(key) > 3 else ("POST" if key[2] == "sqli-form" else "GET")
    return (planner.generation, planner.current_identity, method, *key)


def filter_identity_candidates(engine, candidates):
    operations = [{"url": args.get("url") or args.get("target"),
                   "method": str(args.get("method") or
                                 ("POST" if key[2] == "sqli-form" else "GET")).upper()}
                  for _tool, args, key in candidates]
    planner = sync_identity_planner(engine, operations)
    return [cell for cell, operation in zip(candidates, operations)
            if planner.eligible(operation["url"], operation["method"])]


def record_audit_identity(engine, bound_context, result, operations):
    if identity_context(engine.executor)["fingerprint"] != bound_context["fingerprint"]:
        return False
    planner = sync_identity_planner(engine, operations)
    if planner.current_identity is None:
        return True  # unverified requests do not acquire an anonymous identity
    index = {}
    for operation in operations:
        try:
            index[planner.operation_id(operation["url"], operation["method"])] = operation
        except (KeyError, TypeError, ValueError):
            continue
    pending = {row["operation_id"] for row in planner.pending()}
    for point in result.get("coverage", {}).get("active", {}).get("points", []):
        operation_id = point.get("operation_id")
        operation = index.get(operation_id)
        if operation is None or operation_id not in pending or "baseline_status" not in point:
            continue
        planner.observe(planner.current_identity, operation["url"], operation["method"],
                        point["baseline_status"], error=point.get("baseline_error", False))
        pending.discard(operation_id)
    return True
