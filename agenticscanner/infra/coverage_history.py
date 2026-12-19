"""Bounded validation of non-authoritative web-audit coverage history. No I/O.

Historical authentication metadata describes past observations only. It must
never be used to restore a cookie, session, credential, or live identity proof.
"""
from copy import deepcopy
import hashlib
import re


_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,95}\Z")
_PARAM = re.compile(r"[A-Za-z0-9_$][A-Za-z0-9_.$\[\]-]{0,159}\Z")
_HASH = re.compile(r"[0-9a-f]{20}\Z")
_OPERATION_HASH = re.compile(r"[0-9a-f]{64}\Z")
_PARAM_HASH = re.compile(r"sha256:[0-9a-f]{64}\Z")
_ORIGIN = re.compile(r"[A-Za-z0-9._:\[\]-]{1,255}\Z")
_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
_WORK = {"incomplete", "completed_configured_work"}
_POINT = {"completed_calls", "findings", "error", "blocked", "skipped", "not_attempted"}
_STAGES = {"baseline", "point", "fetch", "oast", "login", "extra_request", "param_mining", "stored_xss",
           "passive_analysis",
           "_sqli", "_nosql", "_xss", "_lfi", "_ssti", "_cmdi", "_code_injection", "_open_redirect",
           "_crlf", "_ssrf_inband", "_ssi", "_ldap_xpath", "_hpp", "_xml_injection", "_mail_header",
           "_xxe", "_host_header", "_cache_poison", "_csrf", "_mass_assign", "_bola", "_oast",
           "graphql", "http_smuggling", "deserialization", "prototype_pollution", "auth_flaws",
           "websocket", "cache_deception", "dom_clobbering", "postmessage", "race_conditions",
           "file_upload", "subdomain_takeover", "tech_fingerprinting", "js_analysis",
           "advanced_ssrf", "advanced_xxe", "advanced_ssti", "advanced_sqli", "advanced_xss",
           "api_security", "render_crawl"}
_REASONS = {"", "baseline_failed", "baseline_unusable", "static_asset", "detector_failed", "point_failed",
            "point_budget", "oast_failed", "unusable_response", "transport_exception", "transport_error",
            "verification_required", "login_attempt_incomplete", "login_not_established", "not_requested",
            "invalid_configuration", "invalid_response", "browser_unavailable_static_fallback", "marker_present_anonymously", "anonymous_access_not_denied",
            "authenticated_response_not_successful", "authenticated_login_form", "authenticated_marker_missing",
            "protected_resource_marker_confirmed", "identity_unverified", "context_changed", "not_attempted"}


def _fail():
    raise ValueError("Invalid or unsafe web coverage history")


def _object(value, allowed, required=()):
    if type(value) is not dict or not set(required) <= value.keys() or not value.keys() <= set(allowed):
        _fail()


def _list(value, limit):
    if type(value) is not list or len(value) > limit:
        _fail()


def _integer(value, maximum=1_000_000):
    if type(value) is not int or not 0 <= value <= maximum:
        _fail()


def _identifier(value):
    if not isinstance(value, str) or not _IDENT.fullmatch(value):
        _fail()


def _enum(value, choices):
    if not isinstance(value, str) or value not in choices:
        _fail()


def _reason(value):
    if not isinstance(value, str) or (value not in _REASONS and not re.fullmatch(r"(?:baseline_http|http_blocked)_[1-5][0-9]{2}", value)):
        _fail()


def _errors(value, *, transport=False):
    _list(value, 100)
    for error in value:
        _object(error, {"stage", "error_type", "reason", "status_code", "request_id"})
        if not error:
            _fail()
        if "stage" in error:
            _enum(error["stage"], _STAGES)
        if "error_type" in error and error["error_type"] is not None:
            _identifier(error["error_type"])
        if "reason" in error:
            _reason(error["reason"])
        if "status_code" in error:
            _integer(error["status_code"], 599)
        if "request_id" in error and (not isinstance(error["request_id"], str) or not _HASH.fullmatch(error["request_id"])):
            _fail()
        if transport and not {"request_id", "reason", "error_type"} <= error.keys():
            _fail()


def _point(point, historical):
    _object(point, {"request_id", "operation_id", "kind", "param", "status", "reason", "checks_completed", "checks_total", "errors", "identity", "method", "baseline_status", "baseline_error"}, {"status", "reason", "errors"})
    _enum(point["status"], _POINT)
    _reason(point["reason"])
    _errors(point["errors"])
    if "identity" in point:
        _identifier(point["identity"])
    if "request_id" not in point:
        # correlate_oast has one aggregate error rather than an insertion point.
        if point["reason"] != "oast_failed" or point["status"] != "error":
            _fail()
        if any(key in point for key in ("kind", "param", "method", "operation_id", "baseline_status", "baseline_error", "checks_completed", "checks_total")):
            _fail()
        return
    if not isinstance(point["request_id"], str) or not _HASH.fullmatch(point["request_id"]):
        _fail()
    required = {"kind", "param", "checks_completed", "checks_total"}
    if not required <= point.keys():
        _fail()
    _enum(point["kind"], {"query", "body", "path", "header", "cookie"})
    if "method" in point:
        _enum(point["method"], _METHODS)
    elif not historical:
        _fail()
    if "operation_id" in point and (not isinstance(point["operation_id"], str) or not _OPERATION_HASH.fullmatch(point["operation_id"])):
        _fail()
    if "baseline_status" in point:
        _integer(point["baseline_status"], 599)
    if "baseline_error" in point and type(point["baseline_error"]) is not bool:
        _fail()
    param = point["param"]
    if not isinstance(param, str) or not param or len(param) > 2048 or any(ord(char) < 32 for char in param):
        _fail()
    if point["kind"] == "path":
        # Native path insertion names are path VALUES, so persist only their ID.
        if not _PARAM_HASH.fullmatch(param):
            point["param"] = "sha256:" + hashlib.sha256(param.encode()).hexdigest()
    elif not _PARAM.fullmatch(param) and not _PARAM_HASH.fullmatch(param):
        point["param"] = "sha256:" + hashlib.sha256(param.encode()).hexdigest()
    for key in ("checks_completed", "checks_total"):
        _integer(point[key], 1000)
    if point["checks_completed"] > point["checks_total"]:
        _fail()
    if point["status"] in {"completed_calls", "findings"} and (point["errors"] or point["checks_completed"] != point["checks_total"] or not point["checks_total"]):
        _fail()
    if point["status"] in {"not_attempted", "skipped", "blocked"} and point["checks_completed"]:
        _fail()


def validate_web_coverage_history(value, *, historical=False):
    """Copy and validate snapshots; restored snapshots are explicitly historical.

    Legacy points without an explicit HTTP method are accepted only as history.
    Unknown fields and free-form errors fail closed. Path insertion values become
    opaque IDs; no live session state is accepted or synthesized.
    """
    if type(historical) is not bool:
        _fail()
    _list(value, 200)
    # Reject custom objects, cycles/deep nesting and oversized strings before
    # deepcopy can invoke user-defined hooks. Checkpoints contain JSON values.
    remaining = 2_000_000
    def json_values(item, depth=0):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 12:
            _fail()
        if type(item) in (dict, list):
            for child in (list(item.keys()) + list(item.values()) if type(item) is dict else item):
                json_values(child, depth + 1)
        elif type(item) is str:
            if len(item) > 8192:
                _fail()
            try:
                item.encode("utf-8")
            except UnicodeError:
                _fail()
        elif item is not None and type(item) not in (bool, int):
            _fail()
    json_values(value)
    result = deepcopy(value)
    for snapshot in result:
        _object(snapshot, {"seed_id", "coverage", "historical"}, {"seed_id", "coverage"})
        if not isinstance(snapshot["seed_id"], str) or not _HASH.fullmatch(snapshot["seed_id"]):
            _fail()
        if "historical" in snapshot and type(snapshot["historical"]) is not bool:
            _fail()
        past = historical or snapshot.get("historical", False)
        if past:
            snapshot["historical"] = True
        coverage = snapshot["coverage"]
        _object(coverage, {"status", "crawl", "passive", "active", "stages", "transport", "policy_denials", "authentication"}, {"status", "crawl", "active", "stages"})
        _enum(coverage["status"], _WORK)
        crawl = coverage["crawl"]
        _object(crawl, {"status", "errors", "pending_urls", "error_count", "failed_requests",
                        "multi_origin", "semantic"})
        if "status" in crawl:
            _enum(crawl["status"], _WORK)
        if "errors" in crawl:
            _errors(crawl["errors"])
        for key in ("pending_urls", "error_count", "failed_requests"):
            if key in crawl:
                _integer(crawl[key])
        if "multi_origin" in crawl:
            multi = crawl["multi_origin"]
            _object(multi, {"origins", "origin_count"}, {"origins", "origin_count"})
            _list(multi["origins"], 100)
            for origin in multi["origins"]:
                if not isinstance(origin, str) or not _ORIGIN.fullmatch(origin):
                    _fail()
            _integer(multi["origin_count"], 100)
            if multi["origin_count"] != len(multi["origins"]):
                _fail()
        if "semantic" in crawl:
            semantic = crawl["semantic"]
            _object(semantic, {"classes", "class_count", "by_class"},
                    {"classes", "class_count", "by_class"})
            _list(semantic["classes"], 200)
            for category in semantic["classes"]:
                _identifier(category)
            _integer(semantic["class_count"], 200)
            by_class = semantic["by_class"]
            if (type(by_class) is not dict or len(by_class) > 200
                    or semantic["class_count"] != len(semantic["classes"])):
                _fail()
            for category, count in by_class.items():
                _identifier(category)
                _integer(count)
        active = coverage["active"]
        _object(active, {"points"}, {"points"})
        _list(active["points"], 1000)
        for point in active["points"]:
            _point(point, past)
        _list(coverage["stages"], 100)
        for stage in coverage["stages"]:
            _object(stage, {"stage", "status", "reason", "error_type", "error_count", "candidates", "findings"}, {"stage", "status"})
            _enum(stage["stage"], _STAGES)
            _enum(stage["status"], {"error", "blocked", "skipped", "completed", "completed_calls"})
            if "reason" in stage:
                _reason(stage["reason"])
            if "error_type" in stage:
                _identifier(stage["error_type"])
            if "error_count" in stage:
                _integer(stage["error_count"])
            if "candidates" in stage:
                _integer(stage["candidates"])
            if "findings" in stage:
                _integer(stage["findings"])
        if "passive" in coverage:
            passive = coverage["passive"]
            _object(passive, {
                "responses_available", "responses_analyzed", "findings",
                "finding_categories", "errors",
            }, {
                "responses_available", "responses_analyzed", "findings",
                "finding_categories", "errors",
            })
            for key in ("responses_available", "responses_analyzed", "findings"):
                _integer(passive[key])
            if passive["responses_analyzed"] > passive["responses_available"]:
                _fail()
            _list(passive["finding_categories"], 200)
            for category in passive["finding_categories"]:
                _identifier(category)
            _errors(passive["errors"])
        if "transport" in coverage:
            transport = coverage["transport"]
            _object(transport, {"failed_requests", "errors"}, {"failed_requests", "errors"})
            _integer(transport["failed_requests"])
            _errors(transport["errors"], transport=True)
            if len(transport["errors"]) > transport["failed_requests"]:
                _fail()
        if "policy_denials" in coverage:
            _list(coverage["policy_denials"], 100)
            for denial in coverage["policy_denials"]:
                _identifier(denial)
        if "authentication" in coverage:
            auth = coverage["authentication"]
            _object(auth, {"verified", "status", "reason", "role"}, {"verified", "status", "reason", "role"})
            if type(auth["verified"]) is not bool:
                _fail()
            _enum(auth["status"], {"verified", "unverified"})
            if auth["verified"] != (auth["status"] == "verified"):
                _fail()
            _reason(auth["reason"])
            _identifier(auth["role"])
            if auth["verified"] and auth["reason"] != "protected_resource_marker_confirmed":
                _fail()
        has_failure = (crawl.get("status") == "incomplete" or bool(crawl.get("errors")) or bool(crawl.get("pending_urls"))
                       or any(point["status"] in {"error", "blocked", "not_attempted"} for point in active["points"])
                       or bool(coverage.get("passive", {}).get("errors"))
                       or any(stage["status"] in {"error", "blocked", "skipped", "not_attempted"}
                              for stage in coverage["stages"])
                       or bool(coverage.get("policy_denials"))
                       or bool(coverage.get("transport", {}).get("failed_requests")))
        if has_failure and coverage["status"] != "incomplete":
            _fail()
    return result
