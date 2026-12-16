"""Coverage history is bounded, private metadata, never a session credential."""
from copy import deepcopy
import json

import pytest

from agenticscanner.infra.coverage_history import validate_web_coverage_history


def snapshot():
    return {"seed_id": "a" * 20, "coverage": {
        "status": "completed_configured_work",
        "crawl": {"status": "completed_configured_work", "errors": [], "pending_urls": 0},
        "active": {"points": [{"request_id": "b" * 20, "operation_id": "c" * 64,
                               "method": "GET", "kind": "query", "param": "id", "identity": "user",
                               "baseline_status": 200, "baseline_error": False,
                               "status": "completed_calls", "reason": "", "checks_completed": 22,
                               "checks_total": 22, "errors": []}]},
        "stages": [], "transport": {"failed_requests": 0, "errors": []}, "policy_denials": [],
        "authentication": {"verified": True, "status": "verified", "role": "user", "reason": "protected_resource_marker_confirmed"}}}


def test_current_shape_roundtrips_and_is_deeply_copied():
    value = [snapshot()]
    result = validate_web_coverage_history(value)
    assert result == value and result is not value
    result[0]["coverage"]["active"]["points"][0]["param"] = "changed"
    assert value[0]["coverage"]["active"]["points"][0]["param"] == "id"
    assert validate_web_coverage_history(json.loads(json.dumps(value))) == value



def test_crawler_origin_and_semantic_coverage_roundtrips():
    item = snapshot()
    item["coverage"]["crawl"].update({
        "multi_origin": {
            "origins": ["api.fixture.invalid", "fixture.invalid:8443"],
            "origin_count": 2,
        },
        "semantic": {
            "classes": ["headers", "tech_fingerprint"],
            "class_count": 2,
            "by_class": {"headers": 3, "tech_fingerprint": 1},
        },
    })

    assert validate_web_coverage_history([item]) == [item]



def test_completed_advanced_stages_roundtrip_without_forcing_incomplete():
    item = snapshot()
    item["coverage"]["stages"] = [
        {"stage": "js_analysis", "status": "completed", "findings": 0},
        {"stage": "tech_fingerprinting", "status": "completed", "findings": 1},
        {"stage": "advanced_sqli", "status": "completed", "findings": 0},
    ]
    assert validate_web_coverage_history([item]) == [item]

    item["coverage"]["status"] = "incomplete"
    item["coverage"]["stages"] = [{
        "stage": "js_analysis", "status": "error", "error_type": "RuntimeError",
    }]
    assert validate_web_coverage_history([item]) == [item]

    item["coverage"]["stages"] = [{
        "stage": "render_crawl", "status": "blocked",
        "reason": "browser_unavailable_static_fallback",
    }]
    assert validate_web_coverage_history([item]) == [item]


def test_legacy_methodless_points_are_only_accepted_as_historical_observations():
    value = [snapshot()]
    point = value[0]["coverage"]["active"]["points"][0]
    for key in ("method", "operation_id", "baseline_status", "baseline_error"):
        point.pop(key)
    with pytest.raises(ValueError):
        validate_web_coverage_history(value)
    restored = validate_web_coverage_history(value, historical=True)
    assert restored[0]["historical"] is True
    assert "method" not in restored[0]["coverage"]["active"]["points"][0]
    assert validate_web_coverage_history(restored) == restored
    assert "historical" not in value[0]
    # Preserved past proof is explicitly historical, never an active session.
    assert set(restored[0]) == {"seed_id", "coverage", "historical"}


def test_empty_and_minimal_old_snapshots_are_supported():
    assert validate_web_coverage_history([]) == []
    minimal = [{"seed_id": "a" * 20, "coverage": {"status": "completed_configured_work", "active": {"points": []}, "crawl": {}, "stages": []}}]
    assert validate_web_coverage_history(minimal) == minimal


@pytest.mark.parametrize("kind,param", [("path", "opaque-account-secret"), ("query", "https://private.invalid/?token=secret"), ("body", "field with spaces"), ("body", "account[display name]")])
def test_path_values_and_complex_field_names_become_stable_opaque_ids(kind, param):
    value = [snapshot()]
    point = value[0]["coverage"]["active"]["points"][0]
    point.update(kind=kind, param=param)
    result = validate_web_coverage_history(value)
    result_param = result[0]["coverage"]["active"]["points"][0]["param"]
    assert result_param.startswith("sha256:") and len(result_param) == 71
    assert param not in json.dumps(result)
    assert validate_web_coverage_history(result) == result
    assert point["param"] == param


@pytest.mark.parametrize("mutation", [
    lambda s: s.update(seed_id="https://secret.invalid"),
    lambda s: s.update(password="secret"),
    lambda s: s.update(historical="yes"),
    lambda s: s["coverage"].update(url="https://private.invalid"),
    lambda s: s["coverage"].update(status="clean"),
    lambda s: s["coverage"]["crawl"].update(pending_urls=True),
    lambda s: s["coverage"]["crawl"].update(pending_urls=-1),
    lambda s: s["coverage"]["active"]["points"][0].update(checks_completed=True),
    lambda s: s["coverage"]["active"]["points"][0].update(checks_completed=23),
    lambda s: s["coverage"]["active"]["points"][0].update(checks_completed=21),
    lambda s: s["coverage"]["active"]["points"][0].update(method="get"),
    lambda s: s["coverage"]["active"]["points"][0].update(method="TRACE"),
    lambda s: s["coverage"]["active"]["points"][0].update(operation_id="not-opaque"),
    lambda s: s["coverage"]["active"]["points"][0].update(baseline_status=600),
    lambda s: s["coverage"]["active"]["points"][0].update(baseline_error=1),
    lambda s: s["coverage"]["active"]["points"][0].update(param="secret\nvalue"),
    lambda s: s["coverage"]["active"]["points"][0].update(error="credentials in exception message"),
    lambda s: s["coverage"]["authentication"].update(verified="true"),
    lambda s: s["coverage"]["authentication"].update(status="unverified"),
    lambda s: s["coverage"]["authentication"].update(cookie="session=secret"),
    lambda s: s["coverage"]["authentication"].update(reason="password=secret"),
    lambda s: s["coverage"].update(policy_denials=["http://private.invalid?secret"]),
    lambda s: s["coverage"]["transport"].update(failed_requests=-1),
    lambda s: s["coverage"]["transport"].update(errors=[{"request_id": "c" * 20, "reason": "transport_exception", "error_type": "RuntimeError: secret"}]),
])
def test_rejects_unsafe_or_inconsistent_values(mutation):
    item = snapshot()
    mutation(item)
    with pytest.raises(ValueError, match="Invalid or unsafe"):
        validate_web_coverage_history([item])


def test_native_error_shapes_remain_safe_and_do_not_become_completed():
    item = snapshot()
    coverage = item["coverage"]
    coverage["status"] = "incomplete"
    coverage["crawl"] = {"status": "incomplete", "errors": [{"stage": "fetch", "reason": "unusable_response", "status_code": 0}, {"stage": "fetch", "error_type": "RuntimeError"}], "pending_urls": 2}
    coverage["active"]["points"][0].update(status="error", reason="detector_failed", checks_completed=21, errors=[{"stage": "_sqli", "error_type": "RuntimeError"}])
    coverage["active"]["points"].append({"status": "error", "reason": "oast_failed", "errors": [{"stage": "oast", "error_type": "RuntimeError"}], "identity": "unverified"})
    coverage["stages"] = [{"stage": "login", "status": "error", "reason": "login_not_established"}]
    coverage["transport"] = {"failed_requests": 3, "errors": [{"request_id": "d" * 20, "reason": "transport_error", "error_type": None}, {"request_id": "e" * 20, "reason": "http_blocked_403", "error_type": None}]}
    coverage["policy_denials"] = ["out_of_scope", "request_budget_exhausted"]
    assert validate_web_coverage_history([item]) == [item]
    coverage["status"] = "completed_configured_work"
    with pytest.raises(ValueError):
        validate_web_coverage_history([item])


def test_passive_analysis_snapshot_roundtrips_and_errors_force_incomplete():
    item = snapshot()
    coverage = item["coverage"]
    coverage["passive"] = {
        "responses_available": 3,
        "responses_analyzed": 3,
        "findings": 2,
        "finding_categories": ["headers", "subresource_integrity"],
        "errors": [],
    }
    assert validate_web_coverage_history([item]) == [item]

    coverage["status"] = "incomplete"
    coverage["passive"]["errors"] = [{"error_type": "RuntimeError"}]
    coverage["stages"] = [{
        "stage": "passive_analysis",
        "status": "error",
        "error_count": 1,
    }]
    assert validate_web_coverage_history([item]) == [item]


@pytest.mark.parametrize("section", ["snapshots", "points", "errors", "stages"])
def test_history_bounds_fail_closed(section):
    item = snapshot()
    value = [item]
    if section == "snapshots":
        value = [deepcopy(item) for _ in range(201)]
    elif section == "points":
        item["coverage"]["active"]["points"] *= 1001
    elif section == "errors":
        item["coverage"]["crawl"]["errors"] = [{"stage": "fetch", "error_type": "RuntimeError"}] * 101
    else:
        item["coverage"]["stages"] = [{"stage": "login", "status": "error", "reason": "login_not_established"}] * 101
    with pytest.raises(ValueError):
        validate_web_coverage_history(value)


def test_custom_objects_and_recursive_input_never_invoke_copy_hooks():
    class Unsafe:
        def __deepcopy__(self, memo):
            raise AssertionError("copy hook must not execute")
    with pytest.raises(ValueError):
        validate_web_coverage_history([Unsafe()])
    recursive = []
    recursive.append(recursive)
    with pytest.raises(ValueError):
        validate_web_coverage_history(recursive)
