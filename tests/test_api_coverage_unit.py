"""Saved API declarations and runtime observations only; no HTTP execution."""
from copy import deepcopy
import json

import pytest

from agenticscanner.infra.api_coverage import ApiCoverage


BASE = "https://api.example.test"


def spec():
    return {"openapi": "3.1.0", "paths": {
        "/users/{id}": {"get": {"responses": {}}, "post": {"responses": {}}},
        "/users/me": {"get": {"responses": {}}},
    }, "components": {"schemas": {"User": {"example": {"token": "private-schema-example"}}}}}


def model():
    return ApiCoverage(spec(), BASE)


def test_constructor_does_not_treat_declared_or_generated_examples_as_discovery():
    result = model().report()
    assert result["summary"]["declared"] == 3
    assert result["summary"]["discovered"] == result["summary"]["attempted"] == 0
    assert result["summary"]["declared_untested"] == 3
    assert result["lab_verified"] is False


def test_discovered_attempted_and_observed_are_separate_dimensions():
    coverage = model()
    discovery = coverage.discover(BASE + "/users/123?token=private-value", "GET")
    assert discovery["matched"]
    assert coverage.report()["summary"]["discovered"] == 1
    assert coverage.report()["summary"]["attempted"] == 0
    coverage.observe(BASE + "/users/123?token=private-value", "GET", 401)
    counts = coverage.report()["summary"]
    assert counts["attempted"] == 1 and counts["observed"] == 1
    assert counts["declared_untested"] == 2


def test_static_route_wins_over_template_and_method_remains_distinct():
    coverage = model()
    static = coverage.discover(BASE + "/users/me", "GET")
    dynamic = coverage.discover(BASE + "/users/123", "GET")
    post = coverage.discover(BASE + "/users/me", "POST")
    assert static["operation_id"] != dynamic["operation_id"]
    assert post["operation_id"] is None
    assert not post["matched"] and post["reason"] == "method_not_declared"


def test_static_path_precedence_applies_before_method_matching():
    schema = {"openapi": "3.1.0", "paths": {
        "/orders/me": {"get": {}}, "/orders/{id}": {"delete": {}},
    }}
    coverage = ApiCoverage(schema, BASE)
    result = coverage.discover(BASE + "/orders/me", "DELETE")
    assert result["matched"] is False
    assert result["operation_id"] is None
    assert result["reason"] == "method_not_declared"
    assert coverage.report()["summary"]["discovered"] == 0
    assert coverage.discover(BASE + "/orders/123", "DELETE")["matched"]


@pytest.mark.parametrize("path,method,reason", [
    ("/users/123/extra", "GET", "runtime_path_not_declared"),
    ("/users", "GET", "runtime_path_not_declared"),
    ("/users/123", "DELETE", "method_not_declared"),
    ("/other", "GET", "runtime_path_not_declared"),
])
def test_runtime_path_boundaries_and_unknown_methods_never_imply_declared_coverage(path, method, reason):
    coverage = model()
    result = coverage.discover(BASE + path, method)
    assert result["matched"] is False and result["reason"] == reason
    assert coverage.report()["summary"]["discovered"] == 0
    assert coverage.report()["summary"]["unmatched_runtime"] == 1


def test_equally_specific_overlapping_templates_are_unverified():
    schema = {"openapi": "3.0.3", "paths": {"/{group}/me": {"get": {}}, "/users/{id}": {"get": {}}}}
    result = ApiCoverage(schema, BASE).discover(BASE + "/users/me", "GET")
    assert result["matched"] is False and result["reason"] == "ambiguous_path_template"


def test_equivalent_template_names_rejected():
    schema = {"openapi": "3.0.3", "paths": {"/users/{id}": {"get": {}}, "/users/{name}": {"get": {}}}}
    with pytest.raises(ValueError):
        ApiCoverage(schema, BASE)


@pytest.mark.parametrize("code,status,reason", [
    (200, "allowed", "http_success"), (204, "allowed", "http_success"),
    (401, "denied", "explicit_http_denial"), (403, "denied", "explicit_http_denial"),
    (404, "not_found", "http_not_found"), (405, "method_not_allowed", "http_method_not_allowed"),
    (302, "unverified", "redirect_inconclusive"), (429, "unverified", "http_inconclusive"),
    (500, "unverified", "http_inconclusive"),
])
def test_http_outcomes_do_not_become_vulnerability_or_clean_scan_claims(code, status, reason):
    coverage = model()
    observed = coverage.observe(BASE + "/users/123", "GET", code)
    assert observed["status"] == status and observed["observation_reason"] == reason
    assert coverage.report()["summary"]["status_counts"][status] == 1
    assert "findings" not in coverage.report()


def test_authenticated_identity_requires_caller_proof_and_contexts_are_distinct():
    coverage = model()
    first = coverage.observe(BASE + "/users/123", "GET", 200, identity="user", identity_verified=False)
    second = coverage.observe(BASE + "/users/123", "GET", 200, identity="user", identity_verified=True)
    assert first["status"] == "unverified" and first["observation_reason"] == "identity_unverified"
    assert second["status"] == "allowed"
    assert coverage.report()["summary"]["attempted"] == 1
    assert coverage.report()["summary"]["observed"] == 2


def test_error_zero_status_and_duplicate_observation_contract():
    coverage = model()
    observed = coverage.observe(BASE + "/users/123", "GET", 0, error=True)
    assert observed["status"] == "error" and observed["status_code"] is None
    assert coverage.report()["summary"]["errors"] == 1
    coverage.observe(BASE + "/users/123", "GET", 200)
    with pytest.raises(ValueError):
        coverage.observe(BASE + "/users/123", "GET", 200)
    coverage.observe(BASE + "/users/456", "GET", 200)
    assert coverage.report()["summary"]["observed"] == 3


def test_discovery_is_idempotent_and_reports_omit_paths_queries_examples():
    coverage = model()
    first = coverage.discover(BASE + "/users/secret-user?token=private-value", "GET")
    assert coverage.discover(BASE + "/users/secret-user?token=private-value", "GET") == first
    coverage.observe(BASE + "/users/secret-user?token=private-value", "GET", 200)
    text = json.dumps(coverage.export_state()) + json.dumps(coverage.report())
    assert all(secret not in text for secret in (BASE, "/users", "secret-user", "private-value", "private-schema-example"))
    assert len(coverage.spec_sha256) == 64


@pytest.mark.parametrize("servers", [[{"url": "https://other.test"}], [{"url": "http://api.example.test"}],
    [{"url": "https://user:password@api.example.test"}], [{"url": "https://{env}.example.test"}], [], [{"url": ""}]])
def test_external_or_unresolved_server_declarations_rejected(servers):
    schema = spec()
    schema["servers"] = servers
    with pytest.raises(ValueError):
        ApiCoverage(schema, BASE)


def test_server_base_path_and_operation_override_are_scoped():
    schema = {"openapi": "3.0.3", "servers": [{"url": "/app/v1"}], "paths": {"/users/{id}": {"get": {}}}}
    coverage = ApiCoverage(schema, BASE + "/app")
    assert coverage.discover(BASE + "/app/v1/users/123", "GET")["matched"]
    assert not coverage.discover(BASE + "/app2/v1/users/123", "GET")["matched"]
    schema["paths"]["/users/{id}"]["get"]["servers"] = [{"url": "https://other.test"}]
    with pytest.raises(ValueError):
        ApiCoverage(schema, BASE + "/app")


def test_swagger2_host_scheme_and_base_path():
    schema = {"swagger": "2.0", "host": "api.example.test", "schemes": ["https"], "basePath": "/v1", "paths": {"/users/{id}": {"get": {}}}}
    assert ApiCoverage(schema, BASE).discover(BASE + "/v1/users/123", "GET")["matched"]
    schema["host"] = "other.test"
    with pytest.raises(ValueError):
        ApiCoverage(schema, BASE)


@pytest.mark.parametrize("mutation", [
    lambda s: s.update(openapi="2.0"), lambda s: s.update(swagger="2.0"),
    lambda s: s.update(paths=[]), lambda s: s["paths"].update({"/bad": {"get": None}}),
    lambda s: s["paths"].update({"/bad": {"trace": {}}}),
    lambda s: s["paths"].update({"/bad/{id}/{id}": {"get": {}}}),
    lambda s: s["paths"].update({"/bad/../users": {"get": {}}}),
    lambda s: s["paths"].update({"/bad%2fpath": {"get": {}}}),
    lambda s: s["paths"].update({"/bad": {"$ref": "#/paths/source"}}),
    lambda s: s["components"].update(ref={"$ref": "https://other.test/schema.json"}),
    lambda s: s.update(invalid=float("nan")),
])
def test_malformed_or_external_schema_metadata_fails_closed(mutation):
    schema = spec()
    mutation(schema)
    with pytest.raises(ValueError):
        ApiCoverage(schema, BASE)


def test_local_schema_reference_is_not_resolved_or_fetched():
    schema = spec()
    schema["paths"]["/users/{id}"]["get"]["responses"] = {"200": {"content": {"schema": {"$ref": "#/components/schemas/User"}}}}
    assert ApiCoverage(schema, BASE).report()["summary"]["declared"] == 3


def test_scope_callback_fails_closed_without_raw_error():
    def scope(url):
        if url == BASE + "/":
            return True
        raise RuntimeError("private-value")
    with pytest.raises(ValueError) as exc:
        ApiCoverage(spec(), BASE, allowed=scope)
    assert "private-value" not in str(exc.value)


def test_historical_report_validates_state_and_never_restores_live_measurement():
    coverage = model()
    coverage.observe(BASE + "/users/123", "GET", 401)
    state = coverage.export_state()
    result = ApiCoverage.historical_report(state)
    assert result["historical"] and result["eligible_for_live_coverage"] is False
    assert result["report"] == coverage.report()
    state["observations"][0]["status"] = "changed"
    assert coverage.report()["observations"][0]["status"] == "denied"


@pytest.mark.parametrize("mutation", [
    lambda s: s.update(schema_version=True), lambda s: s.update(spec_sha256="bad"),
    lambda s: s.update(url=BASE), lambda s: s["operations"].append(deepcopy(s["operations"][0])),
    lambda s: s["discoveries"].append(deepcopy(s["discoveries"][0])),
    lambda s: s["observations"].append(deepcopy(s["observations"][0])),
    lambda s: s["observations"][0].update(status_code=True),
    lambda s: s["observations"][0].update(status="allowed"),
    lambda s: s["observations"][0].update(identity="bad identity"),
    lambda s: s["discoveries"][0].update(matched=False),
    lambda s: s["observations"][0].update(url=BASE),
])
def test_corrupt_or_secret_bearing_checkpoint_rejected(mutation):
    coverage = model()
    coverage.observe(BASE + "/users/123", "GET", 401)
    state = coverage.export_state()
    mutation(state)
    with pytest.raises(ValueError):
        ApiCoverage.historical_report(state)
