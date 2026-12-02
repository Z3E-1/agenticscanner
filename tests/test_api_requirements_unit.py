"""Request-presence applicability and safe history; no transport is involved."""
from copy import deepcopy
import json

import pytest

from agenticscanner.infra.api_coverage import ApiCoverage
from agenticscanner.evaluation.api_spec_fixture import API_ORIGIN, make_api_spec


BASE = "https://requirements.example.test"


def model(parameters=None, body=None):
    operation = {"parameters": parameters or []}
    if body is not None:
        operation["requestBody"] = body
    return ApiCoverage({"openapi": "3.0.3", "paths": {"/items/{id}": {
        "parameters": [{"in": "path", "name": "id", "required": True}], "post": operation}}}, BASE)


def body_rule(required=True, schema=None, media="application/json"):
    return {"required": required, "content": {media: {"schema": schema or {"type": "object", "required": ["title"]}}}}


def test_assessing_generated_request_never_becomes_discovery_or_attempt():
    coverage = model(body=body_rule())
    result = coverage.assess_request(BASE + "/items/1", "POST", body=None)
    assert result["status"] == "requirements_missing" and result["reasons"] == ["required_body_missing"]
    report = coverage.report()
    assert report["summary"]["attempted"] == report["summary"]["discovered"] == 0


@pytest.mark.parametrize("location,url,headers,complete,status", [
    ("query", "/items/1?key=value", {}, True, "requirements_met"),
    ("query", "/items/1?key=", {}, True, "requirements_met"),
    ("query", "/items/1?other=value", {}, True, "requirements_missing"),
    ("header", "/items/1", {"KEY": "secret"}, False, "requirements_met"),
    ("header", "/items/1", {}, True, "requirements_missing"),
    ("header", "/items/1", {}, False, "unknown"),
    ("cookie", "/items/1", {"Cookie": "other=1; key=secret"}, False, "requirements_met"),
    ("cookie", "/items/1", {}, True, "unknown"),
    ("path", "/items/1", {}, True, "requirements_met"),
])
def test_required_parameter_presence(location, url, headers, complete, status):
    coverage = model([{"name": "id" if location == "path" else "key", "in": location, "required": True}])
    assert coverage.assess_request(BASE + url, "POST", headers=headers, headers_complete=complete)["status"] == status


def test_operation_parameter_overrides_path_parameter_by_name_and_location():
    document = {"openapi": "3.0.3", "paths": {"/items": {
        "parameters": [{"in": "query", "name": "key", "required": True}],
        "get": {"parameters": [{"in": "query", "name": "key", "required": False}]}}}}
    coverage = ApiCoverage(document, BASE)
    assert coverage.assess_request(BASE + "/items", "GET")["status"] == "requirements_met"


@pytest.mark.parametrize("body,headers,complete,status,reason", [
    ('{"title":"secret"}', {"Content-Type": "application/json; charset=utf-8"}, True, "requirements_met", None),
    ('{"title":null}', {"Content-Type": "application/json"}, True, "requirements_met", None),
    ('{}', {"Content-Type": "application/json"}, True, "requirements_missing", "required_body_field_missing"),
    ('[]', {"Content-Type": "application/json"}, True, "requirements_missing", "required_body_field_missing"),
    ('{broken', {"Content-Type": "application/json"}, True, "unknown", "request_body_unreadable"),
    ('{"title":NaN}', {"Content-Type": "application/json"}, True, "unknown", "request_body_unreadable"),
    ('{"title":1,"title":2}', {"Content-Type": "application/json"}, True, "unknown", "request_body_unreadable"),
    ('{"title":"secret"}', {}, True, "unknown", "request_metadata_missing"),
    ('{"title":"secret"}', {"Content-Type": "text/plain"}, True, "requirements_missing", "media_type_mismatch"),
    (None, {}, False, "unknown", "request_metadata_missing"),
    (None, {}, True, "requirements_missing", "required_body_missing"),
])
def test_json_body_presence(body, headers, complete, status, reason):
    result = model(body=body_rule()).assess_request(BASE + "/items/1", "POST", headers=headers,
        body=body, body_complete=complete)
    assert result["status"] == status
    assert reason is None or reason in result["reasons"]


@pytest.mark.parametrize("version", ["openapi3", "swagger2"])
def test_fixture_local_schema_refs_expose_required_fields_without_examples(version):
    coverage = ApiCoverage(make_api_spec(version), API_ORIGIN)
    for payload, status in (("{}", "requirements_missing"), ('{"display_name":"explicit"}', "requirements_met")):
        result = coverage.assess_request(API_ORIGIN + "/api/profile", "PATCH",
            headers={"Content-Type": "application/json"}, body=payload)
        assert result["status"] == status


@pytest.mark.parametrize("reference", ["#/components/schemas/Missing", "#/components/schemas/Cycle"])
def test_unresolved_or_cyclic_body_ref_is_unknown(reference):
    document = {"openapi": "3.0.3", "components": {"schemas": {"Cycle": {"$ref": "#/components/schemas/Cycle"}}},
        "paths": {"/items": {"post": {"requestBody": body_rule(schema={"$ref": reference})}}}}
    coverage = ApiCoverage(document, BASE)
    assert coverage.assess_request(BASE + "/items", "POST", body='{}', headers={"Content-Type": "application/json"})["status"] == "unknown"


@pytest.mark.parametrize("schema", [{"allOf": [{"required": ["title"]}]}, {"required": "title"}])
def test_complex_or_malformed_schema_is_unknown(schema):
    result = model(body=body_rule(schema=schema)).assess_request(BASE + "/items/1", "POST",
        body='{}', headers={"Content-Type": "application/json"})
    assert result["status"] == "unknown"


def test_optional_absent_body_needs_no_media_type():
    assert model(body=body_rule(required=False)).assess_request(BASE + "/items/1", "POST")["status"] == "requirements_met"


@pytest.mark.parametrize("payload,status", [("title=", "requirements_met"), ("other=1", "requirements_missing")])
def test_swagger_form_data_presence(payload, status):
    coverage = ApiCoverage({"swagger": "2.0", "consumes": ["application/x-www-form-urlencoded"],
        "paths": {"/items": {"post": {"parameters": [{"in": "formData", "name": "title", "required": True}]}}}}, BASE)
    assert coverage.assess_request(BASE + "/items", "POST", body=payload,
        headers={"Content-Type": "application/x-www-form-urlencoded"})["status"] == status


def test_multipart_and_complex_parameter_serialization_stay_unknown():
    coverage = model([{"in": "query", "name": "q", "required": True, "schema": {"type": "array"}}],
        body_rule(media="multipart/form-data"))
    result = coverage.assess_request(BASE + "/items/1?q=1", "POST", body="opaque", headers={"Content-Type": "multipart/form-data"})
    assert result["status"] == "unknown" and result["unknown"] == 2


def test_safe_assessments_deduplicate_outcomes_and_roundtrip_as_historical():
    coverage = model(body=body_rule())
    for secret in ("PRIVATE-ONE", "PRIVATE-TWO"):
        coverage.assess_request(BASE + "/items/secret-id?token=" + secret, "POST",
            headers={"Content-Type": "application/json", "Authorization": secret}, body=json.dumps({"title": secret}))
    state = coverage.export_state()
    text = json.dumps(state)
    assert not any(secret in text for secret in ("PRIVATE-ONE", "PRIVATE-TWO", "secret-id", "title", BASE))
    assert ApiCoverage.historical_report(state)["report"] == coverage.report()
    # Runtime query identity differs; no raw value or field name is exported.
    assert len(state["request_applicability"]) == 2
    row = coverage.assess_request(BASE + "/items/1", "POST", body=None)
    assert coverage.assess_request(BASE + "/items/1", "POST", body=None) == row
    assert len(coverage.export_state()["request_applicability"]) == 3


def test_version_one_history_remains_readable_without_new_live_checks():
    state = model().export_state()
    state["schema_version"] = 1
    del state["request_applicability"]
    report = ApiCoverage.historical_report(state)
    assert not report["eligible_for_live_coverage"]
    assert report["report"]["request_applicability"]["assessments"] == []


@pytest.mark.parametrize("mutation", [
    lambda s: s["request_applicability"][0].update(body="PRIVATE"),
    lambda s: s["request_applicability"][0].update(missing=-1),
    lambda s: s["request_applicability"][0].update(unknown=True),
    lambda s: s["request_applicability"][0].update(status="requirements_met"),
    lambda s: s["request_applicability"][0].update(reasons=["PRIVATE"]),
    lambda s: s["request_applicability"].append(deepcopy(s["request_applicability"][0])),
])
def test_corrupt_or_secret_bearing_applicability_history_is_rejected(mutation):
    coverage = model(body=body_rule())
    coverage.assess_request(BASE + "/items/1", "POST", body=None)
    state = coverage.export_state()
    mutation(state)
    with pytest.raises(ValueError):
        ApiCoverage.historical_report(state)


def test_method_mismatch_is_unmatched_and_not_a_missing_body():
    result = model(body=body_rule()).assess_request(BASE + "/items/1", "GET")
    assert result["status"] == "unmatched" and result["missing"] == 0


def test_path_parameter_metadata_missing_or_using_wrong_name_stays_unknown():
    for parameters in ([], [{"in": "path", "name": "other", "required": True}]):
        coverage = ApiCoverage({"openapi": "3.0.3", "paths": {"/items/{id}": {
            "get": {"parameters": parameters}}}}, BASE)
        assert coverage.assess_request(BASE + "/items/1", "GET")["status"] == "unknown"
