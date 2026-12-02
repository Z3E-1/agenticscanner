"""Pure worklist/measurement tests; no clients or external connections."""
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import json

import pytest

from agenticscanner.infra.identity_coverage import IdentityCoverage


ORIGIN = "https://fixture.example.test"
URL = ORIGIN + "/private/secret-path?token=secret-value"
IDENTITIES = {"anonymous": {"verified": False, "role": "anonymous"},
              "user": {"verified": True, "role": "user"},
              "admin": {"verified": False, "role": "admin"}}


def operations(url=URL, method="GET"):
    return [{"url": url, "method": method,
             "expected_access": {"anonymous": "denied", "user": "allowed", "admin": "allowed"}}]


def coverage():
    return IdentityCoverage(ORIGIN, IDENTITIES, operations())


def test_unverified_identities_remain_explicitly_unattempted_not_runnable():
    matrix = coverage()
    assert {cell["identity"] for cell in matrix.worklist()} == {"anonymous", "user"}
    cell = next(cell for cell in matrix.report()["cells"] if cell["identity"] == "admin")
    assert cell["status"] == "not_attempted" and cell["reason"] == "identity_unverified"
    assert cell["expectation_match"] is None
    with pytest.raises(ValueError, match="Unverified identity"):
        matrix.record("admin", URL, "GET", status_code=200)
    assert matrix.report()["summary"]["not_attempted_cells"] == 3


@pytest.mark.parametrize("status,observed,reason", [
    (200, "allowed", "http_success"), (204, "allowed", "http_success"),
    (401, "denied", "explicit_http_denial"), (403, "denied", "explicit_http_denial"),
    (302, "unverified", "redirect_unverified"), (404, "unverified", "inconclusive_http_status"),
    (429, "unverified", "inconclusive_http_status"), (500, "unverified", "inconclusive_http_status"),
])
def test_status_classification_separate_from_declared_access(status, observed, reason):
    matrix = coverage()
    cell = matrix.record("user", URL, "GET", status_code=status)
    assert (cell["status"], cell["reason"], cell["expected_access"]) == (observed, reason, "allowed")
    assert cell["expectation_match"] is (True if observed == "allowed" else False if observed == "denied" else None)
    summary = matrix.report()["summary"]
    assert summary["attempted_cells"] == 1
    assert summary["not_attempted_cells"] == 2
    assert summary["status_counts"][observed] == 1
    assert not any("finding" in key or "vuln" in key for key in matrix.report())


def test_denial_and_error_have_distinct_summary_not_a_success_counter():
    matrix = coverage()
    denied = matrix.record("anonymous", URL, "GET", status_code=403)
    error = matrix.record("user", URL, "GET", error=True)
    assert denied["expectation_match"] is True
    assert error["status"] == "error" and error["expectation_match"] is None
    summary = matrix.report()["summary"]
    assert summary["status_counts"] == {"not_attempted": 1, "allowed": 0, "denied": 1, "error": 1, "unverified": 0}
    assert summary["expectations_evaluated"] == 1
    assert summary["expectations_matched"] == 1


def test_unknown_expectation_is_not_scored():
    declared = operations()
    declared[0]["expected_access"]["user"] = "unknown"
    matrix = IdentityCoverage(ORIGIN, IDENTITIES, declared)
    assert matrix.record("user", URL, "GET", status_code=200)["expectation_match"] is None
    assert matrix.report()["summary"]["expectations_evaluated"] == 0


def test_explicit_not_attempted_remains_untested_and_one_use():
    matrix = coverage()
    cell = matrix.record("user", URL, "GET", covered=False)
    assert cell["status"] == "not_attempted" and cell["reason"] == "explicitly_not_attempted"
    assert "user" not in {cell["identity"] for cell in matrix.worklist()}
    assert matrix.report()["summary"]["attempted_cells"] == 0
    with pytest.raises(ValueError, match="already recorded"):
        matrix.record("user", URL, "GET", status_code=200)


def test_report_and_worklist_never_emit_request_values_or_mutable_state():
    matrix = coverage()
    text = json.dumps(matrix.report()) + json.dumps(matrix.worklist())
    assert all(secret not in text for secret in (ORIGIN, "secret-path", "secret-value", "token="))
    reported = matrix.report()
    reported["cells"][0]["status"] = "changed"
    matrix.worklist()[0]["status"] = "changed"
    assert all(cell["status"] == "not_attempted" for cell in matrix.report()["cells"])


@pytest.mark.parametrize("method", ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
def test_declared_http_methods_have_distinct_opaque_stable_operation_ids(method):
    matrix = IdentityCoverage(ORIGIN, IDENTITIES, operations(method=method))
    same_as_get = matrix.operation_id(URL, method) == coverage().operation_id(URL, "GET")
    assert same_as_get is (method == "GET")
    assert len(matrix.operation_id(URL, method)) == 64


def test_origin_default_port_and_unreserved_path_normalization():
    matrix = IdentityCoverage("https://FIXTURE.example.test:443", IDENTITIES,
                              operations(ORIGIN + "/a/../%61ccount"))
    assert matrix.operation_id(ORIGIN + "/account", "get") == matrix.operation_id(ORIGIN + "/a/../%61ccount", "GET")


@pytest.mark.parametrize("url", ["https://other.test/account", "http://fixture.example.test/account",
    "https://user:password@fixture.example.test/account", ORIGIN + "/account#fragment",
    ORIGIN + "/%252e/account", ORIGIN + "/a%2fb", ORIGIN + "/a%5cb", ORIGIN + "/%ZZ",
    "https://fixture.example.test:0/account", "file:///account"])
def test_out_of_origin_or_ambiguous_urls_rejected(url):
    with pytest.raises(ValueError):
        IdentityCoverage(ORIGIN, IDENTITIES, operations(url))


@pytest.mark.parametrize("method", ["CONNECT", "TRACE", " GET", "GET\n", "", None])
def test_unapproved_methods_rejected(method):
    with pytest.raises(ValueError):
        IdentityCoverage(ORIGIN, IDENTITIES, operations(method=method))


@pytest.mark.parametrize("mutation", [
    lambda ids, ops: ids["user"].update(verified=1),
    lambda ids, ops: ids["user"].update(role="user<script>"),
    lambda ids, ops: ids["anonymous"].update(role="user"),
    lambda ids, ops: ids["user"].update(role="anonymous"),
    lambda ids, ops: ops[0]["expected_access"].pop("admin"),
    lambda ids, ops: ops[0]["expected_access"].update(user="maybe"),
    lambda ids, ops: ops.append(deepcopy(ops[0])),
    lambda ids, ops: ops[0].update(body="secret"),
])
def test_invalid_matrix_contract_rejected(mutation):
    ids, ops = deepcopy(IDENTITIES), operations()
    mutation(ids, ops)
    with pytest.raises(ValueError):
        IdentityCoverage(ORIGIN, ids, ops)


@pytest.mark.parametrize("observation", [
    {"status_code": True}, {"status_code": 0}, {"status_code": 600},
    {"status_code": "200"}, {"status_code": 200, "error": "secret"},
    {"status_code": 200, "covered": False}, {"error": True, "covered": False}, {},
])
def test_invalid_observations_do_not_consume_record_slot(observation):
    matrix = coverage()
    with pytest.raises(ValueError):
        matrix.record("user", URL, "GET", **observation)
    assert matrix.record("user", URL, "GET", status_code=200)["status"] == "allowed"


def test_unknown_cells_and_duplicate_records_rejected():
    matrix = coverage()
    for identity, url, method in [("unknown", URL, "GET"), ("user", URL, "POST"), ("user", ORIGIN + "/other", "GET")]:
        with pytest.raises(ValueError):
            matrix.record(identity, url, method, status_code=200)
    matrix.record("user", URL, "GET", status_code=200)
    with pytest.raises(ValueError):
        matrix.record("user", URL, "GET", status_code=403)


def test_concurrent_record_admission_is_one_use():
    matrix = coverage()
    def attempt(code):
        try:
            return matrix.record("user", URL, "GET", status_code=code)["status"]
        except ValueError:
            return "rejected"
    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(attempt, [200, 403]))
    assert results.count("rejected") == 1
    assert matrix.report()["summary"]["attempted_cells"] == 1


def test_zero_transport_status_requires_error_and_normalizes_to_no_http_response():
    cell = coverage().record("user", URL, "GET", status_code=0, error=True)
    assert cell["status"] == "error" and cell["status_code"] is None


def test_report_is_deterministic_independent_of_declaration_order():
    ops = operations() + operations(URL, "POST")
    ids = dict(reversed(list(IDENTITIES.items())))
    assert IdentityCoverage(ORIGIN, IDENTITIES, ops).report() == IdentityCoverage(ORIGIN, ids, list(reversed(ops))).report()
