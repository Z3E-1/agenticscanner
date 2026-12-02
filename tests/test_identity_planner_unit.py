"""Engine work planning and checkpoint contracts using supplied values only."""
from copy import deepcopy
import json

import pytest

from agenticscanner.infra.identity_planner import EngineIdentityPlanner


TARGET = "https://fixture.example.test"
URL = TARGET + "/account?secret=private-value"


def planner(role="user", verified=True, auth_configured=True, **kwargs):
    result = EngineIdentityPlanner(TARGET, **kwargs)
    result.activate(active_identity={"role": role, "verified": verified}, auth_configured=auth_configured)
    result.discover([URL], [{"url": URL, "method": "POST"}])
    return result


def test_constructor_has_no_live_context_and_unverified_auth_never_becomes_anonymous():
    fresh = EngineIdentityPlanner(TARGET)
    fresh.discover([URL], [])
    assert fresh.current_identity is None and fresh.pending() == []
    unverified = planner(verified=False)
    assert unverified.current_identity is None and unverified.pending() == []
    assert all(cell["reason"] == "identity_unverified" for cell in unverified.report()["cells"])
    assert not unverified.eligible(URL, "GET")
    with pytest.raises(ValueError):
        unverified.observe("user", URL, "GET", 200)


def test_only_explicit_no_auth_configuration_exposes_anonymous_work():
    result = EngineIdentityPlanner(TARGET)
    result.activate(auth_configured=False)
    result.discover([URL], [])
    assert result.current_identity == "anonymous"
    assert result.eligible(URL, "GET")
    assert {cell["identity"] for cell in result.pending()} == {"anonymous"}


def test_get_and_explicit_form_post_preserved_without_inventing_methods():
    result = planner()
    assert {cell["method"] for cell in result.pending()} == {"GET", "POST"}
    assert not result.eligible(URL, "PATCH")
    assert not result.eligible(URL, "DELETE")
    assert result.operation_id(URL, "GET") != result.operation_id(URL, "POST")


def test_access_observation_does_not_finish_injection_candidate_dimension():
    result = planner()
    cell = result.observe("user", URL, "GET", 403)
    assert cell["status"] == "denied"
    assert result.eligible(URL, "GET")
    assert {cell["method"] for cell in result.pending()} == {"POST"}
    with pytest.raises(ValueError):
        result.observe("user", URL, "GET", 200)
    result.discover([URL, URL], [{"action": URL, "method": "POST"}])
    assert {cell["method"] for cell in result.pending()} == {"POST"}


def test_scope_rejection_failures_and_foreign_urls_never_eligible():
    result = EngineIdentityPlanner(TARGET, allowed=lambda url: "/account" in url)
    result.activate(auth_configured=False)
    result.discover([URL, TARGET + "/admin", "https://other.test/account"], [])
    assert len(result.pending()) == 1
    assert not result.eligible(TARGET + "/admin", "GET")
    assert not result.eligible("https://other.test/account", "GET")
    assert result.report()["skipped"] == {"invalid_operation": 1, "outside_scope": 1}


def test_dynamic_scope_change_revokes_eligibility_even_after_discovery():
    state = {"allowed": True}
    result = planner(allowed=lambda url: state["allowed"])
    assert result.eligible(URL, "GET")
    state["allowed"] = False
    assert not result.eligible(URL, "GET") and result.pending() == []
    with pytest.raises(ValueError):
        result.observe("user", URL, "GET", 200)


def test_scope_callback_error_is_denied_without_leaking_details():
    def failing(url):
        raise RuntimeError("secret")
    result = planner(allowed=failing)
    assert result.pending() == []
    assert "secret" not in json.dumps(result.report())


def test_checkpoint_contains_only_opaque_operation_refs_no_request_or_proof_secrets():
    result = planner()
    result.observe("user", URL, "GET", 200)
    encoded = json.dumps(result.export_state()) + json.dumps(result.report())
    assert all(value not in encoded for value in (TARGET, "/account", "private-value", "secret="))
    assert result.export_state()["observations"][0]["generation"] == 1
    mutated = result.export_state()
    mutated["observations"][0]["status"] = "changed"
    assert result.export_state()["observations"][0]["status"] == "allowed"


def test_resume_preserves_history_but_requires_fresh_proof_and_fresh_access_observations():
    first = planner()
    first.observe("user", URL, "GET", 200)
    resumed = EngineIdentityPlanner(TARGET, history=first.export_state())
    assert resumed.generation == 2 and resumed.current_identity is None
    resumed.discover([URL], [{"url": URL, "method": "POST"}])
    assert resumed.pending() == []
    assert len(resumed.report()["historical_observations"]) == 1
    resumed.activate(active_identity={"role": "user", "verified": True}, auth_configured=True)
    assert {cell["method"] for cell in resumed.pending()} == {"GET", "POST"}
    resumed.observe("user", URL, "GET", 401)
    exported = resumed.export_state()
    assert [(row["generation"], row["status"]) for row in exported["observations"]] == [(1, "allowed"), (2, "denied")]


def test_no_implicit_role_switch_and_explicit_new_proof_preserves_old_observation():
    result = planner()
    result.observe("user", URL, "GET", 200)
    with pytest.raises(ValueError):
        result.observe("admin", URL, "POST", 200)
    result.activate(active_identity={"role": "admin", "verified": True}, auth_configured=True)
    assert {cell["identity"] for cell in result.pending()} == {"admin"}
    result.observe("admin", URL, "GET", 403)
    result.activate(active_identity={"role": "user", "verified": True}, auth_configured=True)
    assert {cell["method"] for cell in result.pending()} == {"POST"}
    assert len(result.export_state()["observations"]) == 2


@pytest.mark.parametrize("mutation", [
    lambda state: state.update(schema_version=True),
    lambda state: state.update(generation=0),
    lambda state: state.update(generation=10**9),
    lambda state: state.update(secret="must not persist"),
    lambda state: state["operations"].append(deepcopy(state["operations"][0])),
    lambda state: state["operations"][0].update(url=URL),
    lambda state: state["operations"][0].update(method="CONNECT"),
    lambda state: state["operations"][0].update(operation_id="not-an-id"),
    lambda state: state["observations"].append(deepcopy(state["observations"][0])),
    lambda state: state["observations"][0].update(generation=2),
    lambda state: state["observations"][0].update(identity="<script>"),
    lambda state: state["observations"][0].update(role="admin"),
    lambda state: state["observations"][0].update(status_code=True),
    lambda state: state["observations"][0].update(status_code=403),
    lambda state: state["observations"][0].update(status="clean"),
    lambda state: state["observations"][0].update(operation_id="f" * 64),
])
def test_corrupt_checkpoint_rejected(mutation):
    result = planner()
    result.observe("user", URL, "GET", 200)
    state = result.export_state()
    mutation(state)
    with pytest.raises(ValueError):
        EngineIdentityPlanner(TARGET, history=state)


@pytest.mark.parametrize("kwargs", [
    {"active_identity": {"role": "user", "verified": "yes"}, "auth_configured": True},
    {"active_identity": {"role": "user", "verified": True}, "auth_configured": False},
    {"active_identity": {"role": "anonymous", "verified": True}, "auth_configured": True},
    {"active_identity": {"role": "bad role", "verified": True}, "auth_configured": True},
])
def test_invalid_live_identity_contract_rejected(kwargs):
    with pytest.raises(ValueError):
        EngineIdentityPlanner(TARGET).activate(**kwargs)


def test_transport_failure_records_error_without_fabricated_access():
    result = planner()
    cell = result.observe("user", URL, "GET", 0, error=True)
    assert cell["status"] == "error" and cell["status_code"] is None
    assert cell["expectation_match"] is None
