"""Independent JSON API session/role semantics; no providers or network."""
import asyncio
import json

import pytest

from agenticscanner.evaluation.api_auth_fixture import API_ORIGIN, ApiAuthFixtureClient
from agenticscanner.scanners.web_audit import Request


def send(client, path, method="GET", body=None, headers=None):
    return asyncio.run(client.send(Request(method=method, url=API_ORIGIN + path,
                                           body=body, headers=headers or {}), follow_redirects=False))


def patch(client, path, body):
    return send(client, path, "PATCH", json.dumps(body), {"Content-Type": "application/json"})


@pytest.mark.parametrize("identity", ["anonymous", "user", "admin"])
def test_explicit_authentication_and_role_route_matrix(identity):
    client = ApiAuthFixtureClient(identity)
    assert send(client, "/api/profile").status == 401
    assert asyncio.run(client.authenticate()) is (identity != "anonymous")
    profile = send(client, "/api/profile")
    assert profile.status == (401 if identity == "anonymous" else 200)
    if identity != "anonymous":
        assert json.loads(profile.text)["marker"] == client.success_marker
    admin_status = {"anonymous": 401, "user": 403, "admin": 200}[identity]
    assert send(client, "/api/admin").status == admin_status
    assert patch(client, "/api/admin", {"notice": "Changed notice"}).status == admin_status
    updated = patch(client, "/api/profile", {"display_name": "Changed own profile"})
    assert updated.status == (401 if identity == "anonymous" else 200)
    if identity != "anonymous":
        assert json.loads(send(client, "/api/profile").text)["display_name"] == "Changed own profile"


def test_raw_json_login_requires_explicit_bearer_installation():
    client = ApiAuthFixtureClient("user")
    login = asyncio.run(client.send(client.login_request))
    token = json.loads(login.text)["access_token"]
    assert login.status == 200 and len(token) == 64
    assert "user" not in token
    assert asyncio.run(client.send(client.verify_request)).status == 401
    client.default_headers["Authorization"] = "Bearer " + token
    assert asyncio.run(client.send(client.verify_request)).status == 200


@pytest.mark.parametrize("body,content_type,status", [
    ('{"username":"api-user","password":"wrong"}', "application/json", 401),
    ('username=api-user&password=api-password-user', "application/x-www-form-urlencoded", 415),
    ('{"username":"api-user","password":"api-password-user"}', "text/plain", 415),
    ('{"username":"api-user","username":"api-user"}', "application/json", 400),
    ('{broken', "application/json", 400),
    ('[]', "application/json", 400),
    ('{"x":NaN}', "application/json", 400),
])
def test_login_never_converts_body_format_or_accepts_invalid_credentials(body, content_type, status):
    client = ApiAuthFixtureClient("user")
    assert send(client, "/api/session", "POST", body, {"Content-Type": content_type}).status == status
    assert send(client, "/api/profile").status == 401


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "get", "OPTIONS"])
def test_profile_methods_are_not_rewritten(method):
    client = ApiAuthFixtureClient("admin")
    assert asyncio.run(client.authenticate())
    assert send(client, "/api/profile", method).status == 405
    assert client.requests[-1].method == method


def test_profile_edit_cannot_select_another_identity_or_escalate_role():
    client = ApiAuthFixtureClient("user")
    assert asyncio.run(client.authenticate())
    assert patch(client, "/api/profile", {"role": "admin", "display_name": "Escalated"}).status == 400
    assert send(client, "/api/admin").status == 403


def test_sessions_are_separate_and_reset_invalidates_old_token_without_losing_history():
    first, second = ApiAuthFixtureClient("admin"), ApiAuthFixtureClient("user")
    assert asyncio.run(first.authenticate())
    token = first.default_headers["Authorization"]
    assert send(second, "/api/admin", headers={"Authorization": token}).status == 401
    before = first.requests
    first.reset_auth_session()
    assert first.requests == before and "Authorization" not in first.default_headers
    assert send(first, "/api/admin", headers={"Authorization": token}).status == 401


def test_request_history_and_request_properties_are_defensive():
    client = ApiAuthFixtureClient("user")
    request = client.login_request
    request.body = "changed"
    assert json.loads(client.login_request.body)["username"] == "api-user"
    asyncio.run(client.send(client.login_request))
    history = client.requests
    history[0].headers.clear()
    history.clear()
    assert client.requests[0].headers["content-type"] == "application/json"
    client.close()
    with pytest.raises(RuntimeError, match="closed"):
        send(client, "/api/profile")


def test_same_identity_instances_do_not_share_bearer_sessions():
    first, second = ApiAuthFixtureClient("user"), ApiAuthFixtureClient("user")
    assert asyncio.run(first.authenticate()) and asyncio.run(second.authenticate())
    first_token = first.default_headers["Authorization"]
    assert first_token != second.default_headers["Authorization"]
    assert send(second, "/api/profile", headers={"Authorization": first_token}).status == 401


def test_unknown_identity_is_rejected():
    with pytest.raises(ValueError):
        ApiAuthFixtureClient("operator")
