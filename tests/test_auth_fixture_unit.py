"""No sockets: independent form/session fixture semantics for APP-1."""
import asyncio
from html.parser import HTMLParser
from urllib.parse import urlencode

import pytest

from agenticscanner.evaluation.auth_fixtures import AuthFixtureClient, ORIGIN
from agenticscanner.scanners.web_audit import Request


def send(client, path, method="GET", body=None):
    return asyncio.run(client.send(Request(url=ORIGIN + path, method=method, body=body), follow_redirects=False))


def form_fields(client):
    class Form(HTMLParser):
        fields = None
        def __init__(self):
            super().__init__(convert_charrefs=True)
            self.fields = {}
        def handle_starttag(self, tag, attrs):
            attrs = dict(attrs)
            if tag == "input" and attrs.get("name"):
                self.fields[attrs["name"]] = attrs.get("value", "")
    parser = Form()
    parser.feed(send(client, "/login").text)
    fields = parser.fields
    fields.update(username=client.login_config["username"], password=client.login_config["password"])
    return fields


def login(client, fields=None):
    return send(client, "/login", "POST", urlencode(fields if fields is not None else form_fields(client)))


@pytest.mark.parametrize("role", ["user", "admin"])
def test_real_html_fields_decode_and_valid_credentials_create_fresh_session(role):
    client = AuthFixtureClient(role)
    assert send(client, "/account").status == 401
    fields = form_fields(client)
    assert fields["csrf_token"] == "csrf&fixture=one"
    assert fields["tenant"] == "fixture<tenant>"
    assert fields["submit"] == "Sign in & continue"
    assert fields["return_to"] == "/account?view=full&tab=profile"
    result = login(client, fields)
    assert result.status == 302 and result.headers["location"] == "/account"
    assert result.chain_set_cookie
    account = send(client, "/account")
    assert account.status == 200 and client.success_marker in account.text
    assert client.authenticated_role == role
    assert send(client, "/admin").status == (200 if role == "admin" else 403)


@pytest.mark.parametrize("field", ["csrf_token", "tenant", "return_to", "submit", "username", "password"])
@pytest.mark.parametrize("mutation", ["missing", "wrong"])
def test_every_form_companion_and_credential_is_validated(field, mutation):
    client = AuthFixtureClient()
    fields = form_fields(client)
    if mutation == "missing":
        fields.pop(field)
    else:
        fields[field] = "incorrect"
    result = login(client, fields)
    assert result.status == 200 and result.chain_set_cookie
    assert client.authenticated_role is None
    assert send(client, "/account").status == 401


def test_duplicate_form_fields_and_unknown_fields_are_rejected():
    client = AuthFixtureClient()
    fields = form_fields(client)
    for suffix in ("&username=fixture-user", "&extra=unrecognized"):
        assert send(client, "/login", "POST", urlencode(fields) + suffix).status == 200
        assert client.authenticated_role is None


@pytest.mark.parametrize("scenario", ["wrong_password", "expired_session", "redirect_login"])
def test_failed_expired_and_back_to_login_scenarios_do_not_unlock_account(scenario):
    client = AuthFixtureClient(scenario=scenario)
    result = login(client)
    if scenario == "wrong_password":
        assert result.status == 200 and result.chain_set_cookie
    elif scenario == "redirect_login":
        assert result.status == 302 and result.headers["location"] == "/login"
    else:
        assert result.status == 302
    assert send(client, "/account").status == 401


def test_public_marker_is_identical_before_and_after_authentication():
    client = AuthFixtureClient(scenario="public_marker")
    assert client.login_config["verify_url"] == ORIGIN + "/public"
    before = send(client, "/public")
    assert client.success_marker in before.text
    login(client)
    assert send(client, "/public").text == before.text


def test_reset_discards_existing_login_without_hiding_attempt_history():
    client = AuthFixtureClient()
    assert login(client).status == 302
    assert send(client, "/account").status == 200
    history = client.requests
    client.reset_auth_session()
    assert client.authenticated_role is None
    assert client.requests == history
    assert send(client, "/account").status == 401
    fields = form_fields(client)
    fields["password"] = "wrong-after-prior-valid-session"
    assert login(client, fields).status == 200
    assert send(client, "/account").status == 401


def test_role_sessions_do_not_leak_across_instances_and_anonymous_cannot_login():
    admin, user, anonymous = (AuthFixtureClient(role) for role in ("admin", "user", "anonymous"))
    login(admin)
    assert send(admin, "/admin").status == 200
    assert send(user, "/account").status == 401
    assert login(anonymous).status == 200
    assert send(anonymous, "/admin").status == 401


def test_request_history_and_login_config_are_defensive_copies_and_close_invalidates_session():
    client = AuthFixtureClient()
    request = Request(url=ORIGIN + "/login", headers={"Accept": "text/html"})
    asyncio.run(client.send(request))
    request.headers["Accept"] = "mutated"
    history = client.requests
    history[0].headers["Accept"] = "modified history"
    history.clear()
    assert client.requests[0].headers == {"Accept": "text/html"}
    config = client.login_config
    config["password"] = "mutation"
    assert client.login_config["password"] == "fixture-password-user"
    login(client)
    client.close()
    assert client.closed and client.authenticated_role is None
    with pytest.raises(RuntimeError, match="closed"):
        send(client, "/account")


@pytest.mark.parametrize("role,scenario", [("operator", "good"), ("user", "unknown")])
def test_unknown_fixture_settings_fail(role, scenario):
    with pytest.raises(ValueError):
        AuthFixtureClient(role, scenario)
