"""Pure login proof tests: no requests, credentials emitted or external I/O."""
import json

import pytest

from agenticscanner.infra.auth_verification import (
    build_login_fields, evaluate_login_verification, parse_raw_http_response,
    validate_login_verification,
)


LOGIN = "https://app.example.test/login"
VERIFY = "https://app.example.test/account"
MARKER = "Fixture private dashboard"
FORM = '<form action="/login"><input name="user"><input name="password" type="password"></form>'


def config():
    return validate_login_verification(LOGIN, VERIFY, MARKER)


def response(status=200, body=MARKER, headers=None, **kwargs):
    return {"status": status, "body": body, "headers": {} if headers is None else headers, "url": VERIFY, "error": "", **kwargs}


@pytest.mark.parametrize("anonymous", [response(401, "Denied"), response(403, "Denied"),
    response(302, "", {"Location": "/login?next=%2Faccount"}), response(200, FORM)])
def test_explicit_anonymous_denial_and_authenticated_marker_verify(anonymous):
    result = evaluate_login_verification(config(), anonymous, response())
    assert result == {"verified": True, "status": "verified", "reason": "protected_resource_marker_confirmed", "role": "user"}


@pytest.mark.parametrize("anonymous,authenticated,reason", [
    (response(), response(), "marker_present_anonymously"),
    (response(200, "Public"), response(), "anonymous_access_not_denied"),
    (response(302, "", {"Location": "https://other.test/login"}), response(), "anonymous_access_not_denied"),
    (response(302, "", {"Location": "/elsewhere"}), response(), "anonymous_access_not_denied"),
    (response(302, ""), response(), "anonymous_access_not_denied"),
    (response(401, "Denied"), response(200, "Welcome"), "authenticated_marker_missing"),
    (response(401, "Denied"), response(302, MARKER, {"location": "/login"}), "authenticated_response_not_successful"),
    (response(401, "Denied"), response(200, MARKER, {"location": "/login"}), "authenticated_response_not_successful"),
    (response(401, "Denied"), response(401, MARKER), "authenticated_response_not_successful"),
    (response(401, "Denied"), response(200, MARKER + FORM), "authenticated_login_form"),
    (response(401, "Denied"), response(error="secret token"), "transport_error"),
])
def test_unverified_paths_are_explicit_and_sanitized(anonymous, authenticated, reason):
    result = evaluate_login_verification(config(), anonymous, authenticated)
    assert result["verified"] is False and result["status"] == "unverified"
    assert result["reason"] == reason
    assert all(value not in json.dumps(result) for value in (LOGIN, VERIFY, MARKER, "secret token"))


@pytest.mark.parametrize("wrapper", ["<!--{}-->", "<script>const example = '{}';</script>", "<textarea>{}</textarea>", "<template>{}</template>"])
def test_inert_password_form_does_not_prove_anonymous_denial(wrapper):
    result = evaluate_login_verification(config(), response(200, wrapper.format(FORM)), response())
    assert result["reason"] == "anonymous_access_not_denied"


@pytest.mark.parametrize("change", [{"status": True}, {"status": 0}, {"body": None}, {"error": None},
    {"url": "https://other.test/account"}, {"url": LOGIN}, {"headers": {"Location": "/login", "location": "/other"}},
    {"headers": {"X-Test": "a\r\nb"}}, {"headers": []}])
def test_invalid_response_contract_fails_closed(change):
    result = evaluate_login_verification(config(), response(401, "Denied"), response(**change))
    assert result["reason"] == "invalid_response"


@pytest.mark.parametrize("login,verify", [
    (LOGIN, "http://app.example.test/account"), (LOGIN, "https://other.test/account"),
    (LOGIN, "https://user:secret@app.example.test/account"), (LOGIN, VERIFY + "#fragment"),
    (LOGIN, LOGIN + "?other=1"), (LOGIN, LOGIN + "/"),
    (LOGIN, "https://app.example.test/a/../log%69n"),
    (LOGIN, "https://app.example.test/%252e%252e/account"),
    (LOGIN, "https://app.example.test/a%2faccount"), (LOGIN, "file:///account"),
    (LOGIN, "https://app.example.test:0/account"),
])
def test_invalid_verification_configuration(login, verify):
    with pytest.raises(ValueError):
        validate_login_verification(login, verify, MARKER)


@pytest.mark.parametrize("marker,role", [("", "user"), (" ", "user"), ("x" * 513, "user"), ("a\nb", "user"), (MARKER, "admin<script>"), (MARKER, "x" * 33)])
def test_invalid_marker_and_role(marker, role):
    with pytest.raises(ValueError):
        validate_login_verification(LOGIN, VERIFY, marker, role)


def test_default_port_and_host_normalize_but_preserve_configured_role():
    cfg = validate_login_verification("https://APP.example.test:443/login", VERIFY, MARKER, "admin")
    assert cfg["login_url"] == LOGIN
    assert evaluate_login_verification(cfg, response(401, "Denied"), response())["role"] == "admin"


@pytest.mark.parametrize("raw,status,headers,body", [
    ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nHello", 200, {"content-type": "text/html"}, "Hello"),
    ("HTTP/2 302\nLocation: /login\n\n", 302, {"location": "/login"}, ""),
    ("HTTP/1.1 200 OK\r\nSet-Cookie: first=secret\r\nSet-Cookie: second=secret\r\n\r\nOK", 200, {"set-cookie": "<multiple>"}, "OK"),
])
def test_parse_one_native_http_response(raw, status, headers, body):
    parsed = parse_raw_http_response(raw)
    assert parsed == {"status": status, "headers": headers, "body": body, "url": "", "error": ""}


@pytest.mark.parametrize("raw", [
    "not HTTP", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\nOK",
    "HTTP/1.1 200 Connection established\r\n\r\nHTTP/1.1 200 OK\r\n\r\nOK",
    "HTTP/1.1 302 Found\r\nLocation: /login\r\nlocation: https://other.test\r\n\r\n",
    "HTTP/1.1 200 OK\r\n X-Folded: bad\r\n\r\n",
    "HTTP/1.1 200 OK\r\nBadHeader\r\n\r\n", "HTTP/1.1 200 OK\r\n\r\nsecret\x00",
])
def test_ambiguous_native_response_fails_closed_without_raw_error(raw):
    parsed = parse_raw_http_response(raw)
    assert parsed["status"] == 0 and parsed["error"] == "invalid_http_response"
    assert parsed["body"] == "" and parsed["headers"] == {}


def test_native_transport_failure_is_sanitized():
    result = parse_raw_http_response("secret", exit_code=1, error="secret credentials")
    assert result["error"] == "transport_error"
    assert "secret" not in json.dumps(result)


def test_login_fields_select_credentials_form_and_retain_companions():
    document = '<form><input name="q" value="decoy"></form><form><input value="csrf&amp;token" type="hidden" name="csrf"><input name="user" value="old"><input type="password" name="password"><button value="Sign &amp; in" name="submit">Sign in</button><input name="ignore" disabled value="secret"><input type="checkbox" name="unchecked"><input name="remember" type="checkbox" checked></form>'
    assert build_login_fields(document, "user", "password", "deniz", "secret", "lang=tr&empty=") == {
        "csrf": "csrf&token", "user": "deniz", "password": "secret", "submit": "Sign & in", "remember": "on", "lang": "tr", "empty": ""}


@pytest.mark.parametrize("document,extras", [("<form><input name='user'></form>", ""),
    (FORM + FORM, ""), (FORM, "password=override"), (FORM, "user=override"), (FORM, "bad"),
    (FORM, "x=1&x=2"), (FORM, "x=%ZZ"),
    ('<form><fieldset disabled><input name="user"><input name="password" type="password"></fieldset></form>', ""),
    ('<template>' + FORM + '</template>', ""),
])
def test_ambiguous_login_form_or_extra_fields_fail_closed(document, extras):
    with pytest.raises(ValueError):
        build_login_fields(document, "user", "password", "deniz", "secret", extras)
