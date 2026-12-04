"""Application semantics are exercised without HTTP sockets or a scanner oracle."""

import asyncio
from dataclasses import FrozenInstanceError
from urllib.parse import parse_qs

import pytest

from agenticscanner.evaluation.local_fixtures import FixtureRequestError, make_cases
from agenticscanner.scanners.web_audit import InsertionPoint


def case(identity):
    return next(item for item in make_cases() if item.id == identity)


def run(awaitable):
    return asyncio.run(awaitable)


def mutate(fixture, value):
    return InsertionPoint(fixture.kind, fixture.param, fixture.request, "apple").mutate(value)


def test_cases_are_frozen_and_requests_are_fresh():
    cases = make_cases()
    assert len(cases) == 25
    assert len({item.id for item in cases}) == 25
    assert sum(item.expected_status == "blocked" for item in cases) == 1
    with pytest.raises(FrozenInstanceError):
        cases[0].id = "changed"
    request = cases[0].request
    request.url = "https://unrelated.test"
    assert cases[0].request.url != request.url


@pytest.mark.parametrize("prefix", ["web-sqli", "api-json-sqli", "auth-form-sqli"])
def test_sql_fixtures_execute_real_query_and_parameterized_control(prefix):
    vulnerable, safe = case(prefix + "-vulnerable"), case(prefix + "-safe")
    for fixture, expected_status in ((vulnerable, 500), (safe, 200)):
        transport = fixture.create_transport()
        try:
            baseline = run(transport.send(fixture.request))
            assert baseline.status == 200 and "apple" in baseline.text
            broken = run(transport.send(mutate(fixture, "apple'")))
            assert broken.status == expected_status
            if fixture.vulnerable:
                assert "sqlite3.OperationalError" in broken.text
                expanded = run(transport.send(mutate(fixture, "apple' OR '1'='1")))
                assert expanded.status == 200
                assert "banana" in expanded.text and "pear" in expanded.text
            else:
                assert "sqlite3." not in broken.text
                assert "apple'" not in broken.text
        finally:
            transport.close()


@pytest.mark.parametrize("vulnerable", [True, False])
def test_html_renderer_raw_vs_escaped_independent_of_scanner(vulnerable):
    fixture = case("web-xss-" + ("vulnerable" if vulnerable else "safe"))
    transport = fixture.create_transport()
    try:
        response = run(transport.send(mutate(fixture, '<strong title="a">hello & goodbye</strong>')))
        assert response.status == 200
        assert ('<strong title="a">' in response.text) is vulnerable
        assert ("&lt;strong" in response.text) is not vulnerable
    finally:
        transport.close()


def test_form_mutation_retains_cookie_csrf_submit_and_authentication():
    fixture = case("auth-form-sqli-vulnerable")
    transport = fixture.create_transport()
    try:
        request = mutate(fixture, "apple'")
        response = run(transport.send(request))
        assert response.status == 500
        body = parse_qs(transport.request_log[-1].body)
        assert body["csrf_token"] == ["fixture-csrf-token"]
        assert body["submit"] == ["Search"]
        assert transport.request_log[-1].headers["Cookie"] == fixture.request.headers["Cookie"]
        request.headers.pop("Cookie")
        assert run(transport.send(request)).status == 401
        request = fixture.request
        request.body = request.body.replace("fixture-csrf-token", "wrong")
        assert run(transport.send(request)).status == 403
    finally:
        transport.close()


def test_unauthenticated_case_is_explicitly_blocked():
    fixture = case("auth-form-unauthenticated")
    transport = fixture.create_transport()
    try:
        assert fixture.expected_status == "blocked"
        assert fixture.expected_categories == ()
        assert run(transport.send(fixture.request)).status == 401
    finally:
        transport.close()


@pytest.mark.parametrize("attribute,value", [
    ("url", "https://other.test/search?q=apple"),
    ("url", "https://fixture.example.test:443/search?q=apple"),
    ("url", "https://fixture.example.test/search?q=apple#fragment"),
    ("url", "https://fixture.example.test/other?q=apple"),
    ("url", "https://fixture.example.test/search?q=apple&q=pear"),
    ("url", "https://fixture.example.test/search?q=apple&extra=x"),
    ("method", "POST"), ("body", "q=apple"),
])
def test_unexpected_requests_fail_closed(attribute, value):
    fixture = case("web-sqli-vulnerable")
    transport = fixture.create_transport()
    try:
        request = fixture.request
        setattr(request, attribute, value)
        with pytest.raises(FixtureRequestError):
            run(transport.send(request))
    finally:
        transport.close()


@pytest.mark.parametrize("body", ['{"q":"apple","q":"pear"}', '["apple"]', '{bad', '{"q":1}'])
def test_invalid_json_rejected(body):
    fixture = case("api-json-sqli-vulnerable")
    transport = fixture.create_transport()
    try:
        request = fixture.request
        request.body = body
        with pytest.raises(FixtureRequestError):
            run(transport.send(request))
    finally:
        transport.close()


def test_memory_database_rejects_stacked_writes_and_survives():
    fixture = case("web-sqli-vulnerable")
    transport = fixture.create_transport()
    try:
        rejected = run(transport.send(mutate(fixture, "apple'; DROP TABLE products; --")))
        assert rejected.status == 500
        assert "apple" in run(transport.send(fixture.request)).text
    finally:
        transport.close()


def test_request_budget_close_and_log_isolation():
    fixture = case("web-sqli-safe")
    transport = fixture.create_transport()
    transport.max_requests = 1
    assert run(transport.send(fixture.request)).status == 200
    assert transport.requests == 1
    transport.request_log[0].url = "changed"
    assert transport.request_log[0].url == fixture.request.url
    with pytest.raises(FixtureRequestError, match="budget"):
        run(transport.send(fixture.request))
    transport.close()
    transport.close()
    with pytest.raises(FixtureRequestError, match="closed"):
        run(transport.send(fixture.request))


@pytest.mark.parametrize("follow_redirects", [None, False, True])
def test_client_redirect_option_is_accepted_without_redirects(follow_redirects):
    fixture = case("web-sqli-safe")
    transport = fixture.create_transport()
    try:
        response = run(transport.send(fixture.request, follow_redirects=follow_redirects))
        assert response.status == 200
        assert response.url == fixture.request.url
    finally:
        transport.close()


def test_large_allocating_sql_function_is_denied_without_mutation():
    fixture = case("web-sqli-vulnerable")
    transport = fixture.create_transport()
    try:
        response = run(transport.send(mutate(fixture, "apple' UNION SELECT zeroblob(1000000000) --")))
        assert response.status == 500
        assert "apple" in run(transport.send(fixture.request)).text
    finally:
        transport.close()
