"""API specification fixtures describe fixed in-memory routes, never execute docs."""
import asyncio
import json

import pytest

from agenticscanner.evaluation.api_spec_fixture import API_ORIGIN, SENSITIVE_EXAMPLE, SpecFixtureClient, make_api_spec
from agenticscanner.scanners.web_audit import Request


def send(client, path, method="GET"):
    return asyncio.run(client.send(Request(url=API_ORIGIN + path, method=method), follow_redirects=False))


@pytest.mark.parametrize("version", ["openapi3", "swagger2"])
def test_specs_describe_same_operations_with_correct_origin_and_path_parameter(version):
    spec = make_api_spec(version)
    assert set(spec["paths"]) == {"/api/profile", "/api/admin", "/api/orders/{id}", "/api/missing"}
    assert set(spec["paths"]["/api/profile"]) == {"get", "patch"}
    assert set(spec["paths"]["/api/admin"]) == {"get", "patch"}
    assert spec["paths"]["/api/orders/{id}"]["parameters"][0]["in"] == "path"
    if version == "openapi3":
        assert spec["openapi"] == "3.0.3" and spec["servers"] == [{"url": API_ORIGIN}]
        assert "requestBody" in spec["paths"]["/api/profile"]["patch"]
    else:
        assert spec["swagger"] == "2.0" and spec["basePath"] == "/"
        assert "https://" + spec["host"] == API_ORIGIN and spec["schemes"] == ["https"]
        assert spec["paths"]["/api/profile"]["patch"]["parameters"][0]["in"] == "body"
    assert SENSITIVE_EXAMPLE in json.dumps(spec)
    assert "/api/health" not in spec["paths"]


@pytest.mark.parametrize("version", ["openapi3", "swagger2"])
def test_saved_specifications_are_defensive_and_cannot_change_runtime(version):
    client = SpecFixtureClient("user")
    spec = make_api_spec(version)
    spec["paths"]["/api/missing"]["get"]["responses"]["200"]["description"] = "now implemented"
    spec["paths"]["/api/orders/{id}"]["delete"] = {"operationId": "arbitrary-doc-action"}
    assert "delete" not in make_api_spec(version)["paths"]["/api/orders/{id}"]
    assert client.requests == []
    assert send(client, "/api/missing").status == 404
    assert send(client, "/api/orders/1", "DELETE").status == 405
    assert SENSITIVE_EXAMPLE not in json.dumps([request.body for request in client.requests])


@pytest.mark.parametrize("identity", ["anonymous", "user", "admin"])
def test_orders_roles_and_independent_undisclosed_route(identity):
    client = SpecFixtureClient(identity)
    assert asyncio.run(client.authenticate()) is (identity != "anonymous")
    response = send(client, "/api/orders/1")
    assert response.status == (401 if identity == "anonymous" else 200)
    if identity != "anonymous":
        assert json.loads(response.text) == {"id": 1, "owner_role": identity, "item": "Fixture order 1"}
        assert send(client, "/api/orders/2").status == 200
        assert send(client, "/api/orders/999").status == 404
    assert send(client, "/api/missing").status == 404
    assert send(client, "/api/health").status == 200
    assert send(client, "/api/profile").status == (401 if identity == "anonymous" else 200)
    assert send(client, "/api/admin").status == {"anonymous": 401, "user": 403, "admin": 200}[identity]


@pytest.mark.parametrize("path", ["/api/orders/1", "/api/missing", "/api/health"])
@pytest.mark.parametrize("method", ["POST", "PATCH", "DELETE", "get"])
def test_spec_specific_routes_do_not_coerce_or_execute_unsupported_methods(path, method):
    client = SpecFixtureClient("admin")
    assert asyncio.run(client.authenticate())
    assert send(client, path, method).status == 405
    assert client.requests[-1].method == method


def test_added_routes_log_defensive_requests_and_do_not_share_authentication():
    user, anonymous = SpecFixtureClient("user"), SpecFixtureClient()
    assert asyncio.run(user.authenticate())
    request = Request(url=API_ORIGIN + "/api/orders/1", headers={"Accept": "application/json"})
    assert asyncio.run(user.send(request)).status == 200
    request.headers["Accept"] = "mutated"
    snapshot = user.requests
    snapshot[-1].headers.clear()
    assert user.requests[-1].headers["accept"] == "application/json"
    assert send(anonymous, "/api/orders/1").status == 401
    user.reset_auth_session()
    assert send(user, "/api/orders/1").status == 401
    user.close()
    with pytest.raises(RuntimeError, match="closed"):
        send(user, "/api/health")


def test_unknown_spec_version_rejected():
    with pytest.raises(ValueError):
        make_api_spec("untrusted")
