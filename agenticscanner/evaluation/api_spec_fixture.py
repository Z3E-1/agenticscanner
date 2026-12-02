"""Saved API contracts and an independent in-memory implementation for API-1.

The contracts describe routes; they never execute a request. Authentication is
the fixture-only JSON helper inherited from the separate role fixture.
"""
from copy import deepcopy
import re
from urllib.parse import urlsplit

from agenticscanner.evaluation.api_auth_fixture import API_ORIGIN, ApiAuthFixtureClient


SENSITIVE_EXAMPLE = "fixture-sensitive-example"


def make_api_spec(version="openapi3"):
    """Return a fresh OpenAPI 3 or Swagger 2 document for the same fixed app."""
    if version not in ("openapi3", "swagger2"):
        raise ValueError("unsupported fixture specification version")
    modern = version == "openapi3"
    prefix = "#/components/schemas/" if modern else "#/definitions/"
    schemas = {
        "Profile": {"type": "object", "properties": {"role": {"type": "string"}, "display_name": {"type": "string"}, "marker": {"type": "string"}}},
        "ProfileUpdate": {"type": "object", "required": ["display_name"], "properties": {"display_name": {"type": "string", "example": SENSITIVE_EXAMPLE}}},
        "Admin": {"type": "object", "properties": {"role": {"type": "string"}, "notice": {"type": "string"}}},
        "AdminUpdate": {"type": "object", "required": ["notice"], "properties": {"notice": {"type": "string", "example": SENSITIVE_EXAMPLE}}},
        "Order": {"type": "object", "properties": {"id": {"type": "integer"}, "owner_role": {"type": "string"}, "item": {"type": "string"}}},
    }

    def operation(operation_id, response_schema=None, request_schema=None):
        success = {"description": "Fixture operation response"}
        if response_schema:
            schema = {"$ref": prefix + response_schema}
            if modern:
                success["content"] = {"application/json": {"schema": schema}}
            else:
                success["schema"] = schema
        result = {"operationId": operation_id, "responses": {"200": success, "401": {"description": "Authentication required"}}}
        if request_schema:
            schema = {"$ref": prefix + request_schema}
            if modern:
                field = "display_name" if request_schema == "ProfileUpdate" else "notice"
                result["requestBody"] = {"required": True, "content": {"application/json": {"schema": schema, "example": {field: SENSITIVE_EXAMPLE}}}}
            else:
                result["parameters"] = [{"name": "body", "in": "body", "required": True, "schema": schema}]
        return result

    paths = {
        "/api/profile": {"get": operation("getProfile", "Profile"), "patch": operation("patchProfile", "Profile", "ProfileUpdate")},
        "/api/admin": {"get": operation("getAdmin", "Admin"), "patch": operation("patchAdmin", "Admin", "AdminUpdate")},
        "/api/orders/{id}": {"get": operation("getOrder", "Order")},
        # Deliberate contract/runtime drift: the contract claims this route.
        "/api/missing": {"get": operation("getMissing")},
    }
    identifier = {"name": "id", "in": "path", "required": True}
    identifier.update({"schema": {"type": "integer", "minimum": 1, "example": 1}} if modern else {"type": "integer", "minimum": 1})
    paths["/api/orders/{id}"]["parameters"] = [identifier]
    for method in ("get", "patch"):
        paths["/api/admin"][method]["responses"]["403"] = {"description": "Administrator role required"}
    document = {"info": {"title": "Independent JSON API acceptance fixture", "version": "1.0.0"}, "paths": paths,
                "security": [{"FixtureBearer": []}]}
    if modern:
        document.update(openapi="3.0.3", servers=[{"url": API_ORIGIN}], components={"schemas": schemas,
                        "securitySchemes": {"FixtureBearer": {"type": "http", "scheme": "bearer"}}})
    else:
        document.update(swagger="2.0", host=urlsplit(API_ORIGIN).netloc, schemes=["https"], basePath="/",
                        consumes=["application/json"], produces=["application/json"], definitions=schemas,
                        securityDefinitions={"FixtureBearer": {"type": "apiKey", "in": "header", "name": "Authorization"}})
    return deepcopy(document)


class SpecFixtureClient(ApiAuthFixtureClient):
    """Fixed app behavior independent of the supplied or mutated contract."""

    async def send(self, request, follow_redirects=None):
        # The base transport validates, logs an independent Request snapshot, and
        # handles the HTML-independent JSON session/profile/admin implementation.
        result = await super().send(request, follow_redirects=follow_redirects)
        parsed = urlsplit(request.url)
        if f"{parsed.scheme}://{parsed.netloc}" != API_ORIGIN:
            return result
        order = re.fullmatch(r"/api/orders/([A-Za-z0-9_-]{1,48})", parsed.path)
        if parsed.path not in ("/api/health", "/api/missing") and not order:
            return result
        if request.method != "GET":
            return self._reply(request, 405, {"error": "method not allowed"}, {"allow": "GET"})
        if parsed.path == "/api/health":
            return self._reply(request, 200, {"status": "healthy", "fixture": "undisclosed-route"})
        if parsed.path == "/api/missing":
            return self._reply(request, 404, {"error": "declared fixture route is missing"})
        headers = self._requests[-1].headers
        authorization = headers.get("authorization", "")
        role = self._tokens.get(authorization[7:]) if authorization.startswith("Bearer ") else None
        if role is None:
            return self._reply(request, 401, {"error": "authentication required"})
        identifier = order.group(1)
        if identifier not in {"1", "2"}:
            return self._reply(request, 404, {"error": "fixture order not found"})
        return self._reply(request, 200, {"id": int(identifier), "owner_role": role, "item": "Fixture order " + identifier})
