"""Exercise identity/method coverage against two built-in in-memory applications."""
import json

from agenticscanner.evaluation.auth_fixtures import AuthFixtureClient, ORIGIN
from agenticscanner.evaluation.api_auth_fixture import ApiAuthFixtureClient, API_ORIGIN
from agenticscanner.infra.identity_coverage import IdentityCoverage
from agenticscanner.scanners.web_audit import Request, _establish_login


async def run_identity_evaluation(client_factories=None):
    """No arbitrary input, targets or providers; factories are a Python test seam."""
    factories = client_factories or {
        "html": lambda identity: AuthFixtureClient(role=identity),
        "api": lambda identity: ApiAuthFixtureClient(identity=identity),
    }
    reports = []
    for fixture, origin, routes in (
        ("html", ORIGIN, (("/account", "GET"), ("/admin", "GET"))),
        ("api", API_ORIGIN, (("/api/profile", "GET"), ("/api/admin", "GET"),
                             ("/api/profile", "PATCH"), ("/api/admin", "PATCH"))),
    ):
        clients, identities, authentication, counts = {}, {}, {}, {}
        try:
            for identity in ("anonymous", "user", "admin"):
                client = factories[fixture](identity)
                clients[identity] = client
                verified = False
                error_type = None
                if identity != "anonymous":
                    try:
                        verified = (await _establish_login(client, client.login_config) if fixture == "html"
                                    else await client.authenticate())
                    except Exception as exc:
                        error_type = type(exc).__name__
                identities[identity] = {"verified": bool(verified), "role": identity}
                authentication[identity] = {"verified": bool(verified), "error_type": error_type}
            operations = [{"url": origin + path, "method": method,
                "expected_access": {identity: "denied" if identity == "anonymous" or
                    (path.endswith("/admin") and identity != "admin") else "allowed"
                    for identity in identities}} for path, method in routes]
            matrix = IdentityCoverage(origin, identities, operations)
            indexed = {matrix.operation_id(operation["url"], operation["method"]): operation for operation in operations}
            for cell in matrix.worklist():
                operation = indexed[cell["operation_id"]]
                body = None
                if operation["method"] == "PATCH":
                    field = "notice" if operation["url"].endswith("/admin") else "display_name"
                    body = json.dumps({field: "Fixture matrix update"})
                request = Request(method=operation["method"], url=operation["url"], body=body,
                    content_type="json" if body is not None else "",
                    headers={"Content-Type": "application/json"} if body is not None else {})
                try:
                    response = await clients[cell["identity"]].send(request, follow_redirects=False)
                    matrix.record(cell["identity"], operation["url"], operation["method"], status_code=response.status,
                                  error=bool(response.error) or response.status == 0 or response.status >= 500)
                except Exception:
                    matrix.record(cell["identity"], operation["url"], operation["method"], error=True)
            report = matrix.report()
            report.update(fixture=fixture, authentication=authentication,
                authentication_source="production_form_login_proof" if fixture == "html" else "fixture_json_login_helper")
        finally:
            for identity, client in clients.items():
                counts[identity] = len(client.requests)
                client.close()
        report["request_counts"] = counts
        summary = report["summary"]
        report["regression_passed"] = summary["expectations_matched"] == summary["total_cells"]
        reports.append(report)
    return {"schema_version": 1, "evidence_kind": "local_identity_fixture_execution", "profile": "in-memory-python",
            "lab_verified": False, "platform_execution_verified": False,
            "native_json_login_verified": False,
            "regression_passed": all(report["regression_passed"] for report in reports),
            "total_cells": sum(report["summary"]["total_cells"] for report in reports), "fixtures": reports}
