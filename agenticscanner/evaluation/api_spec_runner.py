"""Repeatable API contract/observation acceptance on fixed in-memory requests."""
import json

from agenticscanner.evaluation.api_spec_fixture import API_ORIGIN, SpecFixtureClient, make_api_spec
from agenticscanner.infra.api_coverage import ApiCoverage
from agenticscanner.scanners.web_audit import Request


async def run_api_spec_evaluation(version="openapi3"):
    model = ApiCoverage(make_api_spec(version), API_ORIGIN)
    client = SpecFixtureClient(identity="user")
    try:
        if not await client.authenticate():
            raise ValueError("Fixture authentication failed")
        for method, path, body in (
            ("GET", "/api/profile", None), ("PATCH", "/api/profile", {"display_name": "Fixture explicit update"}),
            ("GET", "/api/admin", None), ("GET", "/api/orders/1", None),
            ("GET", "/api/missing", None), ("GET", "/api/health", None),
            ("POST", "/api/profile", {}),
        ):
            request = Request(method=method, url=API_ORIGIN + path, body=json.dumps(body) if body is not None else None,
                headers={"Content-Type": "application/json"} if body is not None else {}, content_type="json" if body is not None else "")
            response = await client.send(request, follow_redirects=False)
            model.assess_request(request.url, request.method, headers=request.headers,
                                 body=request.body, headers_complete=True)
            model.observe(request.url, request.method, response.status, error=bool(response.error),
                          identity="user", identity_verified=True)
        report = model.report()
        summary = report["summary"]
        report.update(evidence_kind="local_api_spec_fixture_execution", profile="in-memory-python",
            platform_execution_verified=False, native_json_login_verified=False,
            request_count=len(client.requests),
            regression_passed=(summary["declared"] == 6 and summary["attempted"] == 5
                and summary["declared_untested"] == 1 and summary["unmatched_runtime"] == 2
                and summary["status_counts"]["not_found"] == 1
                and summary["status_counts"]["method_not_allowed"] == 1
                and report["request_applicability"]["status_counts"] == {
                    "requirements_met": 5, "requirements_missing": 0, "unknown": 0, "unmatched": 2}))
        return report
    finally:
        client.close()
