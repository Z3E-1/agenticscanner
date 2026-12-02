"""Discovery uses mocked command results; no curl/SSH/network ever executes."""
import json
from urllib.parse import urlsplit

import pytest

from agenticscanner.evaluation.api_spec_fixture import API_ORIGIN, SENSITIVE_EXAMPLE, make_api_spec
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.tools.api_security_tool import APISecurityTool, OPENAPI_PATHS
from agenticscanner.tools.base import ToolResult


def result(stdout="", success=True, code=0, stderr=""):
    return ToolResult(tool_name="curl", command="private command", stdout=stdout, stderr=stderr,
                      return_code=code, execution_time=0, success=success)


@pytest.mark.parametrize("method", ["head", "options"])
def test_metadata_preserves_declared_read_methods(monkeypatch, method):
    spec = make_api_spec()
    spec["paths"]["/api/metadata"] = {method: {"responses": {"200": {"description": "metadata"}}}}
    tool, calls = discovery_tool(monkeypatch, candidates={"/openapi.json": json.dumps(spec)})
    discovered = tool.discover_spec(API_ORIGIN)
    assert discovered.success
    assert any(endpoint["method"] == method.upper() for endpoint in discovered.parsed_data["endpoints"])
    assert all(method.upper() not in command for command in calls)  # metadata import sends no new method


def discovery_tool(monkeypatch, candidates=None, fail_probe=False, fail_fetch=False, probe_text=None, fetch_status=200):
    candidates = candidates or {}
    calls = []
    tool = APISecurityTool()
    def run(command, timeout):
        calls.append(list(command))
        url = next(part for part in command if part.startswith("https://"))
        path = urlsplit(url).path
        body = candidates.get(path)
        if "-o" in command:
            if fail_probe:
                return result("200|application/json|1000", False, 7, "private-token transport failure")
            if probe_text is not None:
                return result(probe_text)
            return result(f"200|application/json|{len(body)}" if body is not None else "404|application/json|0")
        if fail_fetch:
            return result("private-token body", False, 7, "private-token fetch failure")
        return result((body or "") + "\n" + str(fetch_status))
    monkeypatch.setattr(tool, "_run_command", run)
    return tool, calls


@pytest.mark.parametrize("version", ["openapi3", "swagger2"])
def test_valid_spec_success_is_validated_and_private_document_not_printed(monkeypatch, version):
    spec = make_api_spec(version)
    spec["info"]["title"] = "private-title"
    tool, calls = discovery_tool(monkeypatch, {"/openapi.json": json.dumps(spec)})
    discovered = tool.discover_spec(API_ORIGIN, headers={"Authorization": "Bearer private-token"})
    assert discovered.success and discovered.return_code == 0
    data = discovered.parsed_data
    assert data["discovery_status"] == "valid_spec_found"
    assert data["_api_spec_document"] == spec
    assert data["_api_spec_base_url"] == API_ORIGIN
    assert len(data["endpoints"]) == 6
    assert data["auth_schemes"] and data["specs_found"]
    assert all(endpoint["auth_required"] for endpoint in data["endpoints"])
    order = next(endpoint for endpoint in data["endpoints"] if endpoint["path"] == "/api/orders/{id}")
    assert order["parameters"] == ["id"]
    printed = discovered.command + discovered.stdout + discovered.stderr
    assert all(secret not in printed for secret in (SENSITIVE_EXAMPLE, "private-title", "private-token", API_ORIGIN, "ProfileUpdate"))
    assert json.loads(discovered.stdout)["endpoint_count"] == 6
    assert len(calls) == 2
    assert all("-X" not in command and "-d" not in command for command in calls)


def test_missing_spec_is_unsuccessful_skip_not_clean_or_available_claim(monkeypatch):
    tool, calls = discovery_tool(monkeypatch)
    discovered = tool.discover_spec(API_ORIGIN)
    assert not discovered.success and discovered.return_code != 0
    assert discovered.parsed_data["discovery_status"] == "spec_not_found"
    assert discovered.parsed_data["endpoints"] == []
    assert "_api_spec_document" not in discovered.parsed_data
    assert len(calls) == len(OPENAPI_PATHS)
    assert tool._spec is None and tool._endpoints == []


@pytest.mark.parametrize("body", [
    "<html>Swagger UI but not a JSON contract</html>", "[]", "null", "{broken",
    '{"openapi":"3.0.3","paths":null}',
    '{"openapi":"3.0.3","paths":{"/api/profile":[]}}',
    '{"openapi":"3.0.3","paths":{"/api/profile":{"get":[]}}}',
    '{"openapi":"3.0.3","openapi":"3.0.3","paths":{}}',
    '{"openapi":"3.0.3","paths":{},"x-example":NaN}',
])
def test_invalid_contract_is_not_success_or_unsanitized_output(monkeypatch, body):
    tool, _ = discovery_tool(monkeypatch, {"/openapi.json": body})
    discovered = tool.discover_spec(API_ORIGIN)
    assert not discovered.success
    assert discovered.parsed_data["discovery_status"] == "discovery_incomplete"
    assert discovered.parsed_data["probe_errors"]["invalid_spec_document"] == 1
    assert "_api_spec_document" not in discovered.parsed_data
    assert body not in discovered.stdout


@pytest.mark.parametrize("options,reason", [
    ({"fail_probe": True}, "transport_failed"),
    ({"fail_fetch": True}, "transport_failed"),
    ({"fetch_status": 403}, "fetch_http_unusable"),
    ({"fetch_status": 500}, "fetch_http_unusable"),
    ({"probe_text": "private-token metadata"}, "invalid_probe_metadata"),
    ({"probe_text": "200|application/json|not-a-number"}, "invalid_probe_metadata"),
    ({"probe_text": "200|application/json|9999999999"}, "spec_size_invalid"),
    ({"probe_text": "403|application/json|1000"}, "probe_http_unusable"),
    ({"probe_text": "429|application/json|1000"}, "probe_http_unusable"),
])
def test_failed_metadata_and_failed_fetches_never_imply_valid_spec(monkeypatch, options, reason):
    tool, _ = discovery_tool(monkeypatch, {"/openapi.json": json.dumps(make_api_spec())}, **options)
    discovered = tool.discover_spec(API_ORIGIN)
    assert not discovered.success
    assert discovered.parsed_data["probe_errors"][reason] >= 1
    assert "private-token" not in discovered.stdout + discovered.stderr


def test_invalid_first_candidate_does_not_hide_later_valid_contract(monkeypatch):
    tool, calls = discovery_tool(monkeypatch, {"/openapi.json": "not-json", "/swagger.json": json.dumps(make_api_spec("swagger2"))})
    discovered = tool.discover_spec(API_ORIGIN)
    assert discovered.success and discovered.parsed_data["incomplete"] is True
    assert discovered.parsed_data["specs_found"][0]["path"] == "/swagger.json"
    assert len(calls) == 5  # probe/fetch invalid, YAML404, probe/fetch valid


def test_a_new_failed_discovery_cannot_reuse_previously_valid_endpoints(monkeypatch):
    tool, _ = discovery_tool(monkeypatch, {"/openapi.json": json.dumps(make_api_spec())})
    assert tool.discover_spec(API_ORIGIN).success
    monkeypatch.setattr(tool, "_run_command", lambda *args, **kwargs: result("404|application/json|0"))
    assert not tool.discover_spec(API_ORIGIN).success
    assert tool._spec is None and tool._endpoints == []


@pytest.mark.parametrize("base", [API_ORIGIN + "?token=private-token", "https://user:private-token@api-auth-fixture.invalid", API_ORIGIN + "#private-token", "file:///private-token"])
def test_invalid_base_is_rejected_without_transport_or_secret_output(monkeypatch, base):
    tool, calls = discovery_tool(monkeypatch)
    discovered = tool.discover_spec(base)
    assert not discovered.success and not calls
    assert "private-token" not in discovered.stdout + discovered.stderr + discovered.command


def test_policy_denial_propagates_instead_of_becoming_missing_spec(monkeypatch):
    tool = APISecurityTool()
    def denied(*args, **kwargs):
        raise PolicyBlockedError("request_budget_exhausted")
    monkeypatch.setattr(tool, "_run_command", denied)
    with pytest.raises(PolicyBlockedError, match="request_budget_exhausted"):
        tool.discover_spec(API_ORIGIN)


def test_command_exception_is_sanitized(monkeypatch):
    tool = APISecurityTool()
    def failed(*args, **kwargs):
        raise RuntimeError("private-token exception diagnostics")
    monkeypatch.setattr(tool, "_run_command", failed)
    discovered = tool.discover_spec(API_ORIGIN)
    assert not discovered.success
    assert discovered.parsed_data["probe_errors"]["transport_failed"] == len(OPENAPI_PATHS)
    assert "private-token" not in discovered.stdout + discovered.stderr


def test_full_scan_summary_never_serializes_discovery_private_document(monkeypatch):
    tool, _ = discovery_tool(monkeypatch, {"/openapi.json": json.dumps(make_api_spec())})
    empty = result("{}")
    empty.parsed_data = {}
    monkeypatch.setattr(tool, "test_bfla", lambda *args, **kwargs: empty)
    monkeypatch.setattr(tool, "test_rate_limit_bypass", lambda *args, **kwargs: empty)
    report = tool.full_scan(API_ORIGIN)
    assert SENSITIVE_EXAMPLE not in report.stdout
    assert "_api_spec_document" not in report.stdout
    assert "_api_spec_base_url" not in report.parsed_data["spec_discovery"]
    assert report.parsed_data["spec_discovery"]["discovery_status"] == "valid_spec_found"
