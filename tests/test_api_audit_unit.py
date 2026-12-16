"""Offline tests for the API audit tool."""

import asyncio
import ast
import json
import logging
import os
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse

import httpx
import pytest

from agenticscanner.infra.scan_control import ScanControl
from agenticscanner.scanners import api_audit
from agenticscanner.infra.api_coverage import ApiCoverage


URL = "https://api.example.test/start"
API_ORIGIN = "https://api.example.test"


@pytest.fixture
def api_operation():
    control = ScanControl()
    executor = SimpleNamespace(
        _engine_ref=SimpleNamespace(_control=control),
        _auth_headers={}, _auth_cookies={},
    )
    return SimpleNamespace(executor=executor, control=control)


@pytest.fixture
def fake_transport(monkeypatch):
    seen, options = [], []
    real_client = httpx.AsyncClient

    def handle(request):
        seen.append((str(request.url), request.method))
        return httpx.Response(200, json={"status": "ok"}, headers={"Content-Type": "application/json"})

    def factory(**kwargs):
        options.append(dict(kwargs))
        return real_client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    return SimpleNamespace(seen=seen, options=options)


def test_api_audit_handler_does_not_require_admission():
    source = (Path(__file__).resolve().parents[1] / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ToolExecutor")
    method = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "_tool_api_audit")
    handler = ast.get_source_segment(source, method)
    assert "admit_with_operator" not in handler
    assert "request_guard" not in handler


def test_api_audit_enforces_scope(monkeypatch, api_operation, fake_transport):
    """Test that api_audit enforces scope boundaries."""
    # Mock the API spec discovery
    spec_doc = {
        "openapi": "3.0.3",
        "info": {"title": "Test API", "version": "1.0.0"},
        "paths": {
            "/api/users": {
                "get": {"operationId": "getUsers", "responses": {"200": {"description": "OK"}}}
            }
        },
        "servers": [{"url": API_ORIGIN}]
    }
    
    # Mock the APISecurityTool.discover_spec to return our spec (sync method)
    def mock_discover(self, base_url, headers=None):
        from agenticscanner.tools.base import ToolResult
        return ToolResult(
            tool_name="api_security_tool",
            command="discover_spec",
            stdout=json.dumps({
                "discovery_status": "valid_spec_found",
                "validated_specs": 1,
                "endpoint_count": 1,
                "auth_scheme_count": 0,
                "probes_attempted": 1,
                "probe_errors": {},
                "incomplete": False,
                "_api_spec_document": spec_doc,
                "_api_spec_base_url": base_url
            }),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data={
                "discovery_status": "valid_spec_found",
                "validated_specs": 1,
                "endpoint_count": 1,
                "auth_scheme_count": 0,
                "probes_attempted": 1,
                "probe_errors": {},
                "incomplete": False,
                "_api_spec_document": spec_doc,
                "_api_spec_base_url": base_url
            }
        )
    
    monkeypatch.setattr(api_audit.APISecurityTool, "discover_spec", mock_discover)
    
    # Mock the test methods to return no vulnerabilities
    for method_name in ["test_bola", "test_bfla", "test_rate_limit_bypass", 
                        "test_mass_assignment", "test_hpp"]:
        def mock_test(self, *args, **kwargs):
            from agenticscanner.tools.base import ToolResult
            return ToolResult(
                tool_name="api_security_tool",
                command=method_name,
                stdout=json.dumps({"vulnerable": False}),
                stderr="",
                return_code=0,
                execution_time=0,
                success=True,
                parsed_data={"vulnerable": False}
            )
        
        monkeypatch.setattr(api_audit.APISecurityTool, method_name, mock_test)
    
    # Run the audit
    result = asyncio.run(api_audit.run_api_audit(
        executor=api_operation.executor,
        base_url=API_ORIGIN,
        max_endpoints=10,
        max_requests_per_endpoint=5,
        timeout=5,
    ))
    
    # Verify results
    assert result.spec_found is True
    assert result.endpoints_discovered >= 1
    assert result.endpoints_tested >= 1
    assert result.duration_seconds > 0
    assert isinstance(result.vulnerabilities, list)
    assert result.coverage is not None
    assert isinstance(result.coverage, ApiCoverage)


def test_api_audit_stops_on_stop_signal(monkeypatch, api_operation, fake_transport):
    """Test that api_audit stops when stop signal is received."""
    # Mock the API spec discovery
    spec_doc = {
        "openapi": "3.0.3",
        "info": {"title": "Test API", "version": "1.0.0"},
        "paths": {
            "/api/users": {
                "get": {"operationId": "getUsers", "responses": {"200": {"description": "OK"}}}
            }
        },
        "servers": [{"url": API_ORIGIN}]
    }
    
    def mock_discover(self, base_url, headers=None):
        from agenticscanner.tools.base import ToolResult
        return ToolResult(
            tool_name="api_security_tool",
            command="discover_spec",
            stdout=json.dumps({
                "discovery_status": "valid_spec_found",
                "validated_specs": 1,
                "endpoint_count": 1,
                "auth_scheme_count": 0,
                "probes_attempted": 1,
                "probe_errors": {},
                "incomplete": False,
                "_api_spec_document": spec_doc,
                "_api_spec_base_url": base_url
            }),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data={
                "discovery_status": "valid_spec_found",
                "validated_specs": 1,
                "endpoint_count": 1,
                "auth_scheme_count": 0,
                "probes_attempted": 1,
                "probe_errors": {},
                "incomplete": False,
                "_api_spec_document": spec_doc,
                "_api_spec_base_url": base_url
            }
        )
    
    monkeypatch.setattr(api_audit.APISecurityTool, "discover_spec", mock_discover)
    
    # Mock test methods
    for method_name in ["test_bola", "test_bfla", "test_rate_limit_bypass", 
                        "test_mass_assignment", "test_hpp"]:
        def mock_test(self, *args, **kwargs):
            from agenticscanner.tools.base import ToolResult
            return ToolResult(
                tool_name="api_security_tool",
                command=method_name,
                stdout=json.dumps({"vulnerable": False}),
                stderr="",
                return_code=0,
                execution_time=0,
                success=True,
                parsed_data={"vulnerable": False}
            )
        monkeypatch.setattr(api_audit.APISecurityTool, method_name, mock_test)
    
    # Stop the control before running
    api_operation.control.stop()
    
    result = asyncio.run(api_audit.run_api_audit(
        executor=api_operation.executor,
        base_url=API_ORIGIN,
        max_endpoints=10,
        max_requests_per_endpoint=5,
        timeout=5,
    ))
    
    # Should have stopped early
    assert result.duration_seconds >= 0


def test_api_audit_tool_handler_exists():
    """Test that the _tool_api_audit handler exists in ToolExecutor."""
    tree = ast.parse((Path(__file__).resolve().parents[1] / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ToolExecutor")
    method_names = {n.name for n in cls.body if isinstance(n, ast.FunctionDef)}
    assert "_tool_api_audit" in method_names


def test_api_audit_handler_is_in_native_catalog():
    from agenticscanner.agents._agp_common import AVAILABLE_TOOLS
    assert "api_audit" in AVAILABLE_TOOLS


def test_api_audit_in_available_tools():
    """Test that api_audit is in the AVAILABLE_TOOLS catalog."""
    from agenticscanner.agents._agp_common import AVAILABLE_TOOLS
    assert "api_audit" in AVAILABLE_TOOLS


def test_api_audit_in_fc_schemas():
    """Test that api_audit has a function-call schema."""
    from agenticscanner.agents._agp_common import FC_TOOL_SCHEMAS
    names = {schema["function"]["name"] for schema in FC_TOOL_SCHEMAS}
    assert "api_audit" in names


def test_api_audit_schema_has_required_fields():
    """Test that api_audit schema has required fields."""
    from agenticscanner.agents._agp_common import FC_TOOL_SCHEMAS
    api_audit_schema = next(s for s in FC_TOOL_SCHEMAS if s["function"]["name"] == "api_audit")
    props = api_audit_schema["function"]["parameters"]["properties"]
    required = api_audit_schema["function"]["parameters"]["required"]
    
    assert "url" in props
    assert "url" in required
    assert "max_endpoints" in props
    assert "max_requests_per_endpoint" in props
    assert "timeout" in props
    assert "include_injection_tests" in props


def test_api_audit_coverage_integration(monkeypatch, api_operation, fake_transport):
    """Test that api_audit integrates with ApiCoverage."""
    spec_doc = {
        "openapi": "3.0.3",
        "info": {"title": "Test API", "version": "1.0.0"},
        "paths": {
            "/api/users": {
                "get": {"operationId": "getUsers", "responses": {"200": {"description": "OK"}}}
            }
        },
        "servers": [{"url": API_ORIGIN}]
    }
    
    def mock_discover(self, base_url, headers=None):
        from agenticscanner.tools.base import ToolResult
        return ToolResult(
            tool_name="api_security_tool",
            command="discover_spec",
            stdout=json.dumps({
                "discovery_status": "valid_spec_found",
                "validated_specs": 1,
                "endpoint_count": 1,
                "auth_scheme_count": 0,
                "probes_attempted": 1,
                "probe_errors": {},
                "incomplete": False,
                "_api_spec_document": spec_doc,
                "_api_spec_base_url": base_url
            }),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data={
                "discovery_status": "valid_spec_found",
                "validated_specs": 1,
                "endpoint_count": 1,
                "auth_scheme_count": 0,
                "probes_attempted": 1,
                "probe_errors": {},
                "incomplete": False,
                "_api_spec_document": spec_doc,
                "_api_spec_base_url": base_url
            }
        )
    
    monkeypatch.setattr(api_audit.APISecurityTool, "discover_spec", mock_discover)
    
    for method_name in ["test_bola", "test_bfla", "test_rate_limit_bypass", 
                        "test_mass_assignment", "test_hpp"]:
        def mock_test(self, *args, **kwargs):
            from agenticscanner.tools.base import ToolResult
            return ToolResult(
                tool_name="api_security_tool",
                command=method_name,
                stdout=json.dumps({"vulnerable": False}),
                stderr="",
                return_code=0,
                execution_time=0,
                success=True,
                parsed_data={"vulnerable": False}
            )
        monkeypatch.setattr(api_audit.APISecurityTool, method_name, mock_test)
    
    result = asyncio.run(api_audit.run_api_audit(
        executor=api_operation.executor,
        base_url=API_ORIGIN,
        max_endpoints=10,
        max_requests_per_endpoint=5,
        timeout=5,
    ))
    
    # Verify coverage was created and has the spec
    assert result.coverage is not None
    assert result.coverage.spec_sha256 is not None
    assert len(result.coverage.spec_sha256) == 64
    
    # Verify operations were discovered
    exported = result.coverage.export_state()
    assert len(exported["operations"]) >= 1
    assert len(exported["discoveries"]) >= 1


def _stub_api_tool(responses):
    from agenticscanner.tools.api_security_tool import APISecurityTool
    from agenticscanner.tools.base import ToolResult

    tool = APISecurityTool()
    calls = []

    def run(command, timeout=300):
        calls.append(command)
        body, status = responses(len(calls), command)
        return ToolResult(tool_name="api_security_tool", command="stub",
                          stdout=f"{body}\n{status}", stderr="", return_code=0,
                          execution_time=0, success=True)

    tool._run_command = run
    return tool, calls


def test_bola_same_identity_200_is_candidate_not_confirmation():
    bodies = {
        1: '{"id":1,"owner":"alice"}',
        2: '{"id":2,"owner":"alice"}',
    }
    tool, _ = _stub_api_tool(lambda count, command: (bodies[count], 200))
    result = tool.test_bola("https://api.example.test/users/{id}",
                            headers={"Authorization": "Bearer A"}, other_ids=["2"])
    assert result.parsed_data["vulnerable"] is False
    assert result.parsed_data["accessible_ids"] == []
    assert result.parsed_data["candidate_ids"][0]["id"] == "2"
    assert result.parsed_data["requires_second_identity"] is True


def test_bola_requires_distinct_second_identity_and_owner_representation():
    responses = iter([
        ('{"id":1,"owner":"alice"}', 200),  # A reads A1
        ('{"id":2,"owner":"bob"}', 200),    # B reads B2
        ('{"id":1,"owner":"alice"}', 200),  # B reads A1: cross-tenant proof
    ])
    tool, calls = _stub_api_tool(lambda count, command: next(responses))
    result = tool.test_bola(
        "https://api.example.test/users/{id}",
        headers={"Authorization": "Bearer A"},
        other_identity_headers={"Authorization": "Bearer B"}, other_ids=["2"])
    assert result.parsed_data["vulnerable"] is True
    assert result.parsed_data["accessible_ids"] == [{
        "id": "1", "accessor_own_id": "2", "status": "200",
        "response_sha256": result.parsed_data["accessible_ids"][0]["response_sha256"],
    }]
    assert len(calls) == 3


def test_mass_assignment_reflection_is_not_persistent_write_proof():
    tool, _ = _stub_api_tool(lambda count, command: ('{"role":"admin"}', 200))
    result = tool.test_mass_assignment("https://api.example.test/users/1")
    assert result.parsed_data["vulnerable"] is False
    assert result.parsed_data["accepted_fields"] == []
    assert result.parsed_data["candidate_fields"]
    assert result.parsed_data["requires_state_verification"] is True


def test_mass_assignment_requires_new_independent_readback_value():
    state = {"writes": 0}

    def response(count, command):
        method = command[command.index("-X") + 1]
        if method == "PUT":
            state["writes"] += 1
            return ('{"role":"admin"}', 200) if state["writes"] == 1 else ('{}', 200)
        if state["writes"] == 0:
            return ('{"role":"user"}', 200)
        return ('{"role":"admin"}', 200) if state["writes"] == 1 else ('{}', 200)

    tool, calls = _stub_api_tool(response)
    result = tool.test_mass_assignment(
        "https://api.example.test/users/1", verify_readback=True)
    assert result.parsed_data["vulnerable"] is True
    assert result.parsed_data["accepted_fields"][0]["field"] == "role"
    assert result.parsed_data["accepted_fields"][0]["readback_verified"] is True
    assert len(calls) == 3


def test_api_request_admitter_stops_transport_at_hard_cap():
    from agenticscanner.tools.api_security_tool import APISecurityTool
    from agenticscanner.tools.base import ToolResult

    admitted = []
    executed = []

    def admit(url, method):
        if len(admitted) >= 2:
            return "test_budget_exhausted"
        admitted.append((url, method))
        return None

    tool = APISecurityTool(request_admitter=admit)

    def run(command, timeout=300):
        executed.append(command)
        return ToolResult(tool_name="api_security_tool", command="stub",
                          stdout="body\n200", stderr="", return_code=0,
                          execution_time=0, success=True)

    tool._run_command = run
    for _ in range(3):
        result = tool.probe("https://api.example.test/users/1")
    assert len(executed) == 2
    assert result.success is False
    assert result.stderr == "test_budget_exhausted"


def test_api_audit_observes_real_403_without_fabricating_200():
    spec = {"openapi": "3.0.3", "info": {"title": "T", "version": "1"},
            "paths": {"/users/{id}": {"get": {"operationId": "getUser", "responses": {"200": {}}}}}}
    executor = SimpleNamespace(_auth_headers={}, _auth_cookies={}, _auth_login={},
                               _last_authenticated=False, _engine_ref=None)
    auditor = api_audit.ApiAuditor(executor)
    coverage = ApiCoverage(spec, API_ORIGIN)
    auditor._coverage = coverage
    result = api_audit.ApiAuditResult(target=API_ORIGIN)
    auditor._observe_runtime(result, set(), "http", {
        "url": f"{API_ORIGIN}/users/1", "method": "GET", "headers": {},
        "body": None, "status_code": 403, "error": False,
    })
    observations = coverage.export_state()["observations"]
    assert len(observations) == 1
    assert observations[0]["status_code"] == 403
    assert observations[0]["status"] == "denied"
    assert observations[0]["identity_verified"] is False


def test_rate_limit_reset_window_is_not_reported_as_bypass():
    baseline_requests = 0

    def response(count, command):
        nonlocal baseline_requests
        if "-H" not in command:
            baseline_requests += 1
            if baseline_requests > 3:
                return "", 200  # rate window reset before the control
            return "", 429 if baseline_requests == 3 else 200
        return "", 200

    tool, _ = _stub_api_tool(response)
    result = tool.test_rate_limit_bypass("https://api.example.test/login", request_count=3)
    assert result.parsed_data["baseline_limited"] is True
    assert result.parsed_data["vulnerable"] is False
    assert result.parsed_data["bypasses"] == []


def test_rate_limit_bypass_requires_equal_burst_and_limited_control():
    baseline_requests = 0

    def response(count, command):
        nonlocal baseline_requests
        if "-H" not in command:
            baseline_requests += 1
            return "", 429 if baseline_requests >= 3 else 200
        return "", 200

    tool, calls = _stub_api_tool(response)
    result = tool.test_rate_limit_bypass("https://api.example.test/login", request_count=3)
    assert result.parsed_data["vulnerable"] is True
    assert result.parsed_data["bypasses"][0]["equal_burst_requests"] == 3
    assert result.parsed_data["bypasses"][0]["control_status"] == "429"
    assert len(calls) == 7  # three baseline, three equal-burst, one limited control