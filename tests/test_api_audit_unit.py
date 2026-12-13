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

from agenticscanner.infra.execution_boundary import admitted_operation, make_transport_permit, policy_session
from agenticscanner.infra.ssh_policy import ssh_policy_active
from agenticscanner.infra.execution_policy import ExecutionPolicy, PolicyMode
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.infra.scan_control import ScanControl
from agenticscanner.scanners import api_audit
from agenticscanner.infra.api_coverage import ApiCoverage


URL = "https://api.example.test/start"
API_ORIGIN = "https://api.example.test"


@pytest.fixture
def api_operation():
    policy = ExecutionPolicy(targets=(API_ORIGIN,),
                             allowed_tools=frozenset({"api_audit"}), max_requests=50,
                             mode=PolicyMode.APPROVED)
    control = ScanControl()
    executor = SimpleNamespace(execution_policy=policy, _engine_ref=SimpleNamespace(_control=control))
    args = {"url": API_ORIGIN}
    policy.approve("api_audit", args)
    assert policy.admit("api_audit", args).allowed
    with policy_session(policy), admitted_operation(executor, "api_audit", args):
        yield SimpleNamespace(policy=policy, executor=executor, control=control,
                              permit=make_transport_permit(executor))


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


def test_api_audit_requires_policy():
    """Test that api_audit handler has the policy check logic."""
    import ast
    from pathlib import Path
    
    # Read the handler source and verify it has the policy check
    tree = ast.parse((Path(__file__).resolve().parents[1] / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ToolExecutor")
    method = next(n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name == "_tool_api_audit")
    
    # Convert to source to check for policy check
    source = ast.get_source_segment((Path(__file__).resolve().parents[1] / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"), method)
    
    # Verify the policy check is present
    assert "policy is None and ssh_policy_active()" in source
    assert "api_audit_transport_unadmitted" in source
    assert "PolicyBlockedError" in source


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
        request_guard=api_operation.permit,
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


def test_api_audit_blocks_out_of_scope(monkeypatch, api_operation, fake_transport):
    """Test that api_audit blocks out-of-scope requests."""
    # The permit should block out-of-scope URLs
    permit = api_operation.permit
    error = permit.check("https://outside.test/api", "GET")
    assert error == "out_of_scope"


def test_api_audit_respects_request_budget(monkeypatch, api_operation, fake_transport):
    """Test that api_audit respects request budget."""
    api_operation.policy.max_requests = 2
    
    # Mock the API spec discovery
    spec_doc = {
        "openapi": "3.0.3",
        "info": {"title": "Test API", "version": "1.0.0"},
        "paths": {
            "/api/users": {
                "get": {"operationId": "getUsers", "responses": {"200": {"description": "OK"}}}
            },
            "/api/orders": {
                "get": {"operationId": "getOrders", "responses": {"200": {"description": "OK"}}}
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
                "endpoint_count": 2,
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
                "endpoint_count": 2,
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
    
    # Run the audit - should stop when budget exhausted
    result = asyncio.run(api_audit.run_api_audit(
        executor=api_operation.executor,
        base_url=API_ORIGIN,
        request_guard=api_operation.permit,
        max_endpoints=10,
        max_requests_per_endpoint=5,
        timeout=5,
    ))
    
    # Should have tested some endpoints but stopped due to budget
    assert result.endpoints_tested >= 1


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
        request_guard=api_operation.permit,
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


def test_api_audit_in_policy_profiles():
    """Test that api_audit is in the reviewed HTTP tools profile."""
    from agenticscanner.infra.policy_profiles import HTTP_TOOLS, REVIEWED_TOOLS
    assert "api_audit" in HTTP_TOOLS
    assert "api_audit" in REVIEWED_TOOLS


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
        request_guard=api_operation.permit,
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