"""
API Audit — Active API vulnerability testing suite.

This module provides comprehensive API security testing similar to web_audit,
but focused on REST/GraphQL/gRPC APIs. It discovers API contracts, enumerates
endpoints, and runs active vulnerability tests against them.

Key differences from web_audit:
- Works with API contracts (OpenAPI/Swagger/GraphQL) instead of HTML crawling
- Tests API-specific vulnerabilities (BOLA, BFLA, mass assignment, rate limits, etc.)
- Uses structured request/response validation instead of HTML parsing
- Integrates with API coverage reporting for contract↔runtime matching
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urljoin, urlsplit

from agenticscanner.infra.api_coverage import ApiCoverage
from agenticscanner.infra.api_runtime import emit_contract, emit_http
from agenticscanner.infra.execution_boundary import make_transport_permit
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.tools.api_security_tool import APISecurityTool

logger = logging.getLogger(__name__)


@dataclass
class ApiEndpoint:
    """Discovered API endpoint with metadata."""
    path: str
    method: str
    full_url: str
    parameters: list[str] = field(default_factory=list)
    auth_required: bool = False
    summary: str = ""
    operation_id: str = ""


@dataclass
class ApiAuditResult:
    """Result of an API audit run."""
    target: str
    spec_found: bool = False
    spec_url: str = ""
    endpoints_discovered: int = 0
    endpoints_tested: int = 0
    vulnerabilities: list[dict] = field(default_factory=list)
    coverage: Optional[ApiCoverage] = None
    errors: list[str] = field(default_factory=list)
    duration_seconds: float = 0.0


class ApiAuditor:
    """
    Comprehensive API security auditor.
    
    Discovers API contracts, enumerates endpoints, and runs active vulnerability
    tests including BOLA, BFLA, mass assignment, rate limit bypass, HPP, and more.
    """

    def __init__(
        self,
        executor,
        request_guard=None,
        max_endpoints: int = 100,
        max_requests_per_endpoint: int = 20,
        timeout: int = 10,
    ):
        self.executor = executor
        self.request_guard = request_guard
        self.max_endpoints = max_endpoints
        self.max_requests_per_endpoint = max_requests_per_endpoint
        self.timeout = timeout
        self.api_tool = APISecurityTool(request_guard=request_guard)
        self._auth_headers = getattr(executor, "_auth_headers", {})
        self._auth_cookies = getattr(executor, "_auth_cookies", {})

    def _build_headers(self) -> dict:
        """Build headers including authentication."""
        headers = dict(self._auth_headers)
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        return headers

    async def discover_api_spec(self, base_url: str) -> tuple[bool, str, Optional[dict]]:
        """
        Discover and validate API specification.
        
        Returns: (success, spec_url, spec_document)
        """
        result = self.api_tool.discover_spec(base_url, headers=self._build_headers())
        if result.success and result.parsed_data:
            private = result.parsed_data
            if private.get("_api_spec_document") is not None:
                spec_doc = private["_api_spec_document"]
                spec_base = private.get("_api_spec_base_url", base_url)
                emit_contract(spec_doc, spec_base)
                return True, private.get("specs_found", [{}])[0].get("url", ""), spec_doc
        return False, "", None

    def _parse_endpoints_from_spec(self, spec_doc: dict, base_url: str) -> list[ApiEndpoint]:
        """Parse endpoints from OpenAPI/Swagger specification."""
        endpoints = []
        paths = spec_doc.get("paths", {})
        base = base_url.rstrip("/")
        
        for path, methods in paths.items():
            if not isinstance(methods, dict):
                continue
            for method, details in methods.items():
                if method.lower() not in {"get", "post", "put", "delete", "patch", "head", "options"}:
                    continue
                if not isinstance(details, dict):
                    continue
                
                # Build full URL
                full_url = urljoin(base + "/", path.lstrip("/"))
                
                # Extract parameters
                params = []
                path_params = methods.get("parameters", []) if isinstance(methods.get("parameters"), list) else []
                op_params = details.get("parameters", []) if isinstance(details.get("parameters"), list) else []
                all_params = path_params + op_params
                for param in all_params:
                    if isinstance(param, dict) and param.get("name"):
                        params.append(param["name"])
                
                endpoints.append(ApiEndpoint(
                    path=path,
                    method=method.upper(),
                    full_url=full_url,
                    parameters=params,
                    auth_required=bool(details.get("security", spec_doc.get("security", []))),
                    summary=details.get("summary", ""),
                    operation_id=details.get("operationId", ""),
                ))
        
        return endpoints[:self.max_endpoints]

    async def test_endpoint_bola(self, endpoint: ApiEndpoint, headers: dict) -> list[dict]:
        """Test endpoint for BOLA/IDOR vulnerabilities."""
        vulns = []
        # Find ID-like parameters
        id_params = [p for p in endpoint.parameters if re.search(r"(id|uuid|key|token)", p, re.I)]
        if not id_params:
            return vulns
        
        for id_param in id_params[:2]:  # Limit to 2 ID params per endpoint
            # Build URL with placeholder
            test_url = endpoint.full_url
            if f"{{{id_param}}}" in test_url:
                pass  # Already has placeholder
            elif f":{id_param}" in test_url:
                pass  # Already has placeholder
            elif f"{id_param}=" in test_url:
                pass  # Query param
            else:
                # Add as query param
                separator = "&" if "?" in test_url else "?"
                test_url = f"{test_url}{separator}{id_param}={{id}}"
            
            result = self.api_tool.test_bola(
                test_url, id_param=id_param, valid_id="1", headers=headers
            )
            if result.parsed_data and result.parsed_data.get("vulnerable"):
                for accessible in result.parsed_data.get("accessible_ids", []):
                    vulns.append({
                        "type": "BOLA",
                        "endpoint": f"{endpoint.method} {endpoint.path}",
                        "parameter": id_param,
                        "accessible_id": accessible["id"],
                        "severity": "high",
                        "evidence": f"Accessed resource with ID {accessible['id']} (status {accessible['status']})",
                    })
        return vulns

    async def test_endpoint_bfla(self, base_url: str, headers: dict) -> list[dict]:
        """Test for BFLA vulnerabilities across common admin endpoints."""
        vulns = []
        result = self.api_tool.test_bfla(base_url, user_headers=headers)
        if result.parsed_data and result.parsed_data.get("vulnerable"):
            for ep in result.parsed_data.get("accessible_endpoints", []):
                vulns.append({
                    "type": "BFLA",
                    "endpoint": f"{ep['method']} {ep['path']}",
                    "severity": "high",
                    "evidence": f"Admin endpoint accessible with user credentials (status {ep['status']})",
                })
        return vulns

    async def test_endpoint_rate_limit(self, endpoint: ApiEndpoint, headers: dict) -> list[dict]:
        """Test endpoint for rate limit bypass."""
        vulns = []
        result = self.api_tool.test_rate_limit_bypass(
            endpoint.full_url, method=endpoint.method, headers=headers, request_count=20
        )
        if result.parsed_data and result.parsed_data.get("vulnerable"):
            for bypass in result.parsed_data.get("bypasses", []):
                vulns.append({
                    "type": "RATE_LIMIT_BYPASS",
                    "endpoint": f"{endpoint.method} {endpoint.path}",
                    "technique": bypass.get("technique", "header_manipulation"),
                    "header": bypass.get("header", ""),
                    "severity": "medium",
                    "evidence": f"Rate limit bypassed using {bypass.get('header', 'unknown')} header",
                })
        return vulns

    async def test_endpoint_mass_assignment(self, endpoint: ApiEndpoint, headers: dict) -> list[dict]:
        """Test endpoint for mass assignment vulnerabilities."""
        vulns = []
        if endpoint.method not in {"POST", "PUT", "PATCH"}:
            return vulns
        
        result = self.api_tool.test_mass_assignment(
            endpoint.full_url, method=endpoint.method, headers=headers
        )
        if result.parsed_data and result.parsed_data.get("vulnerable"):
            for field in result.parsed_data.get("accepted_fields", []):
                vulns.append({
                    "type": "MASS_ASSIGNMENT",
                    "endpoint": f"{endpoint.method} {endpoint.path}",
                    "field": field.get("field", ""),
                    "value": field.get("value", ""),
                    "severity": "high",
                    "evidence": f"Hidden field '{field.get('field')}' accepted and reflected in response",
                })
        return vulns

    async def test_endpoint_hpp(self, endpoint: ApiEndpoint, headers: dict) -> list[dict]:
        """Test endpoint for HTTP Parameter Pollution."""
        vulns = []
        for param in endpoint.parameters[:3]:  # Limit to 3 params
            result = self.api_tool.test_hpp(endpoint.full_url, param=param, headers=headers)
            if result.parsed_data and result.parsed_data.get("vulnerable"):
                for test in result.parsed_data.get("tests", []):
                    if test.get("has_malicious"):
                        vulns.append({
                            "type": "HPP",
                            "endpoint": f"{endpoint.method} {endpoint.path}",
                            "parameter": param,
                            "query": test.get("query", ""),
                            "severity": "medium",
                            "evidence": f"Malicious parameter value reflected in response",
                        })
        return vulns

    async def test_endpoint_input_validation(self, endpoint: ApiEndpoint, headers: dict) -> list[dict]:
        """Test endpoint for input validation bypasses (SQLi, NoSQLi, command injection in API params)."""
        vulns = []
        # This would integrate with the existing web_audit detectors
        # For now, we test basic injection patterns in parameters
        injection_payloads = {
            "sql": ["'", "\"", "1 OR 1=1", "1' OR '1'='1", "admin'--"],
            "nosql": ["{'$ne': null}", "{'$gt': ''}", "{$where: '1==1'}"],
            "command": [";id", "|id", "`id`", "$(id)"],
        }
        
        for param in endpoint.parameters[:3]:
            for vuln_type, payloads in injection_payloads.items():
                for payload in payloads[:2]:  # Limit payloads
                    test_url = endpoint.full_url
                    if f"{{{param}}}" in test_url:
                        test_url = test_url.replace(f"{{{param}}}", payload)
                    elif f":{param}" in test_url:
                        test_url = test_url.replace(f":{param}", payload)
                    elif f"{param}=" in test_url:
                        test_url = re.sub(f"{param}=[^&]*", f"{param}={payload}", test_url)
                    else:
                        separator = "&" if "?" in test_url else "?"
                        test_url = f"{test_url}{separator}{param}={payload}"
                    
                    # Make request
                    permit = make_transport_permit(self.executor)
                    if permit:
                        error = permit.check(test_url, endpoint.method)
                        if error:
                            continue
                    
                    cmd = ["curl", "-s", "-w", "\n%{http_code}", "-X", endpoint.method, test_url]
                    for k, v in headers.items():
                        cmd.extend(["-H", f"{k}: {v}"])
                    
                    try:
                        result = self.executor._run_command(cmd, timeout=self.timeout)
                        if result.success and result.stdout:
                            lines = result.stdout.strip().split("\n")
                            status = lines[-1] if lines else ""
                            body = "\n".join(lines[:-1])
                            
                            # Check for error messages indicating successful injection
                            error_indicators = {
                                "sql": ["sql syntax", "mysql", "postgresql", "sqlite", "ora-", "syntax error"],
                                "nosql": ["mongodb", "bson", "invalid operator"],
                                "command": ["uid=", "gid=", "root:", "/bin/bash"],
                            }
                            
                            for indicator in error_indicators.get(vuln_type, []):
                                if indicator.lower() in body.lower():
                                    vulns.append({
                                        "type": f"{vuln_type.upper()}_INJECTION",
                                        "endpoint": f"{endpoint.method} {endpoint.path}",
                                        "parameter": param,
                                        "payload": payload,
                                        "severity": "critical",
                                        "evidence": f"Error indicator '{indicator}' found in response",
                                    })
                                    break
                    except Exception:
                        pass
        return vulns

    async def run_audit(self, base_url: str) -> ApiAuditResult:
        """
        Run comprehensive API audit against target.
        
        This is the main entry point - discovers spec, enumerates endpoints,
        and runs all vulnerability tests.
        """
        start_time = time.time()
        result = ApiAuditResult(target=base_url)
        headers = self._build_headers()
        
        # Step 1: Discover API specification
        logger.info(f"[API Audit] Discovering API spec for {base_url}")
        spec_found, spec_url, spec_doc = await self.discover_api_spec(base_url)
        result.spec_found = spec_found
        result.spec_url = spec_url
        
        if not spec_found or not spec_doc:
            result.errors.append("No valid API specification found")
            result.duration_seconds = time.time() - start_time
            return result
        
        # Step 2: Parse endpoints from spec
        endpoints = self._parse_endpoints_from_spec(spec_doc, base_url)
        result.endpoints_discovered = len(endpoints)
        logger.info(f"[API Audit] Discovered {len(endpoints)} endpoints")
        
        # Step 3: Create API coverage tracker
        result.coverage = ApiCoverage(spec_doc, base_url)
        
        # Step 4: Run BFLA test once (tests common admin endpoints)
        bfla_vulns = await self.test_endpoint_bfla(base_url, headers)
        result.vulnerabilities.extend(bfla_vulns)
        
        # Step 5: Test each endpoint
        for endpoint in endpoints:
            if result.endpoints_tested >= self.max_endpoints:
                break
            
            logger.debug(f"[API Audit] Testing {endpoint.method} {endpoint.path}")
            
            # Record discovery in coverage
            result.coverage.discover(endpoint.full_url, endpoint.method)
            
            # Assess request requirements
            result.coverage.assess_request(
                endpoint.full_url, endpoint.method,
                headers=headers, body=None,
                headers_complete=True, body_complete=True
            )
            
            # Run vulnerability tests
            endpoint_vulns = []
            
            # BOLA/IDOR
            endpoint_vulns.extend(await self.test_endpoint_bola(endpoint, headers))
            
            # Rate limit bypass
            endpoint_vulns.extend(await self.test_endpoint_rate_limit(endpoint, headers))
            
            # Mass assignment
            endpoint_vulns.extend(await self.test_endpoint_mass_assignment(endpoint, headers))
            
            # HPP
            endpoint_vulns.extend(await self.test_endpoint_hpp(endpoint, headers))
            
            # Input validation (SQLi, NoSQLi, command injection)
            endpoint_vulns.extend(await self.test_endpoint_input_validation(endpoint, headers))
            
            # Record observations in coverage
            for vuln in endpoint_vulns:
                # We don't have actual HTTP status from vuln tests, so we record as attempted
                result.coverage.observe(
                    endpoint.full_url, endpoint.method,
                    status_code=200,  # Placeholder - actual status would come from test
                    identity="authenticated" if headers else "anonymous",
                    identity_verified=bool(headers),
                    source="api_audit"
                )
            
            result.vulnerabilities.extend(endpoint_vulns)
            result.endpoints_tested += 1
        
        result.duration_seconds = time.time() - start_time
        logger.info(f"[API Audit] Completed in {result.duration_seconds:.2f}s: "
                   f"{result.endpoints_tested}/{result.endpoints_discovered} endpoints tested, "
                   f"{len(result.vulnerabilities)} vulnerabilities found")
        
        return result


async def run_api_audit(
    executor,
    base_url: str,
    request_guard=None,
    max_endpoints: int = 100,
    max_requests_per_endpoint: int = 20,
    timeout: int = 10,
) -> ApiAuditResult:
    """
    Convenience function to run API audit.
    
    Args:
        executor: ToolExecutor instance for making requests
        base_url: Target API base URL
        request_guard: Optional request guard for policy enforcement
        max_endpoints: Maximum endpoints to test
        max_requests_per_endpoint: Maximum requests per endpoint
        timeout: Request timeout in seconds
    
    Returns:
        ApiAuditResult with vulnerabilities and coverage data
    """
    auditor = ApiAuditor(
        executor=executor,
        request_guard=request_guard,
        max_endpoints=max_endpoints,
        max_requests_per_endpoint=max_requests_per_endpoint,
        timeout=timeout,
    )
    return await auditor.run_audit(base_url)