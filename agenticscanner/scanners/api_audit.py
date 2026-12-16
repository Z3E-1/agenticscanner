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
from urllib.parse import quote, urljoin, urlsplit

from agenticscanner.infra.api_coverage import ApiCoverage
from agenticscanner.infra.api_runtime import emit_contract, observe_api_events
from agenticscanner.infra.identity_session import identity_context
from agenticscanner.infra.api_session import _auth_sent
from agenticscanner.tools.api_security_tool import APISecurityTool

logger = logging.getLogger(__name__)


@dataclass
class ApiEndpoint:
    """Discovered API endpoint with metadata."""
    path: str
    method: str
    full_url: str
    parameters: list[str] = field(default_factory=list)
    parameter_locations: dict[str, str] = field(default_factory=dict)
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
    candidates: list[dict] = field(default_factory=list)
    coverage: Optional[ApiCoverage] = None
    errors: list[str] = field(default_factory=list)
    coverage_gaps: list[str] = field(default_factory=list)
    incomplete: bool = False
    requests_attempted: int = 0
    budget_denials: int = 0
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
        max_endpoints: int = 100,
        max_requests_per_endpoint: int = 20,
        timeout: int = 10,
        include_injection_tests: bool = True,
        default_headers: Optional[dict] = None,
    ):
        if not 1 <= max_endpoints <= 1000:
            raise ValueError("max_endpoints must be between 1 and 1000")
        if not 1 <= max_requests_per_endpoint <= 1000:
            raise ValueError("max_requests_per_endpoint must be between 1 and 1000")
        if not 1 <= timeout <= 120:
            raise ValueError("timeout must be between 1 and 120 seconds")
        self.executor = executor
        self.max_endpoints = max_endpoints
        self.max_requests_per_endpoint = max_requests_per_endpoint
        self.timeout = timeout
        self.include_injection_tests = bool(include_injection_tests)
        self._default_headers = dict(default_headers or {})
        self._coverage: Optional[ApiCoverage] = None
        self._request_counts: dict[tuple[str, str], int] = {}
        self._runtime_source = "api_audit"
        self._candidates: list[dict] = []
        self._requests_attempted = 0
        self._budget_denials = 0
        self.api_tool = APISecurityTool(
            request_admitter=self._admit_endpoint_request,
        )
        self._auth_headers = getattr(executor, "_auth_headers", {})
        self._auth_cookies = getattr(executor, "_auth_cookies", {})

    def _build_headers(self) -> dict:
        """Build headers including authentication."""
        headers = dict(self._default_headers)
        headers.update(self._auth_headers)
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        return headers

    def _admit_endpoint_request(self, url: str, method: str) -> Optional[str]:
        """Apply the local per-operation cap before any transport is invoked."""
        operation_id = urlsplit(url).path
        if self._coverage is not None:
            try:
                match = self._coverage.match(url, method)
                operation_id = match.get("operation_id") or match["runtime_id"]
            except (ValueError, TypeError, KeyError):
                return "invalid_api_request"
        key = (method.upper(), operation_id)
        count = self._request_counts.get(key, 0)
        if count >= self.max_requests_per_endpoint:
            self._budget_denials += 1
            return "api_endpoint_request_budget_exhausted"
        self._request_counts[key] = count + 1
        self._requests_attempted += 1
        return None

    @staticmethod
    def _runtime_url(endpoint: ApiEndpoint, value: str = "1") -> str:
        """Materialize declared path parameters before discovery or transport."""
        url = endpoint.full_url
        for param in endpoint.parameters:
            url = url.replace("{" + param + "}", quote(value, safe=""))
            url = url.replace(":" + param, quote(value, safe=""))
        return url

    @staticmethod
    def _parameter_url(endpoint: ApiEndpoint, parameter: str, value: str) -> str:
        """Build a concrete request without losing the other declared parameters."""
        url = endpoint.full_url
        encoded = quote(value, safe="")
        for name in endpoint.parameters:
            replacement = encoded if name == parameter else "1"
            url = url.replace("{" + name + "}", replacement)
            url = url.replace(":" + name, replacement)
        if endpoint.parameter_locations.get(parameter, "query") == "query":
            pattern = rf"([?&]){re.escape(parameter)}=[^&]*"
            if re.search(pattern, url):
                return re.sub(pattern, rf"\g<1>{parameter}={encoded}", url)
            separator = "&" if "?" in url else "?"
            url = f"{url}{separator}{quote(parameter, safe='')}={encoded}"
        return url

    @staticmethod
    def _response_parts(result) -> tuple[str, str]:
        output = result.stdout if isinstance(result.stdout, str) else ""
        body, separator, status = output.rpartition("\n")
        return (body if separator else ""), (status.strip() if separator else "")

    def _observe_runtime(self, result: ApiAuditResult, seen: set, kind: str, event: dict) -> None:
        """Bind real tool events to this audit's coverage model; never invent status."""
        if kind != "http" or self._coverage is None:
            return
        try:
            url, method = event["url"], event["method"]
            headers = event.get("headers") or {}
            context = identity_context(self.executor, url)
            verified = bool(context["verified"] and _auth_sent(self.executor, headers))
            identity = context["role"] if context["auth_configured"] else "anonymous"
            self._coverage.assess_request(
                url, method, headers=headers, body=event.get("body"),
                headers_complete=False,
            )
            match = self._coverage.match(url, method)
            stamp = (match["runtime_id"], identity, verified, self._runtime_source,
                     event["status_code"], bool(event["error"]))
            if stamp in seen:
                return
            self._coverage.observe(
                url, method, event["status_code"], error=bool(event["error"]),
                identity=identity, identity_verified=verified,
                source=self._runtime_source,
            )
            seen.add(stamp)
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            message = f"runtime_observation_{type(exc).__name__}"
            if message not in result.errors:
                result.errors.append(message)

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
                parameter_locations = {}
                path_params = methods.get("parameters", []) if isinstance(methods.get("parameters"), list) else []
                op_params = details.get("parameters", []) if isinstance(details.get("parameters"), list) else []
                all_params = path_params + op_params
                for param in all_params:
                    if isinstance(param, dict) and isinstance(param.get("name"), str):
                        name = param["name"]
                        if name not in params:
                            params.append(name)
                        parameter_locations[name] = param.get("in", "query")

                endpoints.append(ApiEndpoint(
                    path=path,
                    method=method.upper(),
                    full_url=full_url,
                    parameters=params,
                    parameter_locations=parameter_locations,
                    auth_required=bool(details.get("security", spec_doc.get("security", []))),
                    summary=details.get("summary", ""),
                    operation_id=details.get("operationId", ""),
                ))
        
        return endpoints[:self.max_endpoints]

    async def test_endpoint_bola(self, endpoint: ApiEndpoint, headers: dict) -> list[dict]:
        """Test endpoint for BOLA/IDOR vulnerabilities."""
        vulns = []
        self._runtime_source = "api_bola"
        id_params = [
            p for p in endpoint.parameters
            if endpoint.parameter_locations.get(p, "query") in {"path", "query"}
            and re.search(r"(?:^|_)(id|uuid|key)(?:$|_)", p, re.I)
        ]
        for id_param in id_params[:2]:
            test_url = endpoint.full_url
            if f"{{{id_param}}}" not in test_url and f":{id_param}" not in test_url:
                separator = "&" if "?" in test_url else "?"
                test_url = f"{test_url}{separator}{id_param}={{{id_param}}}"
            result = self.api_tool.test_bola(
                test_url, id_param=id_param, valid_id="1", other_ids=["2", "3"], headers=headers
            )
            data = result.parsed_data or {}
            if data.get("vulnerable"):
                for accessible in data.get("accessible_ids", []):
                    vulns.append({
                        "type": "BOLA",
                        "endpoint": f"{endpoint.method} {endpoint.path}",
                        "parameter": id_param,
                        "accessible_id": accessible["id"],
                        "severity": "high", "verified": True,
                        "evidence": (f"Second identity read object {accessible['id']} with the owner's "
                                     "representation while its own object differed"),
                    })
            for candidate in data.get("candidate_ids", []):
                self._candidates.append({
                    "type": "BOLA_CANDIDATE", "endpoint": f"{endpoint.method} {endpoint.path}",
                    "parameter": id_param, "status": candidate.get("status"),
                    "reason": candidate.get("reason", "second_identity_required"),
                })
        return vulns

    async def test_endpoint_bfla(self, base_url: str, headers: dict) -> list[dict]:
        """Test for BFLA vulnerabilities across common admin endpoints."""
        vulns = []
        self._runtime_source = "api_bfla"
        identity = identity_context(self.executor, base_url)
        result = self.api_tool.test_bfla(
            base_url, user_headers=headers,
            identity_verified=identity["verified"], user_role=identity["role"])
        data = result.parsed_data or {}
        if data.get("vulnerable"):
            for ep in data.get("accessible_endpoints", []):
                vulns.append({
                    "type": "BFLA",
                    "endpoint": f"{ep['method']} {ep['path']}",
                    "severity": "high", "verified": True,
                    "evidence": (f"Verified low-privilege role {identity['role']!r} accessed an "
                                 f"admin function (status {ep['status']})"),
                })
        for ep in data.get("candidate_endpoints", []):
            self._candidates.append({
                "type": "BFLA_CANDIDATE", "endpoint": f"{ep['method']} {ep['path']}",
                "status": ep.get("status"), "reason": ep.get("reason", "privilege_control_required"),
            })
        return vulns

    async def test_endpoint_rate_limit(self, endpoint: ApiEndpoint, headers: dict) -> list[dict]:
        """Test endpoint for rate limit bypass."""
        vulns = []
        self._runtime_source = "api_ratelimit"
        result = self.api_tool.test_rate_limit_bypass(
            self._runtime_url(endpoint), method=endpoint.method, headers=headers,
            request_count=min(20, max(2, self.max_requests_per_endpoint // 2)),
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
        
        self._runtime_source = "api_mass_assign"
        result = self.api_tool.test_mass_assignment(
            self._runtime_url(endpoint), method=endpoint.method, headers=headers,
            verify_readback=True,
        )
        data = result.parsed_data or {}
        if data.get("vulnerable"):
            for field in data.get("accepted_fields", []):
                vulns.append({
                    "type": "MASS_ASSIGNMENT",
                    "endpoint": f"{endpoint.method} {endpoint.path}",
                    "field": field.get("field", ""),
                    "value": field.get("value", ""),
                    "severity": "high", "verified": True,
                    "evidence": (f"Privileged field '{field.get('field')}' persisted with the injected "
                                 "value in an independent readback and was absent from baseline"),
                })
        for field in data.get("candidate_fields", []):
            self._candidates.append({
                "type": "MASS_ASSIGNMENT_CANDIDATE",
                "endpoint": f"{endpoint.method} {endpoint.path}",
                "parameter": field.get("field"),
                "reason": "write response reflection without verified persistent state change",
            })
        return vulns

    async def test_endpoint_hpp(self, endpoint: ApiEndpoint, headers: dict) -> list[dict]:
        """Test endpoint for HTTP Parameter Pollution."""
        vulns = []
        self._runtime_source = "api_hpp"
        query_params = [p for p in endpoint.parameters
                        if endpoint.parameter_locations.get(p, "query") == "query"]
        for param in query_params[:2]:
            result = self.api_tool.test_hpp(
                self._runtime_url(endpoint), param=param, headers=headers)
            for test in (result.parsed_data or {}).get("tests", []):
                if test.get("has_malicious"):
                    self._candidates.append({
                        "type": "HPP_CANDIDATE",
                        "endpoint": f"{endpoint.method} {endpoint.path}",
                        "parameter": param,
                        "reason": "duplicate parameter reflected; parser differential or security impact not proven",
                    })
        return vulns

    async def test_endpoint_input_validation(self, endpoint: ApiEndpoint, headers: dict) -> list[dict]:
        """Run bounded, baseline-differential injection checks on path/query inputs."""
        vulns = []
        self._runtime_source = "api_audit"
        injection_payloads = {
            "sql": ["'", "1' OR '1'='1"],
            "nosql": ["{'$ne': null}", "{'$gt': ''}"],
            "command": [";id", "|id"],
        }
        error_indicators = {
            "sql": ["sql syntax", "mysql", "postgresql", "sqlite", "ora-", "syntax error"],
            "nosql": ["mongodb", "bson", "invalid operator"],
            "command": ["uid=", "gid=", "root:", "/bin/bash"],
        }
        parameters = [p for p in endpoint.parameters
                      if endpoint.parameter_locations.get(p, "query") in {"path", "query"}]
        for param in parameters[:2]:
            baseline_url = self._parameter_url(endpoint, param, "1")
            baseline_result = self.api_tool.probe(
                baseline_url, method=endpoint.method, headers=headers, timeout=self.timeout)
            baseline_body, baseline_status = self._response_parts(baseline_result)
            if not baseline_result.success or not re.fullmatch(r"[1-5][0-9]{2}", baseline_status):
                continue
            baseline_lower = baseline_body.lower()
            for vuln_type, payloads in injection_payloads.items():
                confirmed = False
                for payload in payloads:
                    test_url = self._parameter_url(endpoint, param, payload)
                    response = self.api_tool.probe(
                        test_url, method=endpoint.method, headers=headers, timeout=self.timeout)
                    body, status = self._response_parts(response)
                    if not response.success or not re.fullmatch(r"[1-5][0-9]{2}", status):
                        continue
                    body_lower = body.lower()
                    for indicator in error_indicators[vuln_type]:
                        if indicator in body_lower and indicator not in baseline_lower:
                            vulns.append({
                                "type": f"{vuln_type.upper()}_INJECTION",
                                "endpoint": f"{endpoint.method} {endpoint.path}",
                                "parameter": param,
                                "payload": payload,
                                "severity": "critical" if vuln_type == "command" else "high",
                                "verified": True,
                                "evidence": (f"Payload introduced new {vuln_type} indicator {indicator!r}; "
                                             f"baseline status {baseline_status}, probe status {status}."),
                            })
                            confirmed = True
                            break
                    if confirmed:
                        break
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
            result.coverage_gaps.append("api_spec_not_found")
            result.incomplete = True
            result.duration_seconds = time.time() - start_time
            return result
        
        # Step 2: Parse endpoints from spec
        endpoints = self._parse_endpoints_from_spec(spec_doc, base_url)
        result.endpoints_discovered = len(endpoints)
        logger.info(f"[API Audit] Discovered {len(endpoints)} endpoints")
        
        # Step 3: Create API coverage tracker and bind real runtime events.
        result.coverage = ApiCoverage(spec_doc, base_url)
        self._coverage = result.coverage
        runtime_seen = set()
        control = getattr(getattr(self.executor, "_engine_ref", None), "_control", None)

        with observe_api_events(
                lambda kind, event: self._observe_runtime(result, runtime_seen, kind, event)):
            if not (control and control.is_stopped):
                result.vulnerabilities.extend(await self.test_endpoint_bfla(base_url, headers))

            for endpoint in endpoints:
                if result.endpoints_tested >= self.max_endpoints:
                    break
                if control and control.is_stopped:
                    result.coverage_gaps.append("stop_requested")
                    break

                logger.debug(f"[API Audit] Testing {endpoint.method} {endpoint.path}")
                concrete_url = self._runtime_url(endpoint)
                result.coverage.discover(concrete_url, endpoint.method)
                result.coverage.assess_request(
                    concrete_url, endpoint.method,
                    headers=headers, body=None,
                    headers_complete=True, body_complete=False,
                )

                endpoint_vulns = []
                endpoint_vulns.extend(await self.test_endpoint_bola(endpoint, headers))
                endpoint_vulns.extend(await self.test_endpoint_hpp(endpoint, headers))
                if self.include_injection_tests:
                    endpoint_vulns.extend(await self.test_endpoint_input_validation(endpoint, headers))
                endpoint_vulns.extend(await self.test_endpoint_mass_assignment(endpoint, headers))
                endpoint_vulns.extend(await self.test_endpoint_rate_limit(endpoint, headers))
                result.vulnerabilities.extend(endpoint_vulns)
                result.endpoints_tested += 1

        if self._budget_denials:
            result.coverage_gaps.append("request_budget_exhausted")
        if result.endpoints_tested < result.endpoints_discovered:
            result.coverage_gaps.append("endpoints_not_tested")
        if result.errors:
            result.coverage_gaps.append("runtime_observation_errors")
        if not result.coverage.report()["summary"]["observed"]:
            result.coverage_gaps.append("no_runtime_observations")
        result.coverage_gaps = list(dict.fromkeys(result.coverage_gaps))
        result.incomplete = bool(result.coverage_gaps)
        result.candidates = list(self._candidates)
        result.requests_attempted = self._requests_attempted
        result.budget_denials = self._budget_denials
        result.duration_seconds = time.time() - start_time
        logger.info(f"[API Audit] Completed in {result.duration_seconds:.2f}s: "
                   f"{result.endpoints_tested}/{result.endpoints_discovered} endpoints tested, "
                   f"{len(result.vulnerabilities)} vulnerabilities found")
        
        return result


async def run_api_audit(
    executor,
    base_url: str,
    max_endpoints: int = 100,
    max_requests_per_endpoint: int = 20,
    timeout: int = 10,
    include_injection_tests: bool = True,
    headers: Optional[dict] = None,
) -> ApiAuditResult:
    """
    Convenience function to run API audit.
    
    Args:
        executor: ToolExecutor instance for making requests
        base_url: Target API base URL
        max_endpoints: Maximum endpoints to test
        max_requests_per_endpoint: Maximum requests per endpoint
        timeout: Request timeout in seconds
    
    Returns:
        ApiAuditResult with vulnerabilities and coverage data
    """
    auditor = ApiAuditor(
        executor=executor,
        max_endpoints=max_endpoints,
        max_requests_per_endpoint=max_requests_per_endpoint,
        timeout=timeout,
        include_injection_tests=include_injection_tests,
        default_headers=headers,
    )
    return await auditor.run_audit(base_url)