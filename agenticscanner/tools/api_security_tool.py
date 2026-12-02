"""
API Security Tool — REST & gRPC vulnerability testing.

Capabilities:
  - OpenAPI/Swagger spec discovery and parsing
  - BOLA/IDOR detection (Broken Object Level Authorization)
  - BFLA detection (Broken Function Level Authorization)
  - Rate limit bypass testing (header rotation, slowloris)
  - Mass assignment testing
  - HTTP Parameter Pollution (HPP)
  - gRPC reflection and method enumeration
  - JWT attack vectors
  - Input validation bypass
"""
import json
import logging
import re
import time
from typing import Optional

from agenticscanner.tools.base import BaseTool, ToolResult

logger = logging.getLogger(__name__)

# Common OpenAPI/Swagger discovery paths
OPENAPI_PATHS = [
    "/openapi.json", "/openapi.yaml", "/swagger.json", "/swagger.yaml",
    "/api-docs", "/api-docs.json", "/v2/api-docs", "/v3/api-docs",
    "/swagger-ui.html", "/docs", "/redoc",
    "/.well-known/openapi.json", "/api/swagger.json",
    "/api/v1/swagger.json", "/api/v2/swagger.json",
    "/graphql",  # Also check GraphQL
]

# Rate limit bypass headers
RATE_LIMIT_HEADERS = [
    ("X-Forwarded-For", "127.0.0.1"),
    ("X-Real-IP", "127.0.0.1"),
    ("X-Originating-IP", "127.0.0.1"),
    ("X-Client-IP", "127.0.0.1"),
    ("X-Forwarded-Host", "localhost"),
    ("X-Remote-IP", "127.0.0.1"),
    ("X-Remote-Addr", "127.0.0.1"),
    ("True-Client-IP", "127.0.0.1"),
    ("CF-Connecting-IP", "127.0.0.1"),
    ("Fastly-Client-IP", "127.0.0.1"),
    ("X-Cluster-Client-IP", "127.0.0.1"),
    ("X-Azure-ClientIP", "127.0.0.1"),
]


class APISecurityTool(BaseTool):
    """REST API and gRPC security testing tool."""

    name = "api_security_tool"
    description = "API security testing (BOLA, BFLA, rate limits, mass assignment)"
    binary_name = "curl"

    def __init__(self, request_guard=None):
        super().__init__(request_guard=request_guard)
        self._spec: Optional[dict] = None
        self._endpoints: list[dict] = []

    def discover_spec(self, base_url: str,
                      headers: Optional[dict] = None) -> ToolResult:
        """Find a validated JSON contract; discovery never executes its operations.

        Raw schema/examples travel only in explicitly private parsed-data fields.
        Public output contains counts and fixed status identifiers, not documents,
        credentials, request URLs, or exception messages.
        """
        from urllib.parse import urlsplit
        from agenticscanner.infra.guarded_curl import PolicyBlockedError
        from agenticscanner.infra.api_coverage import ApiCoverage

        self._spec, self._endpoints = None, []
        found_specs, errors, parsed_spec, document = [], {}, {}, None
        probes = 0

        def failed(reason):
            errors[reason] = errors.get(reason, 0) + 1

        def finish(status):
            success = document is not None
            data = {"specs_found": found_specs, "endpoints": parsed_spec.get("endpoints", []),
                    "auth_schemes": parsed_spec.get("auth_schemes", []), "discovery_status": status,
                    "probes_attempted": probes, "probe_errors": dict(errors), "incomplete": bool(errors)}
            if success:
                data["_api_spec_document"] = document
                data["_api_spec_base_url"] = base_url
            summary = {"discovery_status": status, "validated_specs": len(found_specs),
                       "endpoint_count": len(data["endpoints"]), "auth_scheme_count": len(data["auth_schemes"]),
                       "probes_attempted": probes, "probe_errors": dict(errors), "incomplete": bool(errors)}
            return ToolResult(tool_name=self.name, command="discover_spec", stdout=json.dumps(summary, indent=2),
                              stderr="" if success else status, return_code=0 if success else 1,
                              execution_time=0, success=success, parsed_data=data)

        try:
            if not isinstance(base_url, str) or len(base_url) > 2048 or any(ord(char) < 33 for char in base_url):
                raise ValueError("invalid base URL")
            parsed_url = urlsplit(base_url)
            if (parsed_url.scheme not in {"http", "https"} or not parsed_url.hostname
                    or parsed_url.username is not None or parsed_url.password is not None
                    or parsed_url.query or parsed_url.fragment or "\\" in base_url
                    or (parsed_url.port is not None and not 1 <= parsed_url.port <= 65535)):
                raise ValueError("invalid base URL")
        except ValueError:
            failed("invalid_base_url")
            return finish("invalid_base_url")
        base_url = base_url.rstrip("/")

        def command(options, url):
            cmd = ["curl", "-s", *options, url]
            for key, value in (headers or {}).items():
                cmd.extend(["-H", f"{key}: {value}"])
            return cmd

        def run(cmd, timeout):
            try:
                result = self._run_command(cmd, timeout=timeout)
            except PolicyBlockedError:
                raise
            except Exception:
                failed("transport_failed")
                return None
            if not result.success or result.return_code != 0 or not isinstance(result.stdout, str):
                failed("transport_failed")
                return None
            return result.stdout

        def unique(pairs):
            value = {}
            for key, item in pairs:
                if key in value:
                    raise ValueError("duplicate JSON field")
                value[key] = item
            return value

        def reject_constant(_value):
            raise ValueError("invalid JSON number")

        for path in OPENAPI_PATHS:
            probes += 1
            url = base_url + path
            probe = run(command(["-o", "/dev/null", "-w", "%{http_code}|%{content_type}|%{size_download}"], url), 10)
            if probe is None:
                continue
            parts = probe.strip().split("|")
            if len(parts) != 3 or not re.fullmatch(r"[1-5][0-9]{2}", parts[0]) or not re.fullmatch(r"[0-9]{1,10}", parts[2]):
                failed("invalid_probe_metadata")
                continue
            status, content_type, size = int(parts[0]), parts[1].split(";", 1)[0].lower(), int(parts[2])
            if status != 200:
                if status not in {404, 410}:
                    failed("probe_http_unusable")
                continue
            if not 0 < size <= 2_000_000:
                failed("spec_size_invalid")
                continue
            fetched = run(command(["-w", "\n%{http_code}"], url), 15)
            if fetched is None:
                continue
            body, separator, fetch_status = fetched.rpartition("\n")
            if not separator or fetch_status.strip() != "200":
                failed("fetch_http_unusable")
                continue
            if len(body) > 2_000_000:
                failed("spec_size_invalid")
                continue
            try:
                candidate = json.loads(body, object_pairs_hook=unique, parse_constant=reject_constant)
                if not isinstance(candidate, dict):
                    raise ValueError("expected a document")
                ApiCoverage(candidate, base_url=base_url)
                parsed = self._parse_openapi(body)
                if parsed.get("error"):
                    raise ValueError("unsupported document metadata")
            except (ValueError, TypeError, RecursionError):
                failed("invalid_spec_document")
                continue
            document, parsed_spec = candidate, parsed
            self._spec = parsed_spec
            found_specs.append({"path": path, "url": url,
                                "content_type": content_type if re.fullmatch(r"[a-z0-9.+-]+/[a-z0-9.+-]+", content_type) else "unknown",
                                "size": size})
            break
        return finish("valid_spec_found" if document is not None else "discovery_incomplete" if errors else "spec_not_found")

    def test_bola(self, url: str, id_param: str = "id",
                  valid_id: str = "1", other_ids: Optional[list[str]] = None,
                  headers: Optional[dict] = None) -> ToolResult:
        """
        Test for Broken Object Level Authorization (BOLA/IDOR).
        Compare response between your own resource and others'.
        """
        if other_ids is None:
            other_ids = ["2", "3", "100", "999", "0", "-1", "admin"]

        results = {"vulnerable": False, "accessible_ids": []}

        # First: get baseline (own resource)
        own_url = url.replace(f"{{{id_param}}}", valid_id).replace(f":{id_param}", valid_id)
        if f"{id_param}=" in own_url:
            own_url = re.sub(f"{id_param}=[^&]*", f"{id_param}={valid_id}", own_url)

        cmd = ["curl", "-s", "-w", "\n%{http_code}", own_url]
        if headers:
            for k, v in headers.items():
                cmd.extend(["-H", f"{k}: {v}"])
        baseline = self._request(cmd, own_url, timeout=10)
        baseline_status = baseline.stdout.strip().split("\n")[-1] if baseline.stdout else ""

        # Test other IDs
        for other_id in other_ids:
            test_url = url.replace(f"{{{id_param}}}", other_id).replace(f":{id_param}", other_id)
            if f"{id_param}=" in test_url:
                test_url = re.sub(f"{id_param}=[^&]*", f"{id_param}={other_id}", test_url)

            cmd = ["curl", "-s", "-w", "\n%{http_code}", test_url]
            if headers:
                for k, v in headers.items():
                    cmd.extend(["-H", f"{k}: {v}"])
            result = self._request(cmd, test_url, timeout=10)
            status = result.stdout.strip().split("\n")[-1] if result.stdout else ""

            if status == "200" and len(result.stdout) > 50:
                results["accessible_ids"].append({
                    "id": other_id,
                    "status": status,
                    "response_size": len(result.stdout),
                })
                results["vulnerable"] = True

        return ToolResult(
            tool_name=self.name,
            command=f"bola_test {url}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def test_bfla(self, base_url: str, endpoints: Optional[list[dict]] = None,
                  user_headers: Optional[dict] = None,
                  admin_only_methods: Optional[list[str]] = None) -> ToolResult:
        """
        Test for Broken Function Level Authorization (BFLA).
        Try admin endpoints with regular user credentials.
        """
        if endpoints is None:
            endpoints = [
                {"path": "/api/admin/users", "method": "GET"},
                {"path": "/api/admin/settings", "method": "GET"},
                {"path": "/api/admin/config", "method": "GET"},
                {"path": "/api/users", "method": "DELETE"},
                {"path": "/api/admin/export", "method": "GET"},
                {"path": "/api/internal/debug", "method": "GET"},
                {"path": "/api/admin/logs", "method": "GET"},
                {"path": "/api/admin/roles", "method": "GET"},
            ]

        results = {"vulnerable": False, "accessible_endpoints": []}
        base_url = base_url.rstrip("/")

        for ep in endpoints:
            url = f"{base_url}{ep['path']}"
            method = ep.get("method", "GET")

            cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                   "-X", method, url]
            if user_headers:
                for k, v in user_headers.items():
                    cmd.extend(["-H", f"{k}: {v}"])

            result = self._request(cmd, url, method=method, timeout=10)
            status = result.stdout.strip()

            if status in ("200", "201", "204"):
                results["accessible_endpoints"].append({
                    "path": ep["path"],
                    "method": method,
                    "status": status,
                })
                results["vulnerable"] = True

        return ToolResult(
            tool_name=self.name,
            command=f"bfla_test {base_url}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def test_rate_limit_bypass(self, url: str, method: str = "GET",
                               body: Optional[str] = None,
                               headers: Optional[dict] = None,
                               request_count: int = 50) -> ToolResult:
        """
        Test rate limit bypass using header manipulation.
        """
        results = {"baseline_limited": False, "bypasses": []}

        # Phase 1: Trigger rate limit normally
        limited = False
        for i in range(request_count):
            cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                   "-X", method, url]
            if headers:
                for k, v in headers.items():
                    cmd.extend(["-H", f"{k}: {v}"])
            if body:
                cmd.extend(["-d", body])

            result = self._request(cmd, url, method=method, body=body, timeout=5)
            status = result.stdout.strip()
            if status == "429":
                limited = True
                results["baseline_limited"] = True
                results["limited_at_request"] = i + 1
                break

        if not limited:
            results["rate_limit_exists"] = False
            return ToolResult(
                tool_name=self.name,
                command=f"rate_limit_test {url}",
                stdout=json.dumps(results, indent=2),
                stderr="",
                return_code=0,
                execution_time=0,
                success=True,
                parsed_data=results,
            )

        # Phase 2: Try bypass techniques
        for header_name, header_value in RATE_LIMIT_HEADERS:
            # Send burst with bypass header
            bypassed = True
            for i in range(min(request_count, 20)):
                ip = f"10.{i}.{i}.{i}"
                cmd = ["curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                       "-X", method, url,
                       "-H", f"{header_name}: {ip}"]
                if headers:
                    for k, v in headers.items():
                        cmd.extend(["-H", f"{k}: {v}"])
                if body:
                    cmd.extend(["-d", body])

                result = self._request(cmd, url, method=method, body=body, timeout=5)
                if result.stdout.strip() == "429":
                    bypassed = False
                    break

            if bypassed:
                results["bypasses"].append({
                    "header": header_name,
                    "technique": "ip_rotation",
                })

        results["vulnerable"] = len(results["bypasses"]) > 0

        return ToolResult(
            tool_name=self.name,
            command=f"rate_limit_bypass {url}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def test_mass_assignment(self, url: str, method: str = "PUT",
                             base_body: Optional[dict] = None,
                             headers: Optional[dict] = None) -> ToolResult:
        """
        Test for mass assignment vulnerability.
        Add hidden/admin fields to request body and check if they're accepted.
        """
        if base_body is None:
            base_body = {"name": "testuser", "email": "test@test.com"}

        # Fields to inject
        injection_fields = {
            "role": "admin",
            "isAdmin": True,
            "is_admin": True,
            "admin": True,
            "permissions": ["admin", "superuser"],
            "verified": True,
            "email_verified": True,
            "balance": 999999,
            "credit": 999999,
            "subscription": "premium",
            "plan": "enterprise",
            "group": "administrators",
            "active": True,
            "approved": True,
        }

        results = {"accepted_fields": [], "vulnerable": False}

        for field_name, field_value in injection_fields.items():
            test_body = {**base_body, field_name: field_value}
            payload = json.dumps(test_body)

            cmd = ["curl", "-s", "-w", "\n%{http_code}",
                   "-X", method, url,
                   "-H", "Content-Type: application/json",
                   "-d", payload]
            if headers:
                for k, v in headers.items():
                    cmd.extend(["-H", f"{k}: {v}"])

            result = self._request(cmd, url, method=method, body=payload, timeout=10)
            lines = result.stdout.strip().split("\n")
            status = lines[-1] if lines else ""
            body = "\n".join(lines[:-1])

            if status in ("200", "201", "204"):
                # Check if the field was reflected back
                if str(field_value).lower() in body.lower() or field_name in body:
                    results["accepted_fields"].append({
                        "field": field_name,
                        "value": str(field_value),
                        "reflected": True,
                    })
                    results["vulnerable"] = True

        return ToolResult(
            tool_name=self.name,
            command=f"mass_assignment_test {url}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def test_hpp(self, url: str, param: str = "id",
                 headers: Optional[dict] = None) -> ToolResult:
        """
        Test HTTP Parameter Pollution.
        Send duplicate parameters to bypass security controls.
        """
        results = {"tests": [], "vulnerable": False}

        test_cases = [
            # Same parameter repeated
            f"?{param}=valid&{param}=malicious",
            # Array notation
            f"?{param}[]=valid&{param}[]=malicious",
            # Different encoding
            f"?{param}=valid&%70%61%72%61%6d=malicious",
            # Mixed in body and URL
        ]

        for i, qs in enumerate(test_cases):
            test_url = url.split("?")[0] + qs
            cmd = ["curl", "-s", "-w", "\n%{http_code}", test_url]
            if headers:
                for k, v in headers.items():
                    cmd.extend(["-H", f"{k}: {v}"])

            result = self._request(cmd, test_url, timeout=10)
            lines = result.stdout.strip().split("\n")
            status = lines[-1] if lines else ""
            body = "\n".join(lines[:-1])

            results["tests"].append({
                "query": qs,
                "status": status,
                "has_malicious": "malicious" in body,
            })

            if "malicious" in body:
                results["vulnerable"] = True

        return ToolResult(
            tool_name=self.name,
            command=f"hpp_test {url}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def test_grpc_reflection(self, host: str, port: int = 50051) -> ToolResult:
        """
        Test gRPC server reflection to enumerate services and methods.
        Uses grpcurl if available.
        """
        target = f"{host}:{port}"

        # List services
        cmd = ["grpcurl", "-plaintext", target, "list"]
        result = self._run_command(cmd, timeout=15)

        if not result.success:
            return result

        services = [s.strip() for s in result.stdout.strip().split("\n") if s.strip()]
        methods = {}

        # Describe each service
        for service in services:
            if service.startswith("grpc.reflection"):
                continue
            cmd = ["grpcurl", "-plaintext", target, "describe", service]
            desc_result = self._run_command(cmd, timeout=10)
            if desc_result.success:
                # Extract method names
                svc_methods = re.findall(r"rpc\s+(\w+)", desc_result.stdout)
                methods[service] = svc_methods

        result.parsed_data = {
            "services": services,
            "methods": methods,
            "reflection_enabled": True,
            "total_methods": sum(len(m) for m in methods.values()),
        }

        return result

    def full_scan(self, base_url: str, headers: Optional[dict] = None) -> ToolResult:
        """Run comprehensive API security scan."""
        all_results = {}

        # Discover spec
        spec_result = self.discover_spec(base_url, headers)
        private = spec_result.parsed_data or {}
        if spec_result.success and private.get("_api_spec_document") is not None:
            from agenticscanner.infra.api_runtime import emit_contract
            emit_contract(private["_api_spec_document"], private["_api_spec_base_url"])
        # Private contracts belong to the discovery consumer, never a report.
        all_results["spec_discovery"] = {key: value for key, value in (spec_result.parsed_data or {}).items()
                                         if not key.startswith("_")}

        # Test common endpoints for BFLA
        bfla_result = self.test_bfla(base_url, user_headers=headers)
        all_results["bfla"] = bfla_result.parsed_data or {}

        # Test rate limiting on a sample endpoint
        sample_url = f"{base_url.rstrip('/')}/api/v1/users"
        rl_result = self.test_rate_limit_bypass(sample_url, headers=headers,
                                                 request_count=20)
        all_results["rate_limit"] = rl_result.parsed_data or {}

        vulnerabilities = []
        if all_results.get("bfla", {}).get("vulnerable"):
            vulnerabilities.append("BFLA")
        if all_results.get("rate_limit", {}).get("vulnerable"):
            vulnerabilities.append("Rate Limit Bypass")

        all_results["summary"] = {
            "vulnerabilities": vulnerabilities,
            "endpoints_discovered": len(all_results.get("spec_discovery", {}).get("endpoints", [])),
        }

        return ToolResult(
            tool_name=self.name,
            command=f"api_full_scan {base_url}",
            stdout=json.dumps(all_results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=all_results,
        )

    # ---- Internal ----

    def _request(self, command, url, method="GET", body=None, timeout=10):
        """Run the existing command once and emit a transient HTTP observation."""
        from agenticscanner.infra.api_runtime import emit_http
        result = self._run_command(command, timeout=timeout)
        output = result.stdout if isinstance(result.stdout, str) else ""
        # All callers explicitly request either status-only or newline+status.
        if "-o" in command:
            status_text = output.strip()
        else:
            _, separator, tail = output.rpartition("\n")
            status_text = tail.strip() if separator else ""
        valid = re.fullmatch(r"[1-5][0-9]{2}", status_text) is not None
        error = not result.success or result.return_code != 0 or not valid
        status = int(status_text) if valid else 0
        # Preserve only unambiguous headers from the actual structured argv.
        # A dict merge would hide repeated -H values and can misbind credentials.
        supplied, repeated = {}, set()
        skip_value = False
        for index, option in enumerate(command[:-1]):
            if skip_value:
                skip_value = False
                continue
            if option in {"-H", "-d", "-X", "-o", "-w"}:
                skip_value = True
            if option != "-H":
                continue
            name, separator, value = command[index + 1].partition(":")
            if not separator:
                continue
            name = name.strip().lower()
            if name in supplied or name in repeated:
                repeated.add(name)
                supplied.pop(name, None)
            else:
                supplied[name] = value.lstrip()
        emit_http(url, method, supplied, body, status, error)
        return result

    def _parse_openapi(self, content: str) -> dict:
        """Parse OpenAPI/Swagger specification."""
        try:
            spec = json.loads(content)
        except (ValueError, TypeError, RecursionError):
            return {"error": "Could not parse as JSON"}

        if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
            return {"error": "Invalid document structure"}

        endpoints = []
        paths = spec.get("paths", {})
        for path, methods in paths.items():
            if not isinstance(path, str) or not isinstance(methods, dict):
                return {"error": "Invalid paths structure"}
            for method, details in methods.items():
                if not isinstance(method, str):
                    return {"error": "Invalid operation structure"}
                if method.lower() in ("get", "post", "put", "delete", "patch", "head", "options"):
                    if not isinstance(details, dict) or not isinstance(details.get("parameters", []), list):
                        return {"error": "Invalid operation structure"}
                    parameters = methods.get("parameters", []) + details.get("parameters", []) if isinstance(methods.get("parameters", []), list) else None
                    if parameters is None or any(not isinstance(parameter, dict) for parameter in parameters):
                        return {"error": "Invalid parameter structure"}
                    endpoints.append({
                        "path": path,
                        "method": method.upper(),
                        "summary": details.get("summary", ""),
                        "auth_required": bool(details.get("security", spec.get("security", []))),
                        "parameters": [
                            p.get("name") for p in parameters if isinstance(p.get("name"), str)
                        ],
                    })

        # Extract auth schemes
        auth_schemes = []
        components = spec.get("components", {})
        if not isinstance(components, dict) or not isinstance(spec.get("info", {}), dict):
            return {"error": "Invalid document metadata"}
        security_defs = spec.get("securityDefinitions", {}) or components.get("securitySchemes", {})
        if not isinstance(security_defs, dict):
            return {"error": "Invalid security metadata"}
        for name, scheme in security_defs.items():
            if not isinstance(name, str) or not isinstance(scheme, dict):
                return {"error": "Invalid security metadata"}
            auth_schemes.append({
                "name": name,
                "type": scheme.get("type", ""),
                "in": scheme.get("in", ""),
                "scheme": scheme.get("scheme", ""),
            })

        self._endpoints = endpoints

        return {
            "version": spec.get("openapi", spec.get("swagger", "unknown")),
            "title": spec.get("info", {}).get("title", ""),
            "endpoints": endpoints,
            "endpoint_count": len(endpoints),
            "auth_schemes": auth_schemes,
        }
