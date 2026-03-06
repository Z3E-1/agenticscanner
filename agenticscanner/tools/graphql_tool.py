"""
GraphQL Security Tool — Introspection, batch abuse, authorization bypass, schema fuzzing.

Capabilities:
  - Schema introspection and analysis
  - Batch query abuse (DoS, data extraction)
  - Authorization bypass via field-level access control testing
  - Query depth/complexity abuse
  - Alias-based rate limit bypass
  - Mutation discovery and testing
  - Directive injection
"""
import json
import logging
import re
from typing import Optional

from agenticscanner.tools.base import BaseTool, ToolResult

logger = logging.getLogger(__name__)


# Introspection query to extract full schema
INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      ...FullType
    }
    directives {
      name
      description
      locations
      args { ...InputValue }
    }
  }
}

fragment FullType on __Type {
  kind
  name
  description
  fields(includeDeprecated: true) {
    name
    description
    args { ...InputValue }
    type { ...TypeRef }
    isDeprecated
    deprecationReason
  }
  inputFields { ...InputValue }
  interfaces { ...TypeRef }
  enumValues(includeDeprecated: true) {
    name
    description
    isDeprecated
    deprecationReason
  }
  possibleTypes { ...TypeRef }
}

fragment InputValue on __InputValue {
  name
  description
  type { ...TypeRef }
  defaultValue
}

fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
        }
      }
    }
  }
}
"""

# Common sensitive field names to test for authz bypass
SENSITIVE_FIELDS = [
    "password", "passwordHash", "secret", "token", "apiKey", "api_key",
    "ssn", "socialSecurityNumber", "creditCard", "credit_card",
    "privateKey", "private_key", "internalId", "internal_id",
    "admin", "isAdmin", "is_admin", "role", "permissions",
    "email", "phone", "address", "salary", "balance",
]


class GraphQLTool(BaseTool):
    """GraphQL security testing tool."""

    name = "graphql_tool"
    description = "GraphQL endpoint security testing"
    binary_name = "curl"

    def __init__(self):
        super().__init__()
        self._schema: Optional[dict] = None
        self._types: dict = {}
        self._queries: list[str] = []
        self._mutations: list[str] = []

    def introspect(self, url: str, headers: Optional[dict] = None) -> ToolResult:
        """
        Perform GraphQL introspection to extract full schema.
        
        Args:
            url: GraphQL endpoint URL
            headers: Optional HTTP headers (auth tokens, etc.)
        """
        curl_cmd = self._build_curl_cmd(url, INTROSPECTION_QUERY, headers)
        result = self._run_command(curl_cmd, timeout=30)

        if result.success:
            parsed = self._parse_introspection(result.stdout)
            result.parsed_data = parsed
            if parsed.get("introspection_enabled"):
                logger.info(f"[GraphQL] Introspection enabled — {parsed.get('type_count', 0)} types found")
            else:
                logger.info("[GraphQL] Introspection appears disabled")

        return result

    def batch_query_abuse(self, url: str, query: str, count: int = 10,
                          headers: Optional[dict] = None) -> ToolResult:
        """
        Test batch query abuse — send multiple operations in single request.
        
        Can lead to DoS or rate limit bypass.
        """
        # Array-based batching
        batch = [{"query": query} for _ in range(count)]
        payload = json.dumps(batch)

        curl_cmd = [
            "curl", "-s", "-X", "POST", url,
            "-H", "Content-Type: application/json",
            "-d", payload,
        ]
        if headers:
            for k, v in headers.items():
                curl_cmd.extend(["-H", f"{k}: {v}"])

        result = self._run_command(curl_cmd, timeout=30)

        if result.success:
            result.parsed_data = self._parse_batch_response(result.stdout, count)

        return result

    def alias_abuse(self, url: str, query_field: str, count: int = 50,
                    headers: Optional[dict] = None) -> ToolResult:
        """
        Alias-based rate limit bypass — same query repeated with aliases.
        
        Example: { alias1: user(id:1) { email } alias2: user(id:2) { email } ... }
        """
        aliases = " ".join([
            f'a{i}: {query_field}' for i in range(count)
        ])
        query = f"{{ {aliases} }}"

        curl_cmd = self._build_curl_cmd(url, query, headers)
        result = self._run_command(curl_cmd, timeout=60)

        if result.success:
            result.parsed_data = {
                "technique": "alias_abuse",
                "alias_count": count,
                "response_size": len(result.stdout),
                "likely_bypassed": len(result.stdout) > 500,
            }

        return result

    def depth_attack(self, url: str, depth: int = 20,
                     headers: Optional[dict] = None) -> ToolResult:
        """
        Query depth attack — deeply nested queries to cause DoS.
        """
        # Build nested query
        # { __typename ... { __typename ... { ... } } }
        inner = '{ __typename }'
        for _ in range(depth):
            inner = f'{{ __type(name: "Query") {{ name fields {{ name type {{ name ofType {inner} }} }} }} }}'

        curl_cmd = self._build_curl_cmd(url, inner, headers)
        result = self._run_command(curl_cmd, timeout=30)

        if result.success:
            result.parsed_data = {
                "technique": "depth_attack",
                "depth": depth,
                "response_status": "error" if "error" in result.stdout.lower() else "success",
                "depth_limited": "depth" in result.stdout.lower() and "limit" in result.stdout.lower(),
            }

        return result

    def field_suggestion_leak(self, url: str,
                              headers: Optional[dict] = None) -> ToolResult:
        """
        Exploit GraphQL field suggestions to discover hidden fields.
        GraphQL often suggests "Did you mean X?" for close field names.
        """
        discovered = []
        probe_fields = [
            "passwd", "tok", "secr", "intern", "priv",
            "admi", "usr", "acct", "conf", "dbg",
        ]

        for probe in probe_fields:
            query = f'{{ {probe} }}'
            curl_cmd = self._build_curl_cmd(url, query, headers)
            result = self._run_command(curl_cmd, timeout=10)

            if result.stdout:
                suggestions = re.findall(
                    r'[Dd]id you mean ["\']?(\w+)["\']?',
                    result.stdout,
                )
                for s in suggestions:
                    if s not in discovered:
                        discovered.append(s)

        return ToolResult(
            tool_name=self.name,
            command="field_suggestion_probe",
            stdout=json.dumps({"discovered_fields": discovered}),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data={
                "technique": "field_suggestion",
                "discovered_fields": discovered,
                "count": len(discovered),
            },
        )

    def authorization_bypass(self, url: str, type_name: str = "User",
                             headers: Optional[dict] = None,
                             unauth_headers: Optional[dict] = None) -> ToolResult:
        """
        Test field-level authorization bypass.
        Compare authenticated vs unauthenticated access to sensitive fields.
        """
        results = {"bypasses": []}

        for field in SENSITIVE_FIELDS:
            query = f'{{ {type_name.lower()}(id: 1) {{ {field} }} }}'

            # Authenticated request
            auth_cmd = self._build_curl_cmd(url, query, headers)
            auth_result = self._run_command(auth_cmd, timeout=10)

            # Unauthenticated request
            unauth_cmd = self._build_curl_cmd(url, query, unauth_headers)
            unauth_result = self._run_command(unauth_cmd, timeout=10)

            if unauth_result.stdout and "error" not in unauth_result.stdout.lower():
                if field in unauth_result.stdout:
                    results["bypasses"].append({
                        "field": field,
                        "type": type_name,
                        "accessible_without_auth": True,
                    })

        return ToolResult(
            tool_name=self.name,
            command="authorization_bypass_test",
            stdout=json.dumps(results),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def mutation_discovery(self, url: str,
                           headers: Optional[dict] = None) -> ToolResult:
        """
        Discover and test mutation operations.
        """
        if not self._schema:
            intro = self.introspect(url, headers)
            if intro.parsed_data:
                self._schema = intro.parsed_data

        mutations = self._mutations or []
        results = {"mutations": [], "dangerous": []}

        dangerous_ops = ["delete", "remove", "drop", "admin", "update", "create"]

        for mut in mutations:
            is_dangerous = any(d in mut.lower() for d in dangerous_ops)
            entry = {"name": mut, "dangerous": is_dangerous}
            results["mutations"].append(entry)
            if is_dangerous:
                results["dangerous"].append(mut)

        return ToolResult(
            tool_name=self.name,
            command="mutation_discovery",
            stdout=json.dumps(results),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    # ---- Helpers ----

    def _build_curl_cmd(self, url: str, query: str,
                        headers: Optional[dict] = None) -> list[str]:
        """Build curl command for GraphQL request."""
        payload = json.dumps({"query": query})
        cmd = [
            "curl", "-s", "-X", "POST", url,
            "-H", "Content-Type: application/json",
            "-d", payload,
        ]
        if headers:
            for k, v in headers.items():
                cmd.extend(["-H", f"{k}: {v}"])
        return cmd

    def _parse_introspection(self, stdout: str) -> dict:
        """Parse introspection query response."""
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            return {"introspection_enabled": False, "raw": stdout[:1000]}

        schema = data.get("data", {}).get("__schema", {})
        if not schema:
            return {"introspection_enabled": False, "raw": stdout[:1000]}

        types = schema.get("types", [])
        user_types = [t for t in types if not t.get("name", "").startswith("__")]
        query_type = schema.get("queryType", {}).get("name", "")
        mutation_type = schema.get("mutationType", {})

        # Extract queries and mutations
        queries = []
        mutations = []
        for t in types:
            if t.get("name") == query_type:
                queries = [f.get("name", "") for f in t.get("fields", [])]
            if mutation_type and t.get("name") == mutation_type.get("name"):
                mutations = [f.get("name", "") for f in t.get("fields", [])]

        self._schema = schema
        self._types = {t.get("name"): t for t in types}
        self._queries = queries
        self._mutations = mutations

        # Identify potentially sensitive types/fields
        sensitive_findings = []
        for t in user_types:
            for f in t.get("fields", []) or []:
                fname = f.get("name", "").lower()
                if any(s in fname for s in SENSITIVE_FIELDS):
                    sensitive_findings.append({
                        "type": t.get("name"),
                        "field": f.get("name"),
                    })

        return {
            "introspection_enabled": True,
            "type_count": len(user_types),
            "query_count": len(queries),
            "mutation_count": len(mutations),
            "queries": queries,
            "mutations": mutations,
            "sensitive_fields": sensitive_findings,
            "has_subscriptions": schema.get("subscriptionType") is not None,
        }

    def _parse_batch_response(self, stdout: str, expected_count: int) -> dict:
        """Parse batch query response."""
        try:
            data = json.loads(stdout)
            if isinstance(data, list):
                return {
                    "batch_supported": True,
                    "response_count": len(data),
                    "expected_count": expected_count,
                    "full_batch_processed": len(data) == expected_count,
                }
        except json.JSONDecodeError:
            pass

        return {
            "batch_supported": "error" not in stdout.lower(),
            "response_size": len(stdout),
        }
