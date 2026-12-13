"""
GraphQL Security Scanner - Burp Suite Pro level GraphQL testing.

Covers:
- Introspection query (full schema enumeration)
- Field suggestions / autocomplete abuse
- Query batching attacks (multiple queries in one request)
- Alias overloading (bypass rate limits / depth limits)
- Directive overloading (@skip, @include, @deprecated abuse)
- Cost analysis / DoS via deeply nested queries
- Fragment cycles / recursion
- Variable type confusion
- Mutation enumeration
- Subscription testing
- GraphQL-specific CSRF (GET-based queries)
- Information disclosure via __typename / __schema
- Rate limiting bypass via batching
- Authorization bypass via field aliases
"""
from __future__ import annotations

import asyncio
import json
import logging
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urljoin

import httpx

logger = logging.getLogger(__name__)

# GraphQL introspection queries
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
      args {
        ...InputValue
      }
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
    args {
      ...InputValue
    }
    type {
      ...TypeRef
    }
    isDeprecated
    deprecationReason
  }
  inputFields {
    ...InputValue
  }
  interfaces {
    ...TypeRef
  }
  enumValues(includeDeprecated: true) {
    name
    description
    isDeprecated
    deprecationReason
  }
  possibleTypes {
    ...TypeRef
  }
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
      }
    }
  }
}
"""

# Minimal introspection for quick checks
MINIMAL_INTROSPECTION = """
query {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types { name kind }
  }
}
"""

# Field suggestions / autocomplete
FIELD_SUGGESTIONS = """
query FieldSuggestions($type: String!, $field: String!) {
  __type(name: $type) {
    fields(includeDeprecated: true) {
      name
      description
      args { name description type { ...TypeRef } }
      type { ...TypeRef }
    }
  }
}
fragment TypeRef on __Type {
  kind
  name
  ofType { kind name ofType { kind name } }
}
"""

# Common GraphQL endpoints
GRAPHQL_ENDPOINTS = [
    "/graphql",
    "/graphql/",
    "/api/graphql",
    "/api/graphql/",
    "/v1/graphql",
    "/v2/graphql",
    "/graphql/api",
    "/graphql/v1",
    "/graphql/v2",
    "/gql",
    "/gql/",
    "/api/gql",
    "/query",
    "/query/",
    "/api/query",
    "/graphiql",
    "/graphiql/",
    "/playground",
    "/playground/",
    "/altair",
    "/altair/",
    "/voyager",
    "/voyager/",
]

# Dangerous scalar types that might indicate file upload, etc.
DANGEROUS_SCALARS = {"Upload", "File", "Image", "Audio", "Video", "Document", "Blob", "Binary"}

# Cost analysis directives
COST_DIRECTIVES = ["@cost", "@rateLimit", "@complexity", "@depthLimit", "@nodeLimit"]


@dataclass
class GraphQLFinding:
    category: str
    severity: str
    url: str
    evidence: str
    technique: str
    confidence: float = 0.7
    verified: bool = False
    query: str = ""
    response_snippet: str = ""

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "url": self.url,
            "evidence": self.evidence[:1500],
            "technique": self.technique,
            "confidence": self.confidence,
            "verified": self.verified,
            "query": self.query[:2000] if self.query else "",
            "response_snippet": self.response_snippet[:1000] if self.response_snippet else "",
        }


@dataclass
class GraphQLSchema:
    """Parsed GraphQL schema from introspection."""
    query_type: str = ""
    mutation_type: str = ""
    subscription_type: str = ""
    types: dict = field(default_factory=dict)
    directives: list = field(default_factory=list)
    raw: dict = field(default_factory=dict)


class GraphQLScanner:
    """Comprehensive GraphQL security scanner."""

    def __init__(self, client, max_depth: int = 10, batch_size: int = 50):
        self.client = client
        self.max_depth = max_depth
        self.batch_size = batch_size
        self.discovered_endpoints: list[str] = []
        self.schemas: dict[str, GraphQLSchema] = {}
        self.findings: list[GraphQLFinding] = []

    async def discover_endpoints(self, base_url: str) -> list[str]:
        """Discover GraphQL endpoints via common paths + introspection."""
        endpoints = []
        for path in GRAPHQL_ENDPOINTS:
            url = urljoin(base_url, path)
            try:
                # Try GET with introspection query
                resp = await self.client.send(
                    method="GET",
                    url=url,
                    params={"query": MINIMAL_INTROSPECTION}
                )
                if resp.status == 200 and self._is_graphql_response(resp.text):
                    endpoints.append(url)
                    continue
                # Try POST
                resp = await self.client.send(
                    method="POST",
                    url=url,
                    json={"query": MINIMAL_INTROSPECTION},
                    headers={"Content-Type": "application/json"}
                )
                if resp.status == 200 and self._is_graphql_response(resp.text):
                    endpoints.append(url)
            except Exception:
                pass
        self.discovered_endpoints = endpoints
        return endpoints

    def _is_graphql_response(self, text: str) -> bool:
        """Check if response is a valid GraphQL response."""
        try:
            data = json.loads(text)
            return "data" in data or "errors" in data
        except Exception:
            return False

    async def introspect(self, endpoint: str) -> Optional[GraphQLSchema]:
        """Full schema introspection."""
        try:
            resp = await self.client.send(
                method="POST",
                url=endpoint,
                json={"query": INTROSPECTION_QUERY},
                headers={"Content-Type": "application/json"}
            )
            if resp.status != 200:
                return None
            data = json.loads(resp.text)
            if "errors" in data:
                # Try minimal introspection
                resp = await self.client.send(
                    method="POST",
                    url=endpoint,
                    json={"query": MINIMAL_INTROSPECTION},
                    headers={"Content-Type": "application/json"}
                )
                if resp.status != 200:
                    return None
                data = json.loads(resp.text)
            schema_data = data.get("data", {}).get("__schema", {})
            schema = GraphQLSchema(
                query_type=schema_data.get("queryType", {}).get("name", ""),
                mutation_type=schema_data.get("mutationType", {}).get("name", ""),
                subscription_type=schema_data.get("subscriptionType", {}).get("name", ""),
                types={t["name"]: t for t in schema_data.get("types", [])},
                directives=schema_data.get("directives", []),
                raw=schema_data
            )
            self.schemas[endpoint] = schema
            return schema
        except Exception as e:
            logger.debug(f"Introspection failed for {endpoint}: {e}")
            return None

    async def audit_endpoint(self, endpoint: str) -> list[GraphQLFinding]:
        """Run all GraphQL security checks on an endpoint."""
        findings = []
        schema = await self.introspect(endpoint)
        if not schema:
            return findings

        # 1. Introspection enabled (info disclosure)
        findings.append(GraphQLFinding(
            category="graphql_introspection",
            severity="info",
            url=endpoint,
            evidence="Full GraphQL introspection is enabled - schema enumeration possible",
            technique="introspection_query",
            confidence=0.9,
            verified=True,
            query=INTROSPECTION_QUERY[:500],
            response_snippet=str(schema.raw)[:500]
        ))

        # 2. Field suggestions / autocomplete
        findings.extend(await self._test_field_suggestions(endpoint, schema))

        # 3. Query batching attack
        findings.extend(await self._test_query_batching(endpoint, schema))

        # 4. Alias overloading
        findings.extend(await self._test_alias_overloading(endpoint, schema))

        # 5. Directive overloading
        findings.extend(await self._test_directive_overloading(endpoint, schema))

        # 6. Cost analysis / DoS
        findings.extend(await self._test_cost_analysis(endpoint, schema))

        # 7. Fragment cycles
        findings.extend(await self._test_fragment_cycles(endpoint, schema))

        # 8. Variable type confusion
        findings.extend(await self._test_variable_type_confusion(endpoint, schema))

        # 9. Mutation enumeration
        findings.extend(await self._test_mutation_enumeration(endpoint, schema))

        # 10. Subscription testing
        findings.extend(await self._test_subscriptions(endpoint, schema))

        # 11. GET-based queries (CSRF)
        findings.extend(await self._test_get_based_queries(endpoint))

        # 12. Dangerous scalars (file upload)
        findings.extend(await self._test_dangerous_scalars(endpoint, schema))

        # 13. Rate limiting bypass via batching
        findings.extend(await self._test_rate_limit_bypass(endpoint, schema))

        # 14. Authorization bypass via field aliases
        findings.extend(await self._test_auth_bypass_aliases(endpoint, schema))

        # 15. Information disclosure via __typename
        findings.extend(await self._test_typename_disclosure(endpoint, schema))

        self.findings.extend(findings)
        return findings

    async def _test_field_suggestions(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test field suggestions for information disclosure."""
        findings = []
        # Try to get field suggestions for sensitive types
        sensitive_types = ["User", "Admin", "Account", "Profile", "Settings", "Config", "Secret", "Token", "Key"]
        for type_name in sensitive_types:
            if type_name in schema.types:
                try:
                    resp = await self.client.send(
                        method="POST",
                        url=endpoint,
                        json={
                            "query": FIELD_SUGGESTIONS,
                            "variables": {"type": type_name, "field": ""}
                        },
                        headers={"Content-Type": "application/json"}
                    )
                    if resp.status == 200:
                        data = json.loads(resp.text)
                        if "data" in data and data["data"].get("__type", {}).get("fields"):
                            fields = data["data"]["__type"]["fields"]
                            findings.append(GraphQLFinding(
                                category="graphql_field_suggestions",
                                severity="low",
                                url=endpoint,
                                evidence=f"Field suggestions enabled for sensitive type '{type_name}': {len(fields)} fields exposed",
                                technique="field_suggestions",
                                confidence=0.7,
                                verified=True,
                                query=FIELD_SUGGESTIONS[:500],
                                response_snippet=str(fields)[:500]
                            ))
                except Exception:
                    pass
        return findings

    async def _test_query_batching(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test query batching (multiple queries in one request)."""
        findings = []
        # Build a batch of queries
        queries = []
        query_type = schema.query_type or "Query"
        if query_type in schema.types:
            fields = schema.types[query_type].get("fields", [])
            for field in fields[:5]:  # Test first 5 fields
                queries.append({"query": f"query {{ {field['name']} }}"})
        if not queries:
            queries = [{"query": "{ __typename }"}] * 3

        try:
            resp = await self.client.send(
                method="POST",
                url=endpoint,
                json=queries,
                headers={"Content-Type": "application/json"}
            )
            if resp.status == 200:
                data = json.loads(resp.text)
                if isinstance(data, list) and len(data) == len(queries):
                    findings.append(GraphQLFinding(
                        category="graphql_query_batching",
                        severity="medium",
                        url=endpoint,
                        evidence=f"Query batching enabled - {len(queries)} queries executed in single request",
                        technique="query_batching",
                        confidence=0.85,
                        verified=True,
                        query=str(queries)[:500],
                        response_snippet=str(data)[:500]
                    ))
        except Exception:
            pass
        return findings

    async def _test_alias_overloading(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test alias overloading to bypass rate limits / depth limits."""
        findings = []
        query_type = schema.query_type or "Query"
        if query_type not in schema.types:
            return findings

        fields = schema.types[query_type].get("fields", [])
        if not fields:
            return findings

        # Create query with many aliases for the same field
        field_name = fields[0]["name"]
        aliases = " ".join([f"a{i}: {field_name}" for i in range(100)])
        query = f"query {{ {aliases} }}"

        try:
            resp = await self.client.send(
                method="POST",
                url=endpoint,
                json={"query": query},
                headers={"Content-Type": "application/json"}
            )
            if resp.status == 200:
                data = json.loads(resp.text)
                if "data" in data and len(data["data"]) >= 50:
                    findings.append(GraphQLFinding(
                        category="graphql_alias_overloading",
                        severity="medium",
                        url=endpoint,
                        evidence=f"Alias overloading possible - 100 aliases for '{field_name}' returned successfully",
                        technique="alias_overloading",
                        confidence=0.8,
                        verified=True,
                        query=query[:500],
                        response_snippet=str(data)[:500]
                    ))
        except Exception:
            pass
        return findings

    async def _test_directive_overloading(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test directive overloading (@skip, @include abuse)."""
        findings = []
        query_type = schema.query_type or "Query"
        if query_type not in schema.types:
            return findings

        fields = schema.types[query_type].get("fields", [])
        if not fields:
            return findings

        field_name = fields[0]["name"]
        # Test @skip with variable
        query = f"""
        query ($skip: Boolean!) {{
          {field_name} @skip(if: $skip)
        }}
        """
        try:
            resp = await self.client.send(
                method="POST",
                url=endpoint,
                json={"query": query, "variables": {"skip": False}},
                headers={"Content-Type": "application/json"}
            )
            if resp.status == 200:
                data = json.loads(resp.text)
                if "data" in data:
                    # Test with many @skip directives
                    many_skips = " ".join([f"{field_name} @skip(if: false)" for _ in range(50)])
                    query2 = f"query {{ {many_skips} }}"
                    resp2 = await self.client.send(
                        method="POST",
                        url=endpoint,
                        json={"query": query2},
                        headers={"Content-Type": "application/json"}
                    )
                    if resp2.status == 200:
                        data2 = json.loads(resp2.text)
                        if "data" in data2 and len(data2["data"]) >= 25:
                            findings.append(GraphQLFinding(
                                category="graphql_directive_overloading",
                                severity="low",
                                url=endpoint,
                                evidence="Directive overloading (@skip/@include) allows bypassing field limits",
                                technique="directive_overloading",
                                confidence=0.7,
                                verified=True,
                                query=query2[:500],
                                response_snippet=str(data2)[:500]
                            ))
        except Exception:
            pass
        return findings

    async def _test_cost_analysis(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test for cost analysis / DoS via deeply nested queries."""
        findings = []
        query_type = schema.query_type or "Query"
        if query_type not in schema.types:
            return findings

        # Find a type with nested fields
        def find_nested_type(types, visited=None):
            if visited is None:
                visited = set()
            for name, type_def in types.items():
                if name in visited or name.startswith("__"):
                    continue
                visited.add(name)
                fields = type_def.get("fields", [])
                for field in fields:
                    field_type = field.get("type", {})
                    while field_type.get("ofType"):
                        field_type = field_type["ofType"]
                    if field_type.get("kind") == "OBJECT" and field_type.get("name") in types:
                        return name, field["name"], field_type["name"]
            return None, None, None

        parent_type, field_name, nested_type = find_nested_type(schema.types)
        if not parent_type:
            return findings

        # Build deeply nested query
        depth = self.max_depth
        nested_query = field_name
        for i in range(depth):
            nested_query = f"{field_name} {{ {nested_query} }}"
        query = f"query {{ {nested_query} }}"

        try:
            resp = await self.client.send(
                method="POST",
                url=endpoint,
                json={"query": query},
                headers={"Content-Type": "application/json"}
            )
            if resp.status == 200:
                data = json.loads(resp.text)
                if "data" in data:
                    findings.append(GraphQLFinding(
                        category="graphql_dos_nested_query",
                        severity="high",
                        url=endpoint,
                        evidence=f"Deeply nested query (depth={depth}) executed successfully - potential DoS",
                        technique="nested_query_dos",
                        confidence=0.85,
                        verified=True,
                        query=query[:500],
                        response_snippet=str(data)[:500]
                    ))
                elif "errors" in data:
                    # Check if it's a cost analysis error (good) vs timeout (bad)
                    for err in data["errors"]:
                        if "cost" in str(err).lower() or "complexity" in str(err).lower() or "depth" in str(err).lower():
                            findings.append(GraphQLFinding(
                                category="graphql_cost_analysis",
                                severity="info",
                                url=endpoint,
                                evidence=f"Cost analysis / depth limiting is active: {err.get('message', '')}",
                                technique="cost_analysis",
                                confidence=0.9,
                                verified=True,
                                query=query[:500],
                                response_snippet=str(err)[:500]
                            ))
                            return findings
        except Exception:
            pass
        return findings

    async def _test_fragment_cycles(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test fragment cycles / recursion."""
        findings = []
        # Create a fragment that references itself
        query = """
        query {
          ...CycleFragment
        }
        fragment CycleFragment on Query {
          __typename
          ...CycleFragment
        }
        """
        try:
            resp = await self.client.send(
                method="POST",
                url=endpoint,
                json={"query": query},
                headers={"Content-Type": "application/json"}
            )
            if resp.status == 200:
                data = json.loads(resp.text)
                if "data" in data:
                    findings.append(GraphQLFinding(
                        category="graphql_fragment_cycle",
                        severity="high",
                        url=endpoint,
                        evidence="Fragment cycle/recursion executed - potential DoS via infinite recursion",
                        technique="fragment_cycle",
                        confidence=0.8,
                        verified=True,
                        query=query[:500],
                        response_snippet=str(data)[:500]
                    ))
                elif "errors" in data:
                    for err in data["errors"]:
                        if "cycle" in str(err).lower() or "recursion" in str(err).lower():
                            findings.append(GraphQLFinding(
                                category="graphql_fragment_cycle_protected",
                                severity="info",
                                url=endpoint,
                                evidence=f"Fragment cycle protection active: {err.get('message', '')}",
                                technique="fragment_cycle_protection",
                                confidence=0.9,
                                verified=True,
                                query=query[:500],
                                response_snippet=str(err)[:500]
                            ))
        except Exception:
            pass
        return findings

    async def _test_variable_type_confusion(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test variable type confusion (passing wrong types)."""
        findings = []
        query_type = schema.query_type or "Query"
        if query_type not in schema.types:
            return findings

        fields = schema.types[query_type].get("fields", [])
        for field in fields[:3]:
            args = field.get("args", [])
            for arg in args:
                arg_type = arg.get("type", {})
                while arg_type.get("ofType"):
                    arg_type = arg_type["ofType"]
                type_name = arg_type.get("name", "")
                if type_name in ["String", "Int", "Float", "Boolean", "ID"]:
                    # Try passing wrong type
                    wrong_values = {
                        "String": 123,
                        "Int": "notanint",
                        "Float": "notafloat",
                        "Boolean": "notabool",
                        "ID": {"invalid": "object"}
                    }
                    wrong_val = wrong_values.get(type_name, "wrong")
                    query = f"""
                    query ($var: {type_name}!) {{
                      {field['name']}({arg['name']}: $var)
                    }}
                    """
                    try:
                        resp = await self.client.send(
                            method="POST",
                            url=endpoint,
                            json={"query": query, "variables": {"var": wrong_val}},
                            headers={"Content-Type": "application/json"}
                        )
                        if resp.status == 200:
                            data = json.loads(resp.text)
                            if "data" in data and data["data"].get(field['name']) is not None:
                                findings.append(GraphQLFinding(
                                    category="graphql_type_confusion",
                                    severity="medium",
                                    url=endpoint,
                                    evidence=f"Type confusion: passed {type(wrong_val).__name__} for {type_name} argument '{arg['name']}' on field '{field['name']}'",
                                    technique="type_confusion",
                                    confidence=0.75,
                                    verified=True,
                                    query=query[:500],
                                    response_snippet=str(data)[:500]
                                ))
                    except Exception:
                        pass
        return findings

    async def _test_mutation_enumeration(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Enumerate and test mutations."""
        findings = []
        mutation_type = schema.mutation_type
        if not mutation_type or mutation_type not in schema.types:
            return findings

        mutations = schema.types[mutation_type].get("fields", [])
        if not mutations:
            return findings

        findings.append(GraphQLFinding(
            category="graphql_mutation_enumeration",
            severity="info",
            url=endpoint,
            evidence=f"Found {len(mutations)} mutations: {[m['name'] for m in mutations[:10]]}",
            technique="mutation_enumeration",
            confidence=0.9,
            verified=True,
            query="",
            response_snippet=str([m['name'] for m in mutations])[:500]
        ))

        # Test sensitive mutations
        sensitive_mutations = ["login", "register", "resetPassword", "changePassword", "deleteUser", "createUser", "updateUser", "admin", "upload", "execute", "run", "eval"]
        for mutation in mutations:
            if any(s in mutation["name"].lower() for s in sensitive_mutations):
                findings.append(GraphQLFinding(
                    category="graphql_sensitive_mutation",
                    severity="medium",
                    url=endpoint,
                    evidence=f"Sensitive mutation exposed: {mutation['name']} - {mutation.get('description', '')}",
                    technique="sensitive_mutation",
                    confidence=0.7,
                    verified=False,
                    query="",
                    response_snippet=str(mutation)[:500]
                ))
        return findings

    async def _test_subscriptions(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test GraphQL subscriptions (WebSocket)."""
        findings = []
        subscription_type = schema.subscription_type
        if not subscription_type or subscription_type not in schema.types:
            return findings

        subscriptions = schema.types[subscription_type].get("fields", [])
        if subscriptions:
            findings.append(GraphQLFinding(
                category="graphql_subscriptions",
                severity="info",
                url=endpoint,
                evidence=f"GraphQL subscriptions enabled: {[s['name'] for s in subscriptions]}",
                technique="subscription_enumeration",
                confidence=0.9,
                verified=True,
                query="",
                response_snippet=str([s['name'] for s in subscriptions])[:500]
            ))
        return findings

    async def _test_get_based_queries(self, endpoint: str) -> list[GraphQLFinding]:
        """Test GET-based queries (CSRF potential)."""
        findings = []
        try:
            resp = await self.client.send(
                method="GET",
                url=endpoint,
                params={"query": "{ __typename }"}
            )
            if resp.status == 200:
                data = json.loads(resp.text)
                if "data" in data:
                    findings.append(GraphQLFinding(
                        category="graphql_get_based_query",
                        severity="medium",
                        url=endpoint,
                        evidence="GraphQL queries accepted via GET - potential CSRF vector",
                        technique="get_based_query",
                        confidence=0.8,
                        verified=True,
                        query="{ __typename }",
                        response_snippet=str(data)[:500]
                    ))
        except Exception:
            pass
        return findings

    async def _test_dangerous_scalars(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test for dangerous scalar types (file upload)."""
        findings = []
        for type_name, type_def in schema.types.items():
            if type_name in DANGEROUS_SCALARS:
                findings.append(GraphQLFinding(
                    category="graphql_dangerous_scalar",
                    severity="medium",
                    url=endpoint,
                    evidence=f"Dangerous scalar type '{type_name}' defined - potential file upload attack surface",
                    technique="dangerous_scalar",
                    confidence=0.7,
                    verified=False,
                    query="",
                    response_snippet=str(type_def)[:500]
                ))
        return findings

    async def _test_rate_limit_bypass(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test rate limiting bypass via query batching."""
        findings = []
        # Send many queries in a batch rapidly
        queries = [{"query": "{ __typename }"}] * 20
        try:
            resp = await self.client.send(
                method="POST",
                url=endpoint,
                json=queries,
                headers={"Content-Type": "application/json"}
            )
            if resp.status == 200:
                data = json.loads(resp.text)
                if isinstance(data, list) and len(data) == 20:
                    # Check if all succeeded (no rate limiting)
                    all_ok = all("data" in d for d in data)
                    if all_ok:
                        findings.append(GraphQLFinding(
                            category="graphql_rate_limit_bypass",
                            severity="medium",
                            url=endpoint,
                            evidence="Rate limiting bypassed via query batching - 20 queries in single request all succeeded",
                            technique="rate_limit_bypass_batching",
                            confidence=0.75,
                            verified=True,
                            query=str(queries)[:500],
                            response_snippet=str(data)[:500]
                        ))
        except Exception:
            pass
        return findings

    async def _test_auth_bypass_aliases(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test authorization bypass via field aliases."""
        findings = []
        query_type = schema.query_type or "Query"
        if query_type not in schema.types:
            return findings

        fields = schema.types[query_type].get("fields", [])
        # Look for fields that might return sensitive data
        sensitive_fields = [f for f in fields if any(s in f["name"].lower() for s in ["user", "admin", "account", "profile", "email", "password", "token", "secret", "key", "credit", "payment", "order", "address", "phone", "ssn", "dob"])]
        if not sensitive_fields:
            return findings

        field = sensitive_fields[0]
        # Try accessing with alias
        query = f"query {{ sensitive: {field['name']} public: {field['name']} }}"
        try:
            resp = await self.client.send(
                method="POST",
                url=endpoint,
                json={"query": query},
                headers={"Content-Type": "application/json"}
            )
            if resp.status == 200:
                data = json.loads(resp.text)
                if "data" in data and data["data"].get("sensitive") is not None:
                    findings.append(GraphQLFinding(
                        category="graphql_auth_bypass_alias",
                        severity="high",
                        url=endpoint,
                        evidence=f"Field '{field['name']}' accessible via alias - potential authorization bypass",
                        technique="auth_bypass_alias",
                        confidence=0.7,
                        verified=False,
                        query=query[:500],
                        response_snippet=str(data)[:500]
                    ))
        except Exception:
            pass
        return findings

    async def _test_typename_disclosure(self, endpoint: str, schema: GraphQLSchema) -> list[GraphQLFinding]:
        """Test __typename disclosure."""
        findings = []
        try:
            resp = await self.client.send(
                method="POST",
                url=endpoint,
                json={"query": "{ __typename }"},
                headers={"Content-Type": "application/json"}
            )
            if resp.status == 200:
                data = json.loads(resp.text)
                if "data" in data and "__typename" in data["data"]:
                    findings.append(GraphQLFinding(
                        category="graphql_typename_disclosure",
                        severity="info",
                        url=endpoint,
                        evidence=f"__typename discloses root type: {data['data']['__typename']}",
                        technique="typename_disclosure",
                        confidence=0.9,
                        verified=True,
                        query="{ __typename }",
                        response_snippet=str(data)[:500]
                    ))
        except Exception:
            pass
        return findings


async def scan_graphql(client, base_url: str) -> list[GraphQLFinding]:
    """Main entry point for GraphQL scanning."""
    scanner = GraphQLScanner(client)
    endpoints = await scanner.discover_endpoints(base_url)
    all_findings = []
    for endpoint in endpoints:
        findings = await scanner.audit_endpoint(endpoint)
        all_findings.extend(findings)
    return all_findings