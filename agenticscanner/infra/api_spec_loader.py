"""OpenAPI YAML/JSON, Postman v2.1 loader, schema response validator, and fuzz variant builder.

Complements `api_coverage.py` without altering its strict contract semantics.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urljoin


SENSITIVE_RESPONSE_KEYS = frozenset({
    "password",
    "passwordhash",
    "password_hash",
    "passwd",
    "secret",
    "client_secret",
    "apikey",
    "api_key",
    "accesstoken",
    "access_token",
    "refreshtoken",
    "refresh_token",
    "privatekey",
    "private_key",
    "ssn",
    "creditcard",
    "credit_card",
    "cvv",
})


def load_api_spec(source: str | Path) -> dict:
    """Load an OpenAPI/Swagger or Postman Collection spec from JSON or YAML."""
    import yaml

    path = Path(source)
    raw = path.read_text(encoding="utf-8") if path.is_file() else str(source)
    if path.suffix.lower() == ".json" or raw.lstrip().startswith("{"):
        data = json.loads(raw)
    else:
        data = yaml.safe_load(raw)
    if not isinstance(data, dict):
        raise ValueError("API spec must parse to a JSON/YAML object")
    return data


def _extract_postman_items(items: list, out: list[dict], prefix: str = "") -> None:
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if isinstance(item.get("item"), list):
            folder = f"{prefix}/{item.get('name', '')}".strip("/")
            _extract_postman_items(item["item"], out, folder)
            continue
        req = item.get("request")
        if not isinstance(req, dict):
            continue
        method = str(req.get("method") or "GET").upper()
        url_obj = req.get("url")
        raw_url = url_obj.get("raw", "") if isinstance(url_obj, dict) else str(url_obj or "")
        if not raw_url:
            continue
        params = []
        if isinstance(url_obj, dict):
            for q in url_obj.get("query") or []:
                if isinstance(q, dict) and q.get("key"):
                    params.append({"name": str(q["key"]), "in": "query", "value": q.get("value", "")})
        out.append({
            "name": str(item.get("name") or ""),
            "folder": prefix,
            "method": method,
            "url": raw_url,
            "params": params,
        })


def extract_spec_operations(spec: dict, *, base_url: str = "") -> list[dict]:
    """Normalize operations from OpenAPI 3 / Swagger 2 or Postman v2.1 collections."""
    ops: list[dict] = []
    if not isinstance(spec, dict):
        return ops

    # Postman Collection v2.x
    info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
    if "item" in spec and ("postman" in str(info.get("schema", "")).lower() or "_postman_id" in info):
        _extract_postman_items(spec.get("item") or [], ops)
        return ops

    # OpenAPI 3 / Swagger 2
    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return ops

    default_base = base_url
    if not default_base:
        servers = spec.get("servers") or []
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            default_base = str(servers[0].get("url") or "")

    for route, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        shared_params = path_item.get("parameters") or []
        for method in ("get", "post", "put", "patch", "delete", "head", "options"):
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue
            params = []
            for p in list(shared_params) + list(op.get("parameters") or []):
                if isinstance(p, dict) and p.get("name"):
                    schema = p.get("schema") if isinstance(p.get("schema"), dict) else {}
                    params.append({
                        "name": str(p["name"]),
                        "in": str(p.get("in") or "query"),
                        "type": str(schema.get("type") or p.get("type") or "string"),
                        "required": bool(p.get("required", False)),
                    })
            full_url = urljoin(default_base.rstrip("/") + "/", str(route).lstrip("/")) if default_base else str(route)
            ops.append({
                "operation_id": str(op.get("operationId") or f"{method.upper()} {route}"),
                "method": method.upper(),
                "path": str(route),
                "url": full_url,
                "params": params,
            })
    return ops


def generate_schema_fuzz_variants(param_schema: dict) -> list[Any]:
    """Generate boundary and type-confusion values for a JSON Schema parameter."""
    ptype = str((param_schema or {}).get("type") or "string").lower()
    if ptype in {"integer", "number"}:
        return [-1, 0, 1, 999999999, "abc"]
    if ptype == "boolean":
        return [True, False, "invalid_bool", 1]
    if ptype == "array":
        return [[], ["test"], "not_an_array"]
    if ptype == "object":
        return [{}, {"$ne": 1}, {"role": "admin"}]
    return ["", "test", "'", "<test>", "A" * 256]


def _walk_sensitive_keys(obj: Any, prefix: str = "") -> list[str]:
    hits: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if str(k).strip().lower() in SENSITIVE_RESPONSE_KEYS:
                hits.append(full)
            hits.extend(_walk_sensitive_keys(v, full))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj[:20]):
            hits.extend(_walk_sensitive_keys(item, f"{prefix}[{idx}]"))
    return hits


def validate_api_response(body: Any, schema: dict | None = None) -> dict:
    """Validate an API JSON response against an optional schema and scan for sensitive keys."""
    sensitive_hits = _walk_sensitive_keys(body)
    schema_errors: list[str] = []
    if schema:
        try:
            import jsonschema

            validator = jsonschema.Draft7Validator(schema)
            for err in sorted(validator.iter_errors(body), key=lambda e: list(e.path))[:20]:
                schema_errors.append(err.message[:200])
        except Exception as exc:
            schema_errors.append(f"schema_validation_error: {type(exc).__name__}")
    return {
        "valid": not schema_errors,
        "schema_errors": schema_errors,
        "sensitive_fields": sorted(set(sensitive_hits)),
    }


def parse_proto_services(proto_text: str) -> list[dict]:
    """Parse `.proto` definitions into structured gRPC services and RPC methods (C2)."""
    import re

    services: list[dict] = []
    if not proto_text:
        return services
    # Strip line and block comments so commented-out RPCs are ignored.
    cleaned = re.sub(r"//.*", "", proto_text)
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.DOTALL)

    svc_re = re.compile(r"\bservice\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{([^}]*)\}", re.DOTALL)
    rpc_re = re.compile(
        r"\brpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*"
        r"returns\s*\(\s*(stream\s+)?([A-Za-z0-9_.]+)\s*\)"
    )
    for sm in svc_re.finditer(cleaned):
        svc_name = sm.group(1)
        body = sm.group(2)
        methods = []
        for rm in rpc_re.finditer(body):
            methods.append({
                "name": rm.group(1),
                "full_method": f"/{svc_name}/{rm.group(1)}",
                "request_type": rm.group(3),
                "response_type": rm.group(5),
                "client_streaming": bool(rm.group(2)),
                "server_streaming": bool(rm.group(4)),
            })
        services.append({"service": svc_name, "methods": methods})
    return services


def graphql_findings_to_coverage_cells(endpoint: str, findings: list) -> list[dict]:
    """Map GraphQL scanner findings into per-detector `CoverageLedger` cells (C3)."""
    tracked = (
        "graphql_introspection",
        "graphql_query_batching",
        "graphql_alias_overloading",
        "graphql_depth_limit",
        "graphql_field_suggestions",
    )
    hit_cats: set[str] = set()
    for f in findings or ():
        cat = f.get("category", "") if isinstance(f, dict) else getattr(f, "category", "")
        if cat:
            hit_cats.add(str(cat))
    return [
        {
            "endpoint": endpoint,
            "method": "POST",
            "param": "query",
            "detector": det,
            "state": "finding" if det in hit_cats else "no_finding",
            "reason": "",
        }
        for det in tracked
    ]
