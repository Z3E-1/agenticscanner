"""Bounded request-presence checks. No examples, I/O or full schema validation."""
import json
from urllib.parse import parse_qsl, urlsplit


def _resolve(document, value):
    seen = set()
    for _ in range(16):
        if not isinstance(value, dict):
            return None
        if "$ref" not in value:
            return value
        reference = value["$ref"]
        if (not isinstance(reference, str) or not reference.startswith("#/")
                or reference in seen or set(value) - {"$ref", "description", "summary"}):
            return None
        seen.add(reference)
        value = document
        for token in reference[2:].split("/"):
            if not isinstance(value, dict):
                return None
            value = value.get(token.replace("~1", "/").replace("~0", "~"))
    return None


def compile_requirements(document, path_item, operation, modern, path_names=()):
    """Keep only names/presence rules in memory; opaque counts leave this module."""
    parameters, unknown = {}, 0
    for owner in (path_item, operation):
        rows = owner.get("parameters", [])
        if not isinstance(rows, list) or len(rows) > 1000:
            unknown += 1
            continue
        level = set()
        for raw in rows:
            row = _resolve(document, raw)
            if row is None or not isinstance(row.get("name"), str) or not isinstance(row.get("in"), str):
                unknown += 1
                continue
            location, name = row["in"], row["name"]
            key = (location, name.lower() if location == "header" else name)
            if key in level:
                unknown += 1
            level.add(key)
            parameters[key] = row
    result = {"parameters": [], "body": None, "unknown": unknown}
    declared_path_names = set()
    body_rows, form_rows = [], []
    for (location, name), row in parameters.items():
        required = row.get("required", False)
        if type(required) is not bool:
            result["unknown"] += 1
            continue
        if location == "path":
            declared_path_names.add(name)
            if not required or name not in path_names:
                result["unknown"] += 1
                continue
        if location == "body" and not modern:
            body_rows.append(row)
        elif location == "formData" and not modern:
            form_rows.append(row)
        elif location in {"query", "header", "cookie", "path"}:
            if required:
                # Complex parameter serialization is deliberately inconclusive.
                schema = _resolve(document, row.get("schema", row))
                complex_value = (schema is None or schema.get("type") in ("object", "array")
                                 or row.get("content") is not None or row.get("style") == "deepObject")
                result["parameters"].append((location, name, complex_value))
        else:
            result["unknown"] += 1
    result["unknown"] += len(set(path_names) - declared_path_names)
    if modern and "requestBody" in operation:
        body = _resolve(document, operation["requestBody"])
        if body is None or type(body.get("required", False)) is not bool or not isinstance(body.get("content"), dict):
            result["unknown"] += 1
        else:
            result["body"] = {"required": body.get("required", False), "content": body["content"]}
    elif body_rows or form_rows:
        consumes = operation.get("consumes", document.get("consumes", []))
        if (len(body_rows) > 1 or body_rows and form_rows or not isinstance(consumes, list)
                or any(not isinstance(media, str) for media in consumes)):
            result["unknown"] += 1
        else:
            if body_rows:
                body = body_rows[0]
                schema = body.get("schema", {})
                required = body.get("required", False)
            else:
                schema = {"type": "object", "required": [row["name"] for row in form_rows if row.get("required") is True]}
                required = bool(schema["required"])
            result["body"] = {"required": required,
                "content": {media.lower(): {"schema": schema} for media in consumes}}
    # Resolve only top-level body schema presence metadata, with bounded cycles.
    if result["body"] is not None:
        content = {}
        entries = result["body"]["content"]
        if len(entries) > 128:
            result["unknown"] += 1
            entries = {}
        for media, entry in entries.items():
            if not isinstance(media, str) or not isinstance(entry, dict):
                result["unknown"] += 1
                continue
            schema = _resolve(document, entry.get("schema", {}))
            fields = schema.get("required", []) if schema is not None else None
            valid = isinstance(fields, list) and len(fields) <= 1000 and all(isinstance(name, str) for name in fields)
            content[media.lower()] = {"fields": sorted(set(fields)) if valid else [],
                "unknown": not valid or bool(schema and any(key in schema for key in ("allOf", "anyOf", "oneOf", "if", "dependentRequired")))}
        result["body"]["content"] = content
    return result


def assess_requirements(requirements, url, *, headers=None, body=None,
                        headers_complete=False, body_complete=True):
    """Check presence in caller-supplied metadata; return fixed codes/counts only."""
    missing, unknown, checked, reasons = 0, requirements["unknown"], 0, set()
    if unknown:
        reasons.add("unsupported_requirement")
    if headers is not None and (not isinstance(headers, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items())):
        headers = None
    lowered = {key.lower(): value for key, value in (headers or {}).items()}
    try:
        query = {key for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True, max_num_fields=10000)}
    except ValueError:
        query = None
    cookie_header = lowered.get("cookie")
    cookies = {part.split("=", 1)[0].strip() for part in cookie_header.split(";") if "=" in part} if cookie_header is not None else None
    for location, name, complex_value in requirements["parameters"]:
        if complex_value:
            unknown += 1
            reasons.add("unsupported_requirement")
            continue
        if location == "path":
            present = True  # The scoped path matcher already required a nonempty segment.
        elif location == "query":
            present = name in query if query is not None else None
        elif location == "header":
            present = True if name in lowered else False if headers is not None and headers_complete else None
        else:
            # A cookie jar may add cookies absent from the caller's headers.
            present = True if cookies is not None and name in cookies else None
        if present is None:
            unknown += 1
            reasons.add("request_metadata_missing")
        else:
            checked += 1
            if not present:
                missing += 1
                reasons.add("required_parameter_missing")
    constraint = requirements["body"]
    if constraint is not None:
        has_body = body is not None and body != "" and body != b""
        if not body_complete:
            unknown += 1
            reasons.add("request_metadata_missing")
        elif not has_body:
            checked += 1
            if constraint["required"]:
                missing += 1
                reasons.add("required_body_missing")
        else:
            media = lowered.get("content-type", "").split(";", 1)[0].strip().lower()
            rule = constraint["content"].get(media)
            if not media or not constraint["content"]:
                unknown += 1
                reasons.add("request_metadata_missing" if not media else "unsupported_requirement")
            elif rule is None:
                if any("*" in key for key in constraint["content"]):
                    unknown += 1
                    reasons.add("unsupported_requirement")
                else:
                    checked += 1
                    missing += 1
                    reasons.add("media_type_mismatch")
            elif media != "application/json" and not media.endswith("+json") and media != "application/x-www-form-urlencoded":
                unknown += 1
                reasons.add("unsupported_requirement")
            else:
                if rule["unknown"]:
                    unknown += 1
                    reasons.add("unsupported_requirement")
                try:
                    if not isinstance(body, (str, bytes)) or len(body) > 2_000_000:
                        raise ValueError("Unsupported request body")
                    if media == "application/x-www-form-urlencoded":
                        text = body.decode("utf-8") if isinstance(body, bytes) else body
                        value = dict(parse_qsl(text, keep_blank_values=True, max_num_fields=10000))
                    else:
                        def unique(pairs):
                            value = {}
                            for key, item in pairs:
                                if key in value:
                                    raise ValueError("Ambiguous request JSON")
                                value[key] = item
                            return value
                        def invalid_constant(_):
                            raise ValueError("Invalid request JSON")
                        value = json.loads(body, object_pairs_hook=unique, parse_constant=invalid_constant)
                    checked += 1
                    for name in rule["fields"]:
                        checked += 1
                        if not isinstance(value, dict) or name not in value:
                            missing += 1
                            reasons.add("required_body_field_missing")
                except (ValueError, TypeError, RecursionError, UnicodeError):
                    unknown += 1
                    reasons.add("request_body_unreadable")
    status = "requirements_missing" if missing else "unknown" if unknown else "requirements_met"
    return {"status": status, "checked": checked, "missing": missing, "unknown": unknown, "reasons": sorted(reasons)}
