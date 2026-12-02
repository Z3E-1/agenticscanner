"""Validate repository evidence references without importing or running them."""

from __future__ import annotations

import ast
import json
from pathlib import Path, PurePosixPath
import re


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"Duplicate JSON field: {name}")
        result[name] = value
    return result


def reference_line(root: Path, reference: dict) -> int:
    """Resolve a local file and optional AST symbol; never execute the file."""
    path = reference.get("path", "")
    if not isinstance(path, str) or not path or "\\" in path or ":" in path:
        raise ValueError("Evidence paths must be repository-relative POSIX paths")
    relative = PurePosixPath(path)
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError(f"Evidence path escapes repository: {path}")
    resolved = (root / path).resolve()
    if not resolved.is_relative_to(root.resolve()) or not resolved.is_file():
        raise ValueError(f"Missing or external evidence file: {path}")
    symbol = reference.get("symbol")
    if symbol is None:
        return 1
    if not isinstance(symbol, str) or not symbol or resolved.suffix != ".py":
        raise ValueError("Symbol references require a Python file and nonempty symbol")
    nodes = ast.parse(resolved.read_text(encoding="utf-8")).body
    line = 1
    for part in symbol.split("."):
        matches = [node for node in nodes if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == part]
        if len(matches) != 1:
            raise ValueError(f"Missing or ambiguous evidence symbol: {path}::{symbol}")
        line = matches[0].lineno
        nodes = matches[0].body
    return line


def load_evidence(path: Path, root: Path, capabilities: set[str]) -> list[dict]:
    """Require explicit capability IDs, coverage scope, and resolvable references.

    These are evidence-source declarations, not test-run attestations. Successful
    runtime/lab execution and released support cannot be inferred from this ledger.
    """
    document = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
    if not isinstance(document, dict) or type(document.get("schema_version")) is not int or document["schema_version"] != 1:
        raise ValueError("Unsupported capability evidence schema")
    records = document.get("records")
    if not isinstance(records, list):
        raise ValueError("Evidence records must be a list")
    seen = set()
    for record in records:
        if not isinstance(record, dict):
            raise ValueError("Evidence record must be an object")
        allowed = {"id", "kind", "scope", "summary", "capabilities", "references", "fixture", "environment", "version"}
        if set(record) - allowed:
            raise ValueError("Unknown evidence fields; test outcomes must not be inferred from source references")
        identifier = record.get("id")
        if not isinstance(identifier, str) or not re.fullmatch(r"[a-z][a-z0-9-]*", identifier) or identifier in seen:
            raise ValueError(f"Invalid or duplicate evidence ID: {identifier}")
        seen.add(identifier)
        kind = record.get("kind")
        scopes = {
            "regression": {"catalog_contract", "template_syntax", "handler_logic", "policy_admission"},
            "lab": {"fixture_report"},
            "release": {"release_notes"},
        }
        if not isinstance(kind, str) or kind not in scopes or not isinstance(record.get("scope"), str) or record["scope"] not in scopes[kind]:
            raise ValueError(f"Invalid evidence kind/scope: {identifier}")
        if not isinstance(record.get("summary"), str) or not record["summary"].strip():
            raise ValueError(f"Missing evidence summary: {identifier}")
        selected = record.get("capabilities")
        if not isinstance(selected, list) or not selected or any(not isinstance(item, str) for item in selected):
            raise ValueError(f"Explicit capability IDs required: {identifier}")
        if len(selected) != len(set(selected)) or not set(selected) <= capabilities:
            raise ValueError(f"Duplicate or unknown capability ID: {identifier}")
        references = record.get("references")
        if not isinstance(references, list) or not references:
            raise ValueError(f"Evidence references required: {identifier}")
        for reference in references:
            if not isinstance(reference, dict):
                raise ValueError(f"Invalid reference: {identifier}")
            reference_line(root, reference)
        if kind == "lab" and any(not isinstance(record.get(field), str) or not record[field].strip() for field in ("fixture", "environment")):
            raise ValueError(f"Lab evidence requires fixture and environment: {identifier}")
        if kind == "release" and (not isinstance(record.get("version"), str) or not record["version"].strip()):
            raise ValueError(f"Release evidence requires version: {identifier}")
    return records


def evidence_ids(records: list[dict], capability: str, kind: str) -> list[str]:
    return sorted(record["id"] for record in records if record["kind"] == kind and capability in record["capabilities"])
