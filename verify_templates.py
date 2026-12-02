#!/usr/bin/env python3
"""Static checks for exploit-template declarations.

This verifier parses and compiles source without importing or executing it. Passing
these checks proves only that expected identifiers and metadata are present, IDs
are unique, and the module and rendered templates are syntactically valid.
It does not prove a template is
safe, in scope, or works at runtime.
"""

from __future__ import annotations

import argparse
import ast
from collections import Counter
from pathlib import Path
import sys
import textwrap


REQUIRED_TEMPLATE_TYPES = {
    "sqli",
    "xss",
    "lfi",
    "ssrf",
    "ssti",
    "rce",
    "xxe",
    "nosql_injection",
    "idor",
    "jwt",
    "open_redirect",
    "crlf",
    "file_upload",
    "auth_bypass",
    "deserialization",
    "path_traversal",
}

DEFAULT_SOURCE = (
    Path(__file__).resolve().parent
    / "agenticscanner"
    / "scanners"
    / "exploit_generator.py"
)


def _check_template(value: ast.expr) -> str | None:
    """Render literal template text and compile it, without executing any source."""
    if (
        isinstance(value, ast.Call)
        and isinstance(value.func, ast.Attribute)
        and isinstance(value.func.value, ast.Name)
        and value.func.value.id == "textwrap"
        and value.func.attr == "dedent"
        and len(value.args) == 1
        and not value.keywords
    ):
        value = value.args[0]
        dedent = True
    else:
        dedent = False
    if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
        return "template must be literal text or textwrap.dedent(literal text)"
    template = textwrap.dedent(value.value) if dedent else value.value
    try:
        rendered = template.format(
            target_url="https://fixture.invalid/item?id=1", param="id",
            technique="union", method="GET", field="file",
        )
        compile(rendered, "<rendered template>", "exec")
    except (KeyError, IndexError, ValueError, SyntaxError) as exc:
        return f"template generation failed: {exc}"
    return None


def _template_dict(tree: ast.Module) -> ast.Dict | None:
    """Return the literal assigned to EXPLOIT_TEMPLATES without evaluating it."""
    assignments: list[ast.expr] = []
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "EXPLOIT_TEMPLATES"
            for target in node.targets
        ):
            assignments.append(node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if node.target.id == "EXPLOIT_TEMPLATES" and node.value is not None:
                assignments.append(node.value)

    if len(assignments) != 1 or not isinstance(assignments[0], ast.Dict):
        return None
    return assignments[0]


def _inspect_entries(template_dict: ast.Dict) -> tuple[list[tuple[str, int]], list[str]]:
    """Return (IDs with source lines, structural errors) without evaluating values."""
    identifiers: list[tuple[str, int]] = []
    errors: list[str] = []
    required_fields = {"description", "requirements", "template"}

    for key, value in zip(template_dict.keys, template_dict.values):
        if not isinstance(key, ast.Constant) or not isinstance(key.value, str):
            errors.append(f"line {getattr(key, 'lineno', '?')}: template ID must be a string literal")
            continue

        name = key.value
        identifiers.append((name, key.lineno))
        if not isinstance(value, ast.Dict):
            errors.append(f"{name} (line {key.lineno}): entry must be a literal dictionary")
            continue

        fields = {
            field.value
            for field in value.keys
            if isinstance(field, ast.Constant) and isinstance(field.value, str)
        }
        missing_fields = sorted(required_fields - fields)
        if missing_fields:
            errors.append(
                f"{name} (line {key.lineno}): missing metadata fields "
                + ", ".join(missing_fields)
            )
        for field, field_value in zip(value.keys, value.values):
            if isinstance(field, ast.Constant) and field.value == "template":
                error = _check_template(field_value)
                if error:
                    errors.append(f"{name} (line {key.lineno}): {error}")

    return identifiers, errors


def _duplicate_ids(identifiers: list[tuple[str, int]]) -> dict[str, list[int]]:
    """Return duplicate template IDs and their source lines."""
    locations: dict[str, list[int]] = {}
    for name, line in identifiers:
        locations.setdefault(name, []).append(line)
    return {
        name: lines
        for name, lines in sorted(locations.items())
        if len(lines) > 1
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "source",
        nargs="?",
        type=Path,
        default=DEFAULT_SOURCE,
        help="template module to inspect (default: project exploit_generator.py)",
    )
    args = parser.parse_args()
    source_path = args.source.resolve()

    try:
        source = source_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        print(f"ERROR: cannot read {source_path}: {exc}", file=sys.stderr)
        return 2

    try:
        tree = ast.parse(source, filename=str(source_path))
        compile(tree, str(source_path), "exec")
    except SyntaxError as exc:
        print(f"Syntax: FAILED — {exc}", file=sys.stderr)
        return 1

    template_dict = _template_dict(tree)
    if template_dict is None:
        print("EXPLOIT_TEMPLATES: missing or not a single literal dictionary", file=sys.stderr)
        return 1

    identifiers, entry_errors = _inspect_entries(template_dict)
    counts = Counter(name for name, _line in identifiers)
    duplicates = _duplicate_ids(identifiers)
    missing = sorted(REQUIRED_TEMPLATE_TYPES - set(counts))

    print(f"Source: {source_path}")
    print("Syntax: OK (parsed; source was not executed)")
    print(f"Declared template entries: {len(identifiers)}")
    print(f"Unique template IDs: {len(counts)}")
    print(f"Missing required IDs: {', '.join(missing) if missing else 'none'}")
    if duplicates:
        details = "; ".join(
            f"{name} at lines {', '.join(map(str, lines))}"
            for name, lines in duplicates.items()
        )
        print(f"Duplicate IDs: {details}")
    else:
        print("Duplicate IDs: none")
    if entry_errors:
        print("Malformed entries:")
        for error in entry_errors:
            print(f"  - {error}")
    else:
        print("Malformed entries: none")
    print("Template rendering/syntax: " + ("FAILED" if entry_errors else "OK"))
    print(
        "Static checks do not validate runtime behavior, scope enforcement, "
        "network effects, or safety."
    )

    return 1 if missing or duplicates or entry_errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
