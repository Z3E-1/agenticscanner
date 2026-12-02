#!/usr/bin/env python3
"""Generate an evidence-oriented capability catalog from Python source (AST only).

This script never imports project modules or executes tools/templates. It reports
source declarations separately from engine/schema wiring and test evidence.
"""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import re

if __package__:
    from .capability_evidence import evidence_ids, load_evidence, reference_line
else:
    from capability_evidence import evidence_ids, load_evidence, reference_line


ROOT = Path(__file__).resolve().parents[1]
EXECUTOR = ROOT / "agenticscanner" / "agents" / "_tool_executor.py"
TOOL_CATALOG = ROOT / "agenticscanner" / "agents" / "_agp_common.py"
TEMPLATES = ROOT / "agenticscanner" / "scanners" / "exploit_generator.py"
GENERATOR = ROOT / "agenticscanner" / "scanners" / "exploit_generator.py"
OUTPUT = ROOT / "docs" / "CAPABILITY_STATUS.md"
FUNCTION_OUTPUT = ROOT / "docs" / "FONKSIYON_ENVANTERI.md"
EVIDENCE = ROOT / "docs" / "capability_evidence.json"
JSON_OUTPUT = ROOT / "docs" / "capability_status.json"


def _read_tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _string_assignment(tree: ast.Module, name: str) -> str:
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name for target in node.targets
        ):
            value = ast.literal_eval(node.value)
            if isinstance(value, str):
                return value
    raise ValueError(f"Could not find literal string assignment {name}")


def _tuple_names(tree: ast.Module, function_name: str) -> set[str]:
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == function_name:
            names: set[str] = set()
            for child in node.body:
                if not isinstance(child, ast.Assign) or not any(
                    isinstance(target, ast.Name) and target.id == "tools"
                    for target in child.targets
                ):
                    continue
                if not isinstance(child.value, ast.List):
                    raise ValueError("Function-call tools must be a literal list")
                for entry in child.value.elts:
                    if not isinstance(entry, ast.Tuple) or len(entry.elts) != 3:
                        raise ValueError("Expected (name, description, properties) tool entry")
                    first = entry.elts[0]
                    if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
                        raise ValueError("Function-call tool names must be literal strings")
                    if first.value in names:
                        raise ValueError(f"Duplicate function-call tool: {first.value}")
                    names.add(first.value)
                return names
    raise ValueError(f"Could not find function {function_name}")


def _template_names(tree: ast.Module) -> list[str]:
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "EXPLOIT_TEMPLATES"
            for target in node.targets
        ):
            mapping = node.value
            if not isinstance(mapping, ast.Dict):
                raise ValueError("EXPLOIT_TEMPLATES must be a literal dictionary")
            names = [key.value for key in mapping.keys if isinstance(key, ast.Constant) and isinstance(key.value, str)]
            if len(names) != len(set(names)):
                raise ValueError("EXPLOIT_TEMPLATES contains duplicate IDs")
            return sorted(names)
    raise ValueError("EXPLOIT_TEMPLATES not found")


def _policy_profiles() -> dict[str, str]:
    categories = {"HTTP_TOOLS": "reviewed_http", "WRAPPER_TOOLS": "reviewed_wrapper",
                  "LOCAL_TOOLS": "local", "BROWSER_TOOLS": "blocked_isolated_browser",
                  "EXTERNAL_TOOLS": "blocked_external_runner"}
    profiles = {}
    for node in _read_tree(ROOT / "agenticscanner/infra/policy_profiles.py").body:
        if not isinstance(node, ast.Assign) or not any(isinstance(t, ast.Name) and t.id in categories for t in node.targets):
            continue
        category = next(t.id for t in node.targets if isinstance(t, ast.Name) and t.id in categories)
        if not isinstance(node.value, ast.Call) or not isinstance(node.value.func, ast.Name) or node.value.func.id != "frozenset":
            raise ValueError("Policy profiles must be literal frozensets")
        for name in ast.literal_eval(node.value.args[0]):
            if name in profiles:
                raise ValueError("Duplicate policy transport profile")
            profiles[name] = categories[category]
    return profiles


def build_capability_status() -> dict:
    executor_tree = _read_tree(EXECUTOR)
    catalog_tree = _read_tree(TOOL_CATALOG)
    template_tree = _read_tree(TEMPLATES)
    generator_tree = _read_tree(GENERATOR)
    executor_names = {
        node.name.removeprefix("_tool_")
        for node in ast.walk(executor_tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        and node.name.startswith("_tool_")
    }
    available_text = _string_assignment(catalog_tree, "AVAILABLE_TOOLS")
    available_names = set(re.findall(r"\b([a-zA-Z_]\w*)\s*\{", available_text))
    fc_names = _tuple_names(catalog_tree, "_build_fc_tool_schemas")
    template_names = _template_names(template_tree)
    generator_dispatch = any(
        isinstance(node, ast.FunctionDef) and node.name == "_generate_from_template"
        for node in ast.walk(generator_tree)
    )
    tools = sorted(executor_names | available_names | fc_names)
    profiles = _policy_profiles()
    if set(profiles) != executor_names:
        raise ValueError("Every executor handler needs an explicit policy profile")
    identifiers = {f"tool:{name}" for name in tools} | {f"template:{name}" for name in template_names}
    records = load_evidence(EVIDENCE, ROOT, identifiers)

    def evidence_for(identifier: str) -> dict:
        return {kind: evidence_ids(records, identifier, kind) for kind in ("regression", "lab", "release")}

    return {
        "schema_version": 1,
        "evidence_semantics": "Source references only; no test-run, lab-success or release-support attestation is inferred.",
        "tools": [{
            "id": f"tool:{name}", "name": name,
            "executor_handler": name in executor_names,
            "prompt_catalog": name in available_names,
            "function_call_schema": name in fc_names,
            "policy_profile": profiles.get(name, "engine_dispatch"),
            "evidence": evidence_for(f"tool:{name}"),
        } for name in tools],
        "templates": [{
            "id": f"template:{name}", "name": name, "declared": True,
            "generator_dispatch": generator_dispatch,
            "evidence": evidence_for(f"template:{name}"),
        } for name in template_names],
        "evidence_records": records,
    }


def render_catalog(status: dict | None = None) -> str:
    status = build_capability_status() if status is None else status

    def links(item: dict, kind: str) -> str:
        identifiers = item["evidence"][kind]
        return ", ".join(f"[{identifier}](#{identifier})" for identifier in identifiers) if identifiers else "Not recorded"

    lines = [
        "# Capability status and evidence",
        "",
        "> Generated from source declarations. This is a code inventory, not a product certification.",
        "> The generator parses source with `ast`; it does not import modules, execute templates, scan targets, or contact systems.",
        "",
        "## How to read this catalog",
        "",
        "`Declared` means source contains a handler/template. `Prompt catalog` and `Function-call schema` indicate catalog wiring. Evidence links identify source records with an explicit scope. They do not attest that tests passed, a lab succeeded, or a version supports the capability. Empty records mean unknown, not passed or failed. The editable evidence ledger is [capability_evidence.json](capability_evidence.json); [capability_status.json](capability_status.json) is generated for consumers.",
        "",
        "## AI tools",
        "",
        "| Tool | Executor handler | Prompt catalog | Function-call schema | Policy profile | Exposure | Regression sources | Lab sources | Release sources |",
        "|---|---:|---:|---:|---|---|---|---|---|",
    ]
    for item in status["tools"]:
        name = item["name"]
        lines.append(
            f"| `{name}` | {'Yes' if item['executor_handler'] else 'No'} | "
            f"{'Yes' if item['prompt_catalog'] else 'No'} | {'Yes' if item['function_call_schema'] else 'No'} | "
            f"{item['policy_profile']} | "
            f"{'Advertised' if item['prompt_catalog'] or item['function_call_schema'] else 'Executor only; not advertised'} | "
            f"{links(item, 'regression')} | {links(item, 'lab')} | {links(item, 'release')} |"
        )
    lines.extend([
        "",
        f"Source counts: {sum(item['executor_handler'] for item in status['tools'])} executor handlers, {sum(item['prompt_catalog'] for item in status['tools'])} prompt-catalog entries, {sum(item['function_call_schema'] for item in status['tools'])} function-call schemas.",
        "",
        "Executor-only entries are not automatically exposed by this inventory. Their absence from the AI catalogs does not establish why they were omitted or whether they are ready for public use. `multi_tool` is routed by the engine rather than a `_tool_*` executor handler.",
        "",
        "## Exploit template classes",
        "",
        "| Class | Declared | Generator dispatch | Regression sources | Lab sources | Release sources |",
        "|---|---:|---:|---:|---:|---:|",
    ])
    for item in status["templates"]:
        name = item["name"]
        lines.append(
            f"| `{name}` | Yes | {'Yes' if item['generator_dispatch'] else 'No'} | "
            f"{links(item, 'regression')} | {links(item, 'lab')} | {links(item, 'release')} |"
        )
    lines.extend(["", f"Source count: {len(status['templates'])} unique template classes.", "", "## Evidence records", ""])
    for record in status["evidence_records"]:
        lines.extend([f"### {record['id']}", "", f"Kind: `{record['kind']}`. Scope: `{record['scope']}`. Source references only.", "", record["summary"], ""])
        for reference in record["references"]:
            line = reference_line(ROOT, reference)
            label = reference["path"] + ("::" + reference["symbol"] if reference.get("symbol") else "")
            lines.append(f"- [{label}](../{reference['path']}#L{line})")
        lines.append("")
    lines.extend([
        "",
        "## Evidence limits and next work",
        "",
        "This inventory proves declarations and static wiring only. A handler or schema may still be unavailable at runtime, fail because of missing remote dependencies, or behave incorrectly. No individual tool runtime/lab result is inferred from its presence in source. Template syntax evidence does not establish safe scope behavior, detection accuracy, or exploitability.",
        "",
        "Roadmap: `BASE-1` still requires per-tool and per-class runtime/lab and release evidence. SAFE-1 guarded execution profiles are shown above; blocked profiles need separate runner integration and EVAL-1 laboratory evidence before release support can be claimed.",
        "",
    ])
    return "\n".join(lines)


def render_function_inventory() -> str:
    files = sorted((ROOT / "agenticscanner").rglob("*.py"))
    inventory: list[tuple[str, ast.Module]] = [(path.relative_to(ROOT / "agenticscanner").as_posix(), _read_tree(path)) for path in files]
    class_count = sum(
        isinstance(node, ast.ClassDef)
        for _name, tree in inventory
        for node in tree.body
    )
    function_count = sum(
        isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        for _name, tree in inventory
        for node in tree.body
    ) + sum(
        isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
        for _name, tree in inventory
        for cls in tree.body if isinstance(cls, ast.ClassDef)
        for member in cls.body
    )
    lines = [
        "# AgenticScanner — Tam Fonksiyon/Sınıf Envanteri",
        "> Otomatik üretilir · AST statik taraması; kaynak kod çalıştırılmadı.",
        "> Yetenek ve çalışma kanıtı durumları için [Capability Status](CAPABILITY_STATUS.md) kaynağını kullanın.",
        "",
        "Canlı paket içindeki modül fonksiyonları ve sınıf metotları dosya bazında listelenir.",
        f"**TOPLAM (canlı paket): {len(files)} dosya · {class_count} sınıf · {function_count} üst seviye fonksiyon/metot**",
        "",
    ]
    for name, tree in inventory:
        classes = [node for node in tree.body if isinstance(node, ast.ClassDef)]
        functions = [node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
        module_function_count = len(functions) + sum(
            isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef))
            for cls in classes for member in cls.body
        )
        lines.append(f"## `{name}` · {len(classes)} sınıf, {module_function_count} fonksiyon")
        for node in sorted([*classes, *functions], key=lambda item: item.lineno):
            if isinstance(node, ast.ClassDef):
                lines.append(f"- **class `{node.name}`** (L{node.lineno})")
                for member in node.body:
                    if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        prefix = "async " if isinstance(member, ast.AsyncFunctionDef) else ""
                        lines.append(f"  - `{prefix}{member.name}(…)` (L{member.lineno})")
            else:
                prefix = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
                lines.append(f"- `{prefix}{node.name}(…)` (L{node.lineno})")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the generated catalog is stale")
    args = parser.parse_args()
    try:
        status = build_capability_status()
        expected = render_catalog(status)
        expected_functions = render_function_inventory()
        expected_json = json.dumps(status, indent=2, ensure_ascii=False) + "\n"
    except (OSError, UnicodeError, ValueError, SyntaxError) as exc:
        parser.exit(2, f"Capability inventory error: {exc}\n")
    if args.check:
        stale = [
            path.relative_to(ROOT).as_posix()
            for path, content in ((OUTPUT, expected), (FUNCTION_OUTPUT, expected_functions), (JSON_OUTPUT, expected_json))
            if not path.exists() or path.read_text(encoding="utf-8") != content
        ]
        if stale:
            print("Stale generated docs: " + ", ".join(stale))
            return 1
        print("Generated Markdown and JSON catalogs are current; evidence references resolve.")
        return 0
    OUTPUT.write_text(expected, encoding="utf-8", newline="\n")
    FUNCTION_OUTPUT.write_text(expected_functions, encoding="utf-8", newline="\n")
    JSON_OUTPUT.write_text(expected_json, encoding="utf-8", newline="\n")
    print("Generated Markdown and JSON capability catalogs and function inventory.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
