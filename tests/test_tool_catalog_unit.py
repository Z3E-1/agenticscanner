"""Offline catalog contracts; no app imports, SSH initialization, or tool calls."""

import ast
from pathlib import Path
import re

import pytest

from scripts.generate_capability_inventory import _tuple_names


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def catalog():
    source = ROOT / "agenticscanner/agents/_agp_common.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    names = {"AVAILABLE_TOOLS", "FC_TOOL_SCHEMAS", "ENGINE_TOOL_NAMES"}
    selected = [
        node for node in tree.body
        if (
            isinstance(node, ast.FunctionDef) and node.name == "_build_fc_tool_schemas"
        ) or (
            isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id in names for target in node.targets)
        )
    ]
    isolated = ast.Module(body=selected, type_ignores=[])
    namespace = {"re": re}
    exec(compile(isolated, str(source), "exec"), namespace)
    return namespace


def test_prompt_tools_have_native_schemas_and_executable_handlers(catalog):
    schemas = catalog["FC_TOOL_SCHEMAS"]
    native = [schema["function"]["name"] for schema in schemas]
    assert len(native) == len(set(native)), "Duplicate names are ambiguous to function-call providers"
    advertised = set(re.findall(r"\b([a-zA-Z_]\w*)\s*\{", catalog["AVAILABLE_TOOLS"]))
    assert advertised <= set(native), f"Missing native schemas: {advertised - set(native)}"
    executor = ast.parse((ROOT / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"))
    cls = next(node for node in executor.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    handlers = {node.name.removeprefix("_tool_") for node in cls.body if isinstance(node, ast.FunctionDef) and node.name.startswith("_tool_")}
    assert set(native) <= handlers | {"multi_tool"}
    assert catalog["ENGINE_TOOL_NAMES"] == set(native)


@pytest.mark.parametrize("name,required", [
    ("login", {"url", "username", "password", "verify_url", "success_marker"}),
    ("api_spec", {"url"}),
    ("grpc_test", {"target"}),
    ("http2_check", {"url"}),
])
def test_restored_schemas_require_handler_inputs(catalog, name, required):
    schema = next(entry["function"]["parameters"] for entry in catalog["FC_TOOL_SCHEMAS"] if entry["function"]["name"] == name)
    assert set(schema["required"]) == required
    assert required <= schema["properties"].keys()
    if name == "login":
        assert {"user_field", "pass_field", "extra_data"} <= schema["properties"].keys()
    if name == "grpc_test":
        assert schema["properties"]["port"]["type"] == "integer"
        assert schema["properties"]["port"]["default"] == 50051


def test_executor_only_handlers_are_not_silently_advertised(catalog):
    excluded = {"sqli_test", "nosqli_test", "cmdi_test", "stored_xss_test", "access_control_test", "crawl_and_extract_params"}
    assert excluded.isdisjoint(catalog["ENGINE_TOOL_NAMES"])
    assert "invented_tool" not in catalog["ENGINE_TOOL_NAMES"]


def test_engine_name_gate_uses_advertised_catalog():
    tree = ast.parse((ROOT / "agenticscanner/agents/_engine.py").read_text(encoding="utf-8"))
    gates = [node for node in ast.walk(tree) if isinstance(node, ast.Assign) and any(isinstance(target, ast.Name) and target.id == "known_tools" for target in node.targets)]
    assert len(gates) == 1
    assert isinstance(gates[0].value, ast.Name)
    assert gates[0].value.id == "ENGINE_TOOL_NAMES"


def test_inventory_does_not_count_unrelated_tuples_as_tools():
    tree = ast.parse('''
def _build_fc_tool_schemas():
    tools = [("real_tool", "description", {})]
    unrelated = ("target", "url", "command", "query")
    return tools
''')
    assert _tuple_names(tree, "_build_fc_tool_schemas") == {"real_tool"}


def test_inventory_rejects_duplicate_native_schema_names():
    tree = ast.parse('''
def _build_fc_tool_schemas():
    tools = [("duplicate", "one", {}), ("duplicate", "two", {})]
    return tools
''')
    with pytest.raises(ValueError, match="Duplicate function-call tool"):
        _tuple_names(tree, "_build_fc_tool_schemas")


def test_inventory_schema_count_matches_real_builder(catalog):
    tree = ast.parse((ROOT / "agenticscanner/agents/_agp_common.py").read_text(encoding="utf-8"))
    assert _tuple_names(tree, "_build_fc_tool_schemas") == {
        entry["function"]["name"] for entry in catalog["FC_TOOL_SCHEMAS"]
    }


def test_all_schemas_use_declared_required_fields(catalog):
    for entry in catalog["FC_TOOL_SCHEMAS"]:
        parameters = entry["function"]["parameters"]
        assert set(parameters["required"]) <= parameters["properties"].keys()
