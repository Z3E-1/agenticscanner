"""Offline regressions: render and compile code; never execute generated probes."""

import ast
import asyncio

import pytest

from add_templates import deduplicate_templates, main
from agenticscanner.scanners.exploit_generator import EXPLOIT_TEMPLATES, ExploitGenerator


def test_duplicate_repair_preserves_canonical_entry_and_class():
    source = '''# Türkçe başlık
EXPLOIT_TEMPLATES = {"alpha": {"template": "ilk"}, "alpha": {"template": "son"}}

class ExploitGenerator:
    def generate(self):
        return "preserved"
'''
    result, removed = deduplicate_templates(source)
    assert removed == ["alpha"]
    assert '"ilk"' in result
    assert '"son"' not in result
    assert result[result.index("class ExploitGenerator:"):] == source[source.index("class ExploitGenerator:"):]
    assert deduplicate_templates(result) == (result, [])
    ast.parse(result)


def test_repair_cli_checks_by_default_and_write_is_repeatable(tmp_path):
    path = tmp_path / "templates.py"
    source = 'raise RuntimeError("do not execute")\r\nEXPLOIT_TEMPLATES = {"a": {}, "a": {}}\r\n'
    path.write_bytes(source.encode())
    assert main([str(path)]) == 1
    assert path.read_bytes() == source.encode()
    assert main([str(path), "--write"]) == 0
    repaired = path.read_bytes()
    assert b"\r\n" in repaired
    assert main([str(path), "--write"]) == 0
    assert path.read_bytes() == repaired


def test_repair_rejects_nonliteral_mapping_without_writing(tmp_path):
    path = tmp_path / "invalid.py"
    source = 'EXPLOIT_TEMPLATES = dict(a={})\n'
    path.write_text(source, encoding="utf-8")
    assert main([str(path), "--write"]) == 2
    assert path.read_text(encoding="utf-8") == source


@pytest.mark.parametrize("kind", sorted(EXPLOIT_TEMPLATES))
@pytest.mark.parametrize("special", [False, True], ids=["defaults", "escaped-input"])
def test_every_template_generates_valid_python(kind, special):
    target = 'https://fixture.invalid/item?q="quoted"\n雪\\path' if special else "https://fixture.invalid/item?id=1"
    context = {"param": 'p"\n\\雪', "field": 'f"\n\\雪', "technique": 't"\n\\雪', "method": "post"} if special else {}
    code = asyncio.run(ExploitGenerator().generate(kind, target, context))
    tree = ast.parse(code.code)
    constants = {
        node.targets[0].id: ast.literal_eval(node.value)
        for node in tree.body
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id in {"TARGET_URL", "PARAM", "FIELD", "TECHNIQUE", "METHOD"}
    }
    assert constants["TARGET_URL"] == target
    for name, key, default in [("PARAM", "param", "id"), ("FIELD", "field", "file"), ("TECHNIQUE", "technique", "union")]:
        if name in constants:
            assert constants[name] == context.get(key, default)
    if "METHOD" in constants:
        assert constants["METHOD"] == ("POST" if special else "GET")
    assert "syntax errors" not in " ".join(code.safety_violations)


@pytest.mark.parametrize("source", [
    'EXPLOIT_TEMPLATES = {"a": {}, "a": {}}',
    'EXPLOIT_TEMPLATES = {"a": {}, "a": {}, "a": {}}',
    'EXPLOIT_TEMPLATES = {"雪": {"text": "é"}, "雪": {}}',
])
def test_repair_handles_last_entry_and_utf8_columns(source):
    result, removed = deduplicate_templates(source)
    assert removed
    assert deduplicate_templates(result) == (result, [])
    ast.parse(result)
