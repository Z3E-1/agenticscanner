"""Local evidence validation; source references never run tools or fixture code."""

import copy
import json
from pathlib import Path
import sys

import pytest

from scripts import generate_capability_inventory as inventory
from scripts.capability_evidence import load_evidence, reference_line


@pytest.fixture
def ledger(tmp_path):
    source = tmp_path / "test_fixture.py"
    source.write_text('raise RuntimeError("Evidence source must not execute")\nclass Tests:\n    def test_contract(self):\n        pass\n', encoding="utf-8")
    record = {
        "id": "sample-contract", "kind": "regression", "scope": "catalog_contract",
        "summary": "A source contract, not runtime evidence.",
        "capabilities": ["tool:example"],
        "references": [{"path": "test_fixture.py", "symbol": "Tests.test_contract"}],
    }
    return tmp_path, {"schema_version": 1, "records": [record]}


def read_ledger(root, document):
    path = root / "evidence.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return load_evidence(path, root, {"tool:example"})


def test_symbol_reference_resolves_without_executing_source(ledger):
    root, document = ledger
    assert read_ledger(root, document) == document["records"]
    assert reference_line(root, document["records"][0]["references"][0]) == 3


@pytest.mark.parametrize("field,value,match", [
    ("capabilities", ["tool:missing"], "unknown capability"),
    ("capabilities", ["tool:example", "tool:example"], "Duplicate"),
    ("capabilities", ["tool:*"], "unknown capability"),
    ("references", [], "references required"),
    ("scope", "end_to_end_verified", "kind/scope"),
    ("status", "passed", "Unknown evidence fields"),
])
def test_unsupported_or_overstated_claims_are_rejected(ledger, field, value, match):
    root, document = ledger
    document["records"][0][field] = value
    with pytest.raises(ValueError, match=match):
        read_ledger(root, document)


@pytest.mark.parametrize("reference", [
    {"path": "../outside.py"},
    {"path": "/outside.py"},
    {"path": "C:/outside.py"},
    {"path": "missing.py"},
    {"path": "test_fixture.py", "symbol": "Tests.removed_test"},
])
def test_broken_and_external_references_are_rejected(ledger, reference):
    root, document = ledger
    document["records"][0]["references"] = [reference]
    with pytest.raises(ValueError):
        read_ledger(root, document)


def test_duplicate_record_ids_are_rejected(ledger):
    root, document = ledger
    document["records"].append(copy.deepcopy(document["records"][0]))
    with pytest.raises(ValueError, match="duplicate evidence ID"):
        read_ledger(root, document)


def test_duplicate_json_fields_are_rejected(tmp_path):
    path = tmp_path / "evidence.json"
    path.write_text('{"schema_version": 1, "records": [], "records": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="Duplicate JSON field"):
        load_evidence(path, tmp_path, set())


@pytest.mark.parametrize("kind,scope,match", [
    ("lab", "fixture_report", "fixture and environment"),
    ("release", "release_notes", "requires version"),
])
def test_lab_and_release_references_require_context(ledger, kind, scope, match):
    root, document = ledger
    document["records"][0].update(kind=kind, scope=scope)
    with pytest.raises(ValueError, match=match):
        read_ledger(root, document)


def test_current_capabilities_have_explicit_scoped_evidence_fields():
    state = inventory.build_capability_status()
    for item in [*state["tools"], *state["templates"]]:
        assert set(item["evidence"]) == {"regression", "lab", "release"}
    by_id = {item["id"]: item for item in state["tools"]}
    assert by_id["tool:sqli_test"]["evidence"] == {"regression": ["safe-profile-acceptance"], "lab": [], "release": []}
    assert by_id["tool:sqli_test"]["policy_profile"] == "reviewed_http"
    assert "sqlmap-ordering" in by_id["tool:sqlmap_dump"]["evidence"]["regression"]
    assert "catalog-contract" in by_id["tool:login"]["evidence"]["regression"]


def test_json_freshness_check_and_no_rewrite_on_check(tmp_path, monkeypatch):
    markdown = tmp_path / "catalog.md"
    functions = tmp_path / "functions.md"
    machine = tmp_path / "status.json"
    monkeypatch.setattr(inventory, "ROOT", tmp_path)
    monkeypatch.setattr(inventory, "OUTPUT", markdown)
    monkeypatch.setattr(inventory, "FUNCTION_OUTPUT", functions)
    monkeypatch.setattr(inventory, "JSON_OUTPUT", machine)
    monkeypatch.setattr(inventory, "build_capability_status", lambda: {"schema_version": 1})
    monkeypatch.setattr(inventory, "render_catalog", lambda _status: "catalog\n")
    monkeypatch.setattr(inventory, "render_function_inventory", lambda: "functions\n")
    monkeypatch.setattr(sys, "argv", ["inventory"])
    assert inventory.main() == 0
    expected = machine.read_bytes()
    monkeypatch.setattr(sys, "argv", ["inventory", "--check"])
    assert inventory.main() == 0
    machine.write_text("{}\n", encoding="utf-8")
    assert inventory.main() == 1
    assert machine.read_bytes() != expected
    assert machine.read_text(encoding="utf-8") == "{}\n"


def test_invalid_evidence_exits_before_writing_outputs(tmp_path, monkeypatch):
    def broken():
        raise ValueError("Broken evidence link")

    monkeypatch.setattr(inventory, "build_capability_status", broken)
    monkeypatch.setattr(inventory, "OUTPUT", tmp_path / "unchanged.md")
    monkeypatch.setattr(sys, "argv", ["inventory"])
    with pytest.raises(SystemExit) as error:
        inventory.main()
    assert error.value.code == 2
    assert not (tmp_path / "unchanged.md").exists()
