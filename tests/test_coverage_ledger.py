"""Unit tests for unified CoverageLedger, Source-to-Live correlator, and YAML scan recipes."""
from __future__ import annotations

import pytest

from agenticscanner.infra.coverage_ledger import (
    CoverageLedger,
    correlate_static_and_dynamic,
    load_scan_recipe,
)


def test_coverage_ledger_states_and_no_finding_downgrade():
    ledger = CoverageLedger()
    ledger.record("/login", "POST", "username", "sqli", "finding", evidence_ref="ev-1")
    # Should not downgrade a confirmed finding
    ledger.record("/login", "POST", "username", "sqli", "no_finding")
    ledger.record("/search", "GET", "q", "xss", "planned")
    ledger.record("/static/app.js", "GET", "", "sqli", "inapplicable", reason="static_asset")

    summary = ledger.summary()
    assert summary["total_cells"] == 3
    assert summary["by_state"]["finding"] == 1
    assert summary["by_state"]["planned"] == 1
    assert summary["by_state"]["inapplicable"] == 1
    assert len(ledger.open_cells()) == 1
    assert ledger.open_cells()[0].endpoint == "/search"


def test_coverage_ledger_ingests_web_audit_coverage():
    cov = {
        "active": {
            "points": [
                {"operation_id": "op1", "method": "GET", "param": "id", "status": "findings"},
                {"operation_id": "op2", "method": "GET", "param": "q", "status": "completed_calls"},
                {"operation_id": "op3", "method": "POST", "param": "f", "status": "blocked", "reason": "baseline_http_403"},
                {"operation_id": "op4", "method": "GET", "param": "c", "status": "skipped", "reason": "static_asset"},
            ]
        },
        "stages": [
            {"stage": "graphql", "status": "completed", "findings": 0},
            {"stage": "http_smuggling", "status": "error", "reason": "timeout"},
        ],
    }
    ledger = CoverageLedger()
    imported = ledger.ingest_web_audit_coverage(cov)
    assert imported == 6
    summary = ledger.summary()
    assert summary["by_state"]["finding"] == 1
    assert summary["by_state"]["no_finding"] == 2
    assert summary["by_state"]["not_attempted"] == 1
    assert summary["by_state"]["inapplicable"] == 1
    assert summary["by_state"]["error"] == 1


def test_correlate_static_and_dynamic():
    static_res = {
        "findings": [
            {
                "rule_id": "PY-SQL-FSTRING",
                "category": "sqli",
                "file_path": "src/orders/search.py",
                "line": 42,
                "confidence": 0.84,
            },
            {
                "rule_id": "PY-WEAK-HASH",
                "category": "crypto",
                "file_path": "src/utils/hash.py",
                "line": 10,
                "confidence": 0.7,
            },
        ]
    }
    dyn = [
        {"category": "sqli", "url": "https://example.test/api/orders/search?q=1", "param": "q", "confidence": 0.8},
    ]
    corr = correlate_static_and_dynamic(static_res, dyn)
    assert len(corr) == 1
    assert corr[0]["static_rule_id"] == "PY-SQL-FSTRING"
    assert "orders" in corr[0]["matched_tokens"]
    assert corr[0]["combined_confidence"] == 0.99


def test_load_scan_recipe_yaml_and_validation(tmp_path):
    recipe_file = tmp_path / "scan.yml"
    recipe_file.write_text(
        "version: '1.0'\nname: prod-smoke\ntarget: https://example.test\nstages:\n  - discover\n  - active\n  - report\nlimits:\n  max_pages: 20\n",
        encoding="utf-8",
    )
    recipe = load_scan_recipe(recipe_file)
    assert recipe["name"] == "prod-smoke"
    assert recipe["stages"] == ["discover", "active", "report"]
    assert recipe["limits"]["max_pages"] == 20

    with pytest.raises(ValueError):
        load_scan_recipe("target: https://example.test\n")
