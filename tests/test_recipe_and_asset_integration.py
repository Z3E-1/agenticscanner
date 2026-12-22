"""Unit tests for recipe-run CLI command and AssetGraph integration."""
from __future__ import annotations

import json
from unittest.mock import patch

from typer.testing import CliRunner

from agenticscanner.cli import app


def test_recipe_run_executes_static_dynamic_and_correlation(tmp_path):
    src_dir = tmp_path / "src" / "orders"
    src_dir.mkdir(parents=True)
    (src_dir / "search.py").write_text(
        'cur.execute(f"SELECT * FROM orders WHERE q={q}")\n',
        encoding="utf-8",
    )

    recipe_file = tmp_path / "scan.yml"
    recipe_file.write_text(
        f"""
version: "1.0"
name: unified-smoke
target: https://example.test
static_path: "{str(tmp_path / 'src').replace(chr(92), '/')}"
stages:
  - static
  - active
  - report
limits:
  max_pages: 5
""",
        encoding="utf-8",
    )
    out_file = tmp_path / "unified.json"

    fake_dyn = {
        "seed": "https://example.test",
        "pages": 1,
        "findings": [
            {"category": "sqli", "severity": "high", "url": "https://example.test/api/orders/search?q=1", "param": "q", "confidence": 0.85}
        ],
        "coverage_ledger": {"summary": {"total_cells": 1}, "cells": []},
        "asset_graph": {"summary": {"total_assets": 2}, "nodes": []},
    }

    runner = CliRunner()
    with patch("agenticscanner.scanners.web_audit.run_web_audit_sync", return_value=fake_dyn):
        res = runner.invoke(
            app,
            ["recipe-run", str(recipe_file), "--output", str(out_file), "--fail-on-severity", "high"],
        )

    assert res.exit_code == 1
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert data["recipe"]["name"] == "unified-smoke"
    assert data["static"]["summary"]["total"] == 1
    assert len(data["correlations"]) == 1
    assert data["coverage_ledger"]["summary"]["total_cells"] == 1
    assert data["asset_graph"]["summary"]["total_assets"] == 2
