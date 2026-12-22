"""Unit tests for Paket C (API specs, gRPC proto parser, GraphQL coverage)
and Paket D (lockfile SCA, JS/PHP comment stripping, source-to-live seed routes).
"""
from __future__ import annotations

import json
from unittest.mock import patch

from typer.testing import CliRunner

from agenticscanner.cli import app
from agenticscanner.infra.api_spec_loader import (
    graphql_findings_to_coverage_cells,
    parse_proto_services,
)
from agenticscanner.scanners.static_analyzer import (
    StaticAnalyzer,
    extract_static_seed_routes,
    scan_static_path,
)


def test_c2_parse_proto_services_ignores_comments():
    proto = """
    syntax = "proto3";
    // service Ignored { rpc Fake(A) returns (B); }
    service UserService {
      rpc GetUser(GetUserRequest) returns (User);
      /* rpc Old(A) returns (B); */
      rpc WatchUsers(Empty) returns (stream User);
    }
    """
    services = parse_proto_services(proto)
    assert len(services) == 1
    assert services[0]["service"] == "UserService"
    methods = services[0]["methods"]
    assert len(methods) == 2
    assert methods[0]["full_method"] == "/UserService/GetUser"
    assert methods[1]["server_streaming"] is True


def test_c3_graphql_findings_to_coverage_cells():
    cells = graphql_findings_to_coverage_cells(
        "https://api.example.test/graphql",
        [{"category": "graphql_introspection"}, {"category": "graphql_query_batching"}],
    )
    by_det = {c["detector"]: c["state"] for c in cells}
    assert by_det["graphql_introspection"] == "finding"
    assert by_det["graphql_query_batching"] == "finding"
    assert by_det["graphql_alias_overloading"] == "no_finding"
    assert by_det["graphql_depth_limit"] == "no_finding"


def test_c1_and_d3_recipe_run_loads_api_spec_and_static_seeds(tmp_path):
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "checkout.py").write_text(
        'cur.execute(f"SELECT * FROM orders WHERE id={oid}")\n',
        encoding="utf-8",
    )
    spec_file = tmp_path / "openapi.yml"
    spec_file.write_text(
        """
openapi: "3.0.3"
paths:
  /payments:
    post:
      operationId: createPayment
""",
        encoding="utf-8",
    )
    recipe_file = tmp_path / "recipe.yml"
    recipe_file.write_text(
        f"""
version: "1.0"
name: cd-smoke
target: https://api.example.test
static_path: "{str(src_dir).replace(chr(92), '/')}"
api_spec: "{str(spec_file).replace(chr(92), '/')}"
stages:
  - static
  - active
""",
        encoding="utf-8",
    )
    out_file = tmp_path / "out.json"
    fake_dyn = {"seed": "https://api.example.test", "findings": [], "coverage_ledger": {}, "asset_graph": {}}
    runner = CliRunner()
    with patch("agenticscanner.scanners.web_audit.run_web_audit_sync", return_value=fake_dyn):
        res = runner.invoke(app, ["recipe-run", str(recipe_file), "--output", str(out_file)])
    assert res.exit_code == 0
    data = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(data["api_operations"]) == 1
    assert data["api_operations"][0]["operation_id"] == "createPayment"
    assert "/checkout" in data["static_seed_routes"]


def test_d1_lockfile_and_manifest_sca(tmp_path):
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/lodash": {"version": "4.17.15"}}}),
        encoding="utf-8",
    )
    (tmp_path / "poetry.lock").write_text(
        '[[package]]\nname = "pyyaml"\nversion = "5.3.1"\n',
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text(
        "module example.test/app\nreplace example.test/foo => http://insecure.test/foo v1.0.0\n",
        encoding="utf-8",
    )
    (tmp_path / "composer.json").write_text(
        json.dumps({"require": {"vendor/pkg": "dev-master"}}),
        encoding="utf-8",
    )

    result = scan_static_path(tmp_path)
    ids = [f["rule_id"] for f in result["findings"]]
    assert ids.count("SCA-KNOWN-VULN") == 2
    assert "SCA-GO-INSECURE-REPLACE" in ids
    assert "SCA-PHP-FLOATING-DEP" in ids


def test_d2_js_and_php_comment_stripping_eliminates_fp():
    js_code = """
    // eval(userInput);
    /* el.innerHTML = untrusted; */
    console.log("safe");
    """
    assert StaticAnalyzer().scan_text(js_code, "safe.js") == []

    php_code = """<?php
    // system($_GET['cmd']);
    /* unserialize($_POST['x']); */
    echo "safe";
    """
    assert StaticAnalyzer().scan_text(php_code, "safe.php") == []

    routes = extract_static_seed_routes({"findings": [{"file_path": "routes/billing.py"}]})
    assert routes == ["/billing"]
