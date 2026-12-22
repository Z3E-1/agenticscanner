"""Unit tests for per-detector CoverageLedger, OpenAPI YAML/Postman loader,
schema fuzzing/response validation, IaC/Terraform rules, deeper Python AST,
and exporter Markdown sections.
"""
from __future__ import annotations

import json

from agenticscanner.infra.api_spec_loader import (
    extract_spec_operations,
    generate_schema_fuzz_variants,
    load_api_spec,
    validate_api_response,
)
from agenticscanner.infra.coverage_ledger import CoverageLedger
from agenticscanner.reporting.exporter import export_markdown
from agenticscanner.scanners.static_analyzer import StaticAnalyzer


def test_coverage_ledger_ingests_per_detector_cells():
    ledger = CoverageLedger()
    count = ledger.ingest_detector_cells([
        {"endpoint": "op1", "method": "GET", "param": "id", "detector": "sqli", "state": "finding"},
        {"endpoint": "op1", "method": "GET", "param": "id", "detector": "xss", "state": "no_finding"},
        {"endpoint": "op1", "method": "GET", "param": "id", "detector": "ssti", "state": "error", "reason": "TimeoutError"},
        {"endpoint": "op1", "method": "GET", "param": "id", "detector": "bad", "state": "invalid_state"},
    ])
    assert count == 3
    summary = ledger.summary()
    assert summary["total_cells"] == 3
    assert summary["by_detector"]["sqli"]["finding"] == 1
    assert summary["by_detector"]["xss"]["no_finding"] == 1
    assert summary["by_detector"]["ssti"]["error"] == 1


def test_api_spec_loader_openapi_yaml_and_postman(tmp_path):
    oa_yaml = tmp_path / "openapi.yml"
    oa_yaml.write_text(
        """
openapi: "3.0.3"
servers:
  - url: https://api.example.test
paths:
  /orders:
    get:
      operationId: listOrders
      parameters:
        - name: limit
          in: query
          schema:
            type: integer
""",
        encoding="utf-8",
    )
    spec = load_api_spec(oa_yaml)
    ops = extract_spec_operations(spec)
    assert len(ops) == 1
    assert ops[0]["operation_id"] == "listOrders"
    assert ops[0]["url"] == "https://api.example.test/orders"
    assert ops[0]["params"][0]["type"] == "integer"

    postman = {
        "info": {"name": "demo", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "item": [
            {
                "name": "Users",
                "item": [
                    {
                        "name": "Get User",
                        "request": {
                            "method": "GET",
                            "url": {"raw": "https://api.example.test/users?id=1", "query": [{"key": "id", "value": "1"}]},
                        },
                    }
                ],
            }
        ],
    }
    pops = extract_spec_operations(postman)
    assert len(pops) == 1
    assert pops[0]["folder"] == "Users"
    assert pops[0]["params"][0]["name"] == "id"


def test_schema_fuzz_variants_and_response_validation():
    assert -1 in generate_schema_fuzz_variants({"type": "integer"})
    assert {"$ne": 1} in generate_schema_fuzz_variants({"type": "object"})

    res = validate_api_response(
        {"id": 1, "email": "a@b.com", "passwordHash": "secret_hash"},
        schema={"type": "object", "required": ["id", "name"], "properties": {"id": {"type": "integer"}}},
    )
    assert res["valid"] is False
    assert "passwordHash" in res["sensitive_fields"]
    assert len(res["schema_errors"]) >= 1


def test_static_analyzer_iac_terraform_and_deeper_ast():
    k8s = """
securityContext:
  privileged: true
  runAsNonRoot: false
hostNetwork: true
"""
    k8s_ids = {f.rule_id for f in StaticAnalyzer().scan_text(k8s, "deploy.yaml")}
    assert {"IAC-PRIVILEGED-CONTAINER", "IAC-RUN-AS-ROOT", "IAC-HOST-NETWORK"}.issubset(k8s_ids)

    tf = """
cidr_blocks = ["0.0.0.0/0"]
acl = "public-read"
encrypted = false
"""
    tf_ids = {f.rule_id for f in StaticAnalyzer().scan_text(tf, "main.tf")}
    assert {"TF-OPEN-CIDR", "TF-PUBLIC-S3-ACL", "TF-UNENCRYPTED-STORAGE"}.issubset(tf_ids)

    py_safe = '# os.system("ls")\n# requests.get(u, verify=False)\n# hashlib.md5(b"x")\n'
    assert StaticAnalyzer().scan_text(py_safe, "clean.py") == []

    py_bad = 'import os, hashlib, requests\nos.system("id")\nrequests.get("https://x", verify=False)\nhashlib.md5(b"x")\n'
    py_ids = {f.rule_id for f in StaticAnalyzer().scan_text(py_bad, "bad.py")}
    assert {"PY-OS-SYSTEM", "PY-TLS-VERIFY-FALSE", "PY-WEAK-HASH"}.issubset(py_ids)


def test_export_markdown_includes_ledger_asset_graph_and_correlations():
    report = {
        "target": "https://example.test",
        "findings": [],
        "findings_count": {"total": 0},
        "coverage_ledger": {"summary": {"total_cells": 10, "terminal_cells": 8, "open_cells": 2, "completion_ratio": 0.8}},
        "asset_graph": {"summary": {"total_assets": 5, "by_type": {"root_domain": 1, "endpoint": 4}}},
        "correlations": [
            {
                "category": "sqli",
                "static_rule_id": "PY-SQL-FSTRING",
                "static_file": "src/orders.py",
                "static_line": 12,
                "dynamic_url": "https://example.test/orders",
                "combined_confidence": 0.99,
            }
        ],
    }
    md = export_markdown(report)
    assert "## Coverage Ledger" in md
    assert "## Asset Graph" in md
    assert "## Source-to-Live Correlations" in md
    assert "PY-SQL-FSTRING" in md
