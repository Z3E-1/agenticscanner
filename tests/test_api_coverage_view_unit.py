"""Offline API view and actual report/CLI integration; no target or AI I/O."""
import ast
import csv
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from jinja2 import Environment, FileSystemLoader, select_autoescape
from typer.testing import CliRunner

from agenticscanner import cli
from agenticscanner.evaluation.api_spec_fixture import API_ORIGIN, SENSITIVE_EXAMPLE, make_api_spec
from agenticscanner.infra.api_coverage import ApiCoverage
from agenticscanner.reporting.api_coverage import (normalize_api_coverage, build_api_coverage_view,
    render_api_coverage_html, render_api_coverage_markdown)
from agenticscanner.reporting.bounty_report import BountyReportGenerator
from agenticscanner.reporting.exporter import _build_pdf_html, export_csv, export_markdown, export_sarif


ROOT = Path(__file__).resolve().parents[1]


def recorded():
    model = ApiCoverage(make_api_spec(), API_ORIGIN)
    model.observe(API_ORIGIN + "/api/profile?token=PRIVATE", "GET", 200, source="web_audit")
    model.observe(API_ORIGIN + "/api/admin", "GET", 403, source="api_bfla")
    model.observe(API_ORIGIN + "/api/missing", "GET", 404, source="api_bfla")
    model.observe(API_ORIGIN + "/api/health", "POST", 405, source="api_bfla")
    model.assess_request(API_ORIGIN + "/api/profile", "PATCH", body=None)
    return {"schema_version": 1, "current": [model.report()], "historical": []}


def save(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_readable_view_preserves_attempts_outcomes_presence_and_unmatched_counts():
    view = build_api_coverage_view(recorded())
    contract, = view["contracts"]
    assert contract["summary"]["declared"] == 6 and contract["summary"]["attempted"] == 3
    assert contract["summary"]["unmatched_runtime"] == 1
    assert sum(row["attempt"] == "Attempted" for row in contract["operations"]) == 3
    assert any("403 Access denied" in detail for row in contract["operations"] for detail in row["outcomes"])
    assert any("Required body missing" in row["reasons"] for row in contract["operations"])
    assert all(row["label"].startswith("op:") for row in contract["operations"])
    unmatched, = contract["unmatched_runtime"]
    assert unmatched["label"].startswith("runtime:")
    assert any("405 Method not allowed" in detail for detail in unmatched["outcomes"])


def test_default_renderers_never_include_raw_runtime_or_contract_examples():
    for render in (render_api_coverage_html, render_api_coverage_markdown):
        rendered = render(recorded())
        assert "API operation coverage" in rendered and "Not attempted" in rendered
        assert "Required body missing" in rendered
        assert not any(secret in rendered for secret in ("PRIVATE", SENSITIVE_EXAMPLE, "/api/profile", API_ORIGIN))


def test_local_contract_display_requires_exact_hash_and_base():
    data = recorded()
    view = build_api_coverage_view(data, contract=make_api_spec(), base_url=API_ORIGIN)
    assert view["templates_included"]
    assert any(row["label"] == "/api/orders/{id}" for row in view["contracts"][0]["operations"])
    changed = make_api_spec()
    changed["info"]["version"] = "changed"
    with pytest.raises(ValueError):
        build_api_coverage_view(data, contract=changed, base_url=API_ORIGIN)
    # Same JSON with relative/default servers can bind to a different origin.
    document = {"openapi": "3.0.3", "paths": {"/items": {"get": {}}}}
    model = ApiCoverage(document, API_ORIGIN)
    with pytest.raises(ValueError):
        build_api_coverage_view({"current": [model.report()]}, contract=document, base_url="https://other.example.test")


def test_contract_templates_are_only_in_explicit_view_and_are_escaped():
    document = {"openapi": "3.0.3", "paths": {"/items/<svg-onload=alert(1)>|`": {"get": {}}}}
    model = ApiCoverage(document, API_ORIGIN)
    data = {"current": [model.report()], "historical": []}
    html = render_api_coverage_html(data, contract=document, base_url=API_ORIGIN)
    md = render_api_coverage_markdown(data, contract=document, base_url=API_ORIGIN)
    assert "<svg" not in html and "&lt;svg" in html
    assert "\\|&#96;" in md and "<svg" not in md
    assert "svg" not in json.dumps(model.export_state())


def test_historical_rows_cannot_look_like_current_attempts():
    model = ApiCoverage(make_api_spec(), API_ORIGIN)
    model.observe(API_ORIGIN + "/api/profile", "GET", 200)
    data = {"current": [], "historical": [model.historical_report(model.export_state())]}
    view = build_api_coverage_view(data)
    contract, = view["contracts"]
    assert contract["historical"] and "re-import required" in contract["status"]
    assert all(row["attempt"].startswith("Historical:") for row in contract["operations"])
    assert "Current recorded coverage" not in render_api_coverage_html(data)


def test_counts_and_attempt_flags_are_recomputed_from_records():
    data = recorded()
    data["current"][0]["summary"]["attempted"] = 999
    for row in data["current"][0]["operations"]:
        row["attempted"] = True
    contract = build_api_coverage_view(data)["contracts"][0]
    assert contract["summary"]["attempted"] == 3
    assert sum(row["attempt"] == "Attempted" for row in contract["operations"]) == 3


def test_display_limit_is_explicit_and_keeps_totals():
    view = build_api_coverage_view(recorded(), row_limit=2)
    contract, = view["contracts"]
    assert len(contract["operations"]) == 2 and contract["operations_omitted"] == 4
    assert contract["summary"]["declared"] == 6
    assert "4 operation rows omitted" in render_api_coverage_markdown(recorded(), row_limit=2)


@pytest.mark.parametrize("mutation", [
    lambda data: data.update(current="PRIVATE"),
    lambda data: data["current"][0]["observations"][0].update(identity="<script>"),
    lambda data: data["current"][0]["observations"][0].update(source="PRIVATE"),
    lambda data: data["current"][0].update(schema_version=99),
    lambda data: data["current"][0]["request_applicability"]["assessments"][0].update(body="PRIVATE"),
])
def test_invalid_metadata_does_not_render_raw_values_or_lose_findings(mutation):
    data = recorded()
    mutation(data)
    with pytest.raises(ValueError):
        normalize_api_coverage(data)
    for render in (render_api_coverage_html, render_api_coverage_markdown):
        result = render(data)
        assert "invalid metadata" in result and "PRIVATE" not in result and "<script>" not in result
    md = export_markdown({"api_coverage": data, "findings": [{"title": "Retained finding", "severity": "info"}]})
    assert "Retained finding" in md and "invalid metadata" in md


def test_no_api_data_is_explicit_without_making_security_claims():
    assert build_api_coverage_view(None)["empty"]
    assert "No API contract coverage recorded" in render_api_coverage_markdown(None)
    assert "not vulnerability confirmation" in render_api_coverage_html(None)


def test_bounty_json_markdown_html_all_keep_coverage_without_raw_secrets(tmp_path):
    result = BountyReportGenerator(str(tmp_path)).generate({"target": "fixture", "findings": [], "api_coverage": recorded()})
    assert result["api_coverage"]["current"][0]["summary"]["attempted"] == 3
    files = list(tmp_path.glob("bounty_report_*"))
    assert len(files) == 3
    for path in files:
        text = path.read_text(encoding="utf-8")
        assert "PRIVATE" not in text and SENSITIVE_EXAMPLE not in text
        assert "API operation coverage" in text if path.suffix != ".json" else '"api_coverage"' in text


def test_native_template_renders_safe_shared_section():
    env = Environment(loader=FileSystemLoader(str(ROOT / "agenticscanner/templates")),
                      autoescape=select_autoescape(["html"]))
    html = env.get_template("report.html").render(target="fixture", findings=[], findings_count={key: 0 for key in ("critical", "high", "medium", "low", "info", "total")},
        knowledge_base={"technologies": [], "open_ports": [], "services": {}, "urls_discovered": []},
        iterations=0, api_coverage_html=render_api_coverage_html(recorded()))
    assert "API operation coverage" in html and "Not attempted" in html
    assert "PRIVATE" not in html


def test_native_zero_finding_report_still_exports_markdown_only(tmp_path):
    source = ast.parse((ROOT / "agenticscanner/agents/_engine.py").read_text(encoding="utf-8"))
    cls = next(node for node in source.body if isinstance(node, ast.ClassDef) and node.name == "AgenticPentestEngine")
    method = next(node for node in cls.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "_generate_report")
    block = next(node for node in method.body if isinstance(node, ast.If) and ast.unparse(node.test).startswith("export_report and"))
    calls = []
    engine = SimpleNamespace(kb=SimpleNamespace(findings=[]), _api_coverage_report=recorded(), output_dir=tmp_path)
    namespace = {"self": engine, "report": {"api_coverage": recorded()}, "ts": "fixture",
                 "export_report": lambda *args, **kwargs: calls.append((args, kwargs)) or {}}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[block], type_ignores=[])), "<native report export>", "exec"), namespace)
    assert len(calls) == 1 and calls[0][1]["formats"] == ["markdown"]


@pytest.mark.parametrize("kind", ["scan", "coverage", "fixture"])
def test_cli_reads_supported_local_report_shapes(tmp_path, kind, monkeypatch):
    data = recorded()
    payload = {"api_coverage": data} if kind == "scan" else data if kind == "coverage" else data["current"][0]
    path = save(tmp_path, "report.json", payload)
    monkeypatch.setattr(ApiCoverage, "observe", lambda *args, **kwargs: pytest.fail("view attempted HTTP observation"))
    monkeypatch.setattr(ApiCoverage, "discover", lambda *args, **kwargs: pytest.fail("view attempted discovery"))
    result = CliRunner().invoke(cli.app, ["api-coverage-view", str(path)])
    assert result.exit_code == 0, result.output
    assert "Not attempted" in result.output and "PRIVATE" not in result.output


@pytest.mark.parametrize("fmt", ["html", "markdown", "json"])
def test_cli_explicit_contract_joins_templates_and_exports_file(tmp_path, fmt):
    source = save(tmp_path, "report.json", recorded())
    contract = save(tmp_path, "spec.json", make_api_spec())
    destination = tmp_path / ("view." + fmt)
    result = CliRunner().invoke(cli.app, ["api-coverage-view", str(source), "--spec", str(contract),
        "--base-url", API_ORIGIN, "--format", fmt, "--output", str(destination)])
    assert result.exit_code == 0, result.output
    text = destination.read_text(encoding="utf-8")
    assert "/api/orders/{id}" in text and SENSITIVE_EXAMPLE not in text


@pytest.mark.parametrize("arguments", [["--spec", "missing.json"], ["--format", "invalid"], ["--base-url", API_ORIGIN]])
def test_cli_rejects_invalid_options_without_exposing_paths(tmp_path, arguments):
    source = save(tmp_path, "PRIVATE-report.json", recorded())
    result = CliRunner().invoke(cli.app, ["api-coverage-view", str(source), *arguments])
    assert result.exit_code == 1 and "PRIVATE" not in result.output


def test_cli_does_not_overwrite_report_or_existing_file(tmp_path):
    source = save(tmp_path, "report.json", recorded())
    original = source.read_bytes()
    result = CliRunner().invoke(cli.app, ["api-coverage-view", str(source), "--output", str(source)])
    assert result.exit_code == 1 and source.read_bytes() == original
    destination = tmp_path / "view.md"
    destination.write_text("keep", encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["api-coverage-view", str(source), "--output", str(destination)])
    assert result.exit_code == 1 and destination.read_text() == "keep"


@pytest.mark.parametrize("payload", ['{"current":[],"current":[]}', '{"bad":NaN}', '[]', '{broken'])
def test_cli_rejects_ambiguous_or_invalid_json(tmp_path, payload):
    path = tmp_path / "report.json"
    path.write_text(payload, encoding="utf-8")
    result = CliRunner().invoke(cli.app, ["api-coverage-view", str(path)])
    assert result.exit_code == 1


def test_legacy_historical_rows_without_source_remain_readable():
    model = ApiCoverage(make_api_spec(), API_ORIGIN)
    model.observe(API_ORIGIN + "/api/profile", "GET", 200)
    state = model.export_state()
    state["schema_version"] = 1
    del state["request_applicability"]
    for row in state["observations"]:
        del row["source"]
    data = {"historical": [ApiCoverage.historical_report(state)]}
    rendered = render_api_coverage_markdown(data)
    assert "legacy source unknown" in rendered and "Historical: Attempted" in rendered


def test_invalid_api_data_does_not_cancel_or_leak_into_bounty_outputs(tmp_path):
    data = recorded()
    data["current"][0]["observations"][0]["body"] = "PRIVATE"
    report = BountyReportGenerator(str(tmp_path)).generate({"target": "fixture", "findings": [], "api_coverage": data})
    assert report["api_coverage_error"] == "invalid_metadata" and "api_coverage" not in report
    for path in tmp_path.glob("bounty_report_*"):
        text = path.read_text(encoding="utf-8")
        assert "PRIVATE" not in text


def test_cli_rejects_a_different_contract_without_creating_output(tmp_path):
    source = save(tmp_path, "report.json", recorded())
    changed = make_api_spec()
    changed["info"]["version"] = "different"
    contract = save(tmp_path, "spec.json", changed)
    destination = tmp_path / "view.md"
    result = CliRunner().invoke(cli.app, ["api-coverage-view", str(source), "--spec", str(contract),
        "--base-url", API_ORIGIN, "--output", str(destination)])
    assert result.exit_code == 1 and not destination.exists()


def native_finding():
    return {
        "id": "F-1", "severity": "high", "category": "xss", "title": "Native finding",
        "description": "Native description", "evidence": "proof", "url": "https://target.test/?q=1",
        "tool_used": "web_audit", "verified": True, "cvss_score": 8.8,
        "cwe_id": "CWE-79", "owasp_id": "A03:2021", "remediation": "Contextual output encoding",
    }


def test_export_formats_preserve_native_finding_fields():
    report = {"target": "https://target.test", "findings": [native_finding()]}
    sarif = json.loads(export_sarif(report))["runs"][0]
    rule = sarif["tool"]["driver"]["rules"][0]
    result = sarif["results"][0]
    assert rule["properties"]["security-severity"] == "8.8"
    assert "CWE-79" in rule["properties"]["tags"]
    assert result["properties"]["tool_used"] == "web_audit"
    row = next(csv.DictReader(io.StringIO(export_csv(report))))
    assert (row["cvss"], row["cwe"], row["owasp"], row["tool"]) == ("8.8", "CWE-79", "A03:2021", "web_audit")
    markdown = export_markdown(report)
    for value in ("8.8", "CWE-79", "A03:2021", "web_audit", "Native description"):
        assert value in markdown
    pdf_html = _build_pdf_html(report)
    for value in ("8.8", "CWE-79", "A03:2021", "Native description"):
        assert value in pdf_html


def test_bounty_and_pdf_html_escape_untrusted_content_and_keep_specific_enrichment(tmp_path):
    finding = native_finding()
    finding.update({
        "title": "</h3><img src=x onerror=alert(1)>", "cvss_score": 4.25,
        "evidence": "</pre><script>alert('evidence')</script>",
        "description": "<svg onload=alert(1)>", "remediation": "Finding-specific remediation",
    })
    target = "https://target.test/\"><script>alert('target')</script>"
    report = BountyReportGenerator(str(tmp_path)).generate({"target": target, "findings": [finding]})
    assert report["findings"][0]["cvss_score"] == 4.25
    assert report["findings"][0]["remediation"] == "Finding-specific remediation"
    assert report["findings"][0]["cwe"] == "CWE-79"
    bounty_html = next(tmp_path.glob("bounty_report_*.html")).read_text(encoding="utf-8")
    assert "<script>alert" not in bounty_html and "<img src=x" not in bounty_html
    assert "<svg onload" not in bounty_html and "&lt;script&gt;" in bounty_html
    pdf_html = _build_pdf_html({"target": target, "findings": [finding],
                                "ai_executive_summary": "<script>alert('summary')</script>"})
    assert "<script>alert" not in pdf_html and "<svg onload" not in pdf_html
    assert "&lt;script&gt;" in pdf_html


def test_native_report_shows_incomplete_coverage_and_asset_truncation():
    env = Environment(loader=FileSystemLoader(str(ROOT / "agenticscanner/templates")),
                      autoescape=select_autoescape(["html"]))
    counts = {key: 0 for key in ("critical", "high", "medium", "low", "info", "total")}
    matrix = {"status": "incomplete", "classes": {"sqli": {
        "configured": 3, "attempted": 1, "confirmed": 0, "pending": 2, "errors": 0}}}
    html = env.get_template("report.html").render(
        target="<script>alert(1)</script>", findings=[], findings_count=counts,
        knowledge_base={"technologies": [], "open_ports": [], "services": {},
                        "urls_discovered": [f"https://target.test/{i}" for i in range(51)]},
        iterations=1, scan_time="1s", interrupted=True, coverage_matrix=matrix,
        authentication={"verified": False, "role": "unverified"},
        api_coverage_html=render_api_coverage_html(None))
    assert "Scan interrupted or incomplete" in html and "Configured Vulnerability Coverage" in html
    assert "Showing 50 of 51" in html and "No findings recorded" in html
    assert "<script>alert(1)</script>" not in html and "No vulnerabilities found." not in html
