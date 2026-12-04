"""Canonical generated source executes only against fixed in-memory fixtures."""
import asyncio
import ast
import hashlib
import json

import pytest
from typer.testing import CliRunner

from agenticscanner import cli
from agenticscanner.evaluation.template_fixture import (ORIGIN, TARGET, TemplateFixture,
    TemplateBehaviorFixture, TemplateRequestError, TemplateScopeError)
from agenticscanner.evaluation.template_runner import run_template_evaluation, _load_template
from agenticscanner.scanners.exploit_generator import EXPLOIT_TEMPLATES, ExploitCode, ExploitGenerator


def test_constant_page_is_not_mistaken_for_input_dependent_reflection():
    report = asyncio.run(run_template_evaluation())
    case = next(case for case in report["cases"] if case["id"] == "constant_html")
    assert not case["actual_reflection_signal"]
    assert report["regression_passed"]


def test_generated_canonical_source_executes_and_retains_seven_payloads():
    artifact = asyncio.run(ExploitGenerator().generate("xss", TARGET, {"param": "q"}))
    tree = ast.parse(artifact.code)
    payloads = next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "XSS_PAYLOADS")
    digest = hashlib.sha256(json.dumps(payloads, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()
    assert len(payloads) == 7 and digest == "b63373213081e43099c273e55fe74ad820d0e444080b12610efd59eb08d9ec21"
    fixture = TemplateFixture("reflected_html")
    result = _load_template(artifact.code, fixture)["main"]()
    assert len(result) == 7 and len(fixture.requests) == 8
    assert all(row["reflected"] and row["baseline_different"] for row in result.values())


@pytest.mark.parametrize("mode", ["escaped_html", "constant_html"])
def test_negative_controls_complete_without_reflection_observations(mode):
    artifact = asyncio.run(ExploitGenerator().generate("xss", TARGET, {"param": "q"}))
    fixture = TemplateFixture(mode)
    assert _load_template(artifact.code, fixture)["main"]() == {}
    assert len(fixture.requests) == 8


@pytest.mark.parametrize("mode", ["transport_error", "blocked"])
def test_failed_baseline_is_incomplete_and_does_not_run_payload_loop(mode):
    artifact = asyncio.run(ExploitGenerator().generate("xss", TARGET, {"param": "q"}))
    fixture = TemplateFixture(mode)
    result = _load_template(artifact.code, fixture)["main"]()
    assert result == {"_coverage": {"status": "incomplete", "reason": "baseline_unavailable"}}
    assert len(fixture.requests) == 1


def test_partial_probe_failure_keeps_observations_but_marks_coverage_incomplete():
    artifact = asyncio.run(ExploitGenerator().generate("xss", TARGET, {"param": "q"}))
    fixture = TemplateFixture("reflected_html")
    original_get = fixture.get
    calls = 0
    def partial(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 3:
            raise TemplateRequestError("fixture-only failure")
        return original_get(*args, **kwargs)
    fixture.get = partial
    result = _load_template(artifact.code, fixture)["main"]()
    assert result["_coverage"]["reason"] == "probe_unavailable"
    assert len([row for key, row in result.items() if key != "_coverage" and row["reflected"]]) == 6


def test_existing_static_match_does_not_hide_an_additional_real_reflection():
    artifact = asyncio.run(ExploitGenerator().generate("xss", TARGET, {"param": "q"}))
    fixture = TemplateFixture("reflected_html")
    original_get = fixture.get
    def mixed(*args, **kwargs):
        response = original_get(*args, **kwargs)
        response.text += "<script>alert(document.cookie)</script>"
        return response
    fixture.get = mixed
    result = _load_template(artifact.code, fixture)["main"]()
    assert len(result) == 7 and result["basic"]["baseline_different"]


@pytest.mark.parametrize("url", ["https://external.example.test/reflect?q=x&guard=keep",
    ORIGIN + "/other?q=x&guard=keep", ORIGIN + "/reflect?q=x&guard=changed",
    ORIGIN + "/reflect?q=x&q=y&guard=keep", ORIGIN + "/reflect?q=x&guard=keep#fragment",
    "https://user:pass@template-fixture.invalid/reflect?q=x&guard=keep"])
def test_fixture_rejects_nonfixture_requests_without_dispatch(url):
    fixture = TemplateFixture("reflected_html")
    with pytest.raises(TemplateScopeError):
        fixture.get(url)
    assert fixture.requests == []


def test_fixture_budget_and_request_snapshots_are_bounded():
    fixture = TemplateFixture("escaped_html")
    for _ in range(16):
        fixture.get(TARGET)
    with pytest.raises(TemplateScopeError):
        fixture.get(TARGET)
    copy = fixture.requests
    copy.clear()
    assert len(fixture.requests) == 16


def test_template_report_distinguishes_local_execution_from_browser_and_native_runner():
    report = asyncio.run(run_template_evaluation())
    assert report["template_execution_verified"] and report["regression_passed"]
    assert not report["browser_execution_verified"] and not report["native_execution_verified"] and not report["lab_verified"]
    coverage = report["template_coverage"]
    assert coverage["declared"] == sorted(EXPLOIT_TEMPLATES)
    assert coverage["static_checked"] == ["xss"]
    assert coverage["fixture_evaluated"] == ["xss"]
    assert coverage["not_evaluated"] == sorted(set(EXPLOIT_TEMPLATES) - {"xss"})
    assert report["summary"] == {"cases": 5, "tested": 3, "errors": 1, "blocked": 1,
                                  "false_positive_cases": 0, "missed_positive_cases": 0}
    assert len(report["source_sha256"]) == 64
    serialized = json.dumps(report)
    assert not any(raw in serialized for raw in ("<script>", "document.cookie", "https://", "payload"))


def test_all_mode_checks_and_executes_every_template_in_isolated_fixtures():
    report = asyncio.run(run_template_evaluation("all"))

    assert report["regression_passed"]
    assert report["template_coverage"]["static_checked"] == sorted(EXPLOIT_TEMPLATES)
    assert report["template_coverage"]["fixture_evaluated"] == sorted(EXPLOIT_TEMPLATES)
    assert report["template_coverage"]["not_evaluated"] == []
    assert report["static_template_summary"] == {
        "declared": 16, "passed": 16, "failed": 0, "execution_verified": 16, "lab_verified": 0,
    }
    assert all(row["static_preflight_passed"] and row["syntax_valid"]
               for row in report["static_template_checks"])
    assert all(row["template_execution_verified"] for row in report["static_template_checks"])
    assert {row["template"] for row in report["behavior_template_evaluations"]} == set(EXPLOIT_TEMPLATES) - {"xss"}
    assert all(row["regression_passed"] and len(row["cases"]) == 4
               for row in report["behavior_template_evaluations"])


@pytest.mark.parametrize("kind", sorted(set(EXPLOIT_TEMPLATES) - {"xss"}))
def test_every_non_xss_fixture_rejects_external_and_over_budget_requests(kind):
    fixture = TemplateBehaviorFixture(kind, "safe")
    with pytest.raises(TemplateScopeError):
        fixture.get("https://external.example.test/reflect?q=x", timeout=10, verify=False)
    with pytest.raises(TemplateScopeError):
        fixture.get(ORIGIN + "/other?q=x", timeout=10, verify=False)
    for _ in range(TemplateBehaviorFixture.MAX_REQUESTS):
        fixture.get(TARGET, timeout=10, verify=False)
    with pytest.raises(TemplateScopeError):
        fixture.get(TARGET, timeout=10, verify=False)


def test_real_requests_and_provider_are_never_used(monkeypatch):
    import requests
    def forbidden(*args, **kwargs):
        pytest.fail("Fixture reached real requests/provider")
    monkeypatch.setattr(requests, "get", forbidden)
    monkeypatch.setattr(requests, "post", forbidden)
    assert asyncio.run(run_template_evaluation())["regression_passed"]


@pytest.mark.parametrize("kind", ["sqli", "rce", "unknown", ""])
def test_unimplemented_fixture_profile_is_rejected_before_generation(monkeypatch, kind):
    async def forbidden(*args, **kwargs):
        pytest.fail("Unsupported fixture reached generator")
    monkeypatch.setattr(ExploitGenerator, "generate", forbidden)
    with pytest.raises(ValueError):
        asyncio.run(run_template_evaluation(kind))


def test_cli_runs_only_fixed_fixture_and_returns_machine_readable_results():
    result = CliRunner().invoke(cli.app, ["evaluate-template"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["template_execution_verified"] and report["regression_passed"]
    assert "document.cookie" not in result.output


def test_cli_all_reports_static_checks_for_all_templates():
    result = CliRunner().invoke(cli.app, ["evaluate-template", "--kind", "all"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["static_template_summary"]["passed"] == len(EXPLOIT_TEMPLATES)
    assert report["static_template_summary"]["execution_verified"] == len(EXPLOIT_TEMPLATES)
    assert report["template_coverage"]["not_evaluated"] == []


def test_cli_rejects_unsupported_fixture_without_starting_a_scan():
    result = CliRunner().invoke(cli.app, ["evaluate-template", "--kind", "sqli"])
    assert result.exit_code == 1


def test_cli_regression_mismatch_returns_exit_two(monkeypatch):
    from agenticscanner.evaluation import template_runner
    async def mismatch(*args):
        return {"regression_passed": False}
    monkeypatch.setattr(template_runner, "run_template_evaluation", mismatch)
    result = CliRunner().invoke(cli.app, ["evaluate-template"])
    assert result.exit_code == 2


def test_import_adapter_does_not_replace_global_requests_module():
    import requests
    before = requests.get
    asyncio.run(run_template_evaluation())
    assert requests.get is before


@pytest.mark.parametrize("source,status,accepted", [("ai", "generated", True),
    ("template", "failed", False), ("template", "generated", False)])
def test_evaluator_rejects_noncanonical_or_failed_artifacts_before_loading(monkeypatch, source, status, accepted):
    async def generated(*args, **kwargs):
        return ExploitCode("xss", TARGET, code="raise RuntimeError('must not execute')",
                           generation_source=source, generation_status=status, safe=accepted)
    monkeypatch.setattr(ExploitGenerator, "generate", generated)
    with pytest.raises(ValueError, match="preflight"):
        asyncio.run(run_template_evaluation())


def test_evaluator_rejects_unreviewed_template_source_before_loading(monkeypatch):
    from agenticscanner.evaluation import template_runner

    async def generated(*args, **kwargs):
        return ExploitCode("xss", TARGET, code="raise RuntimeError('must not execute')",
                           generation_source="template", generation_status="generated",
                           validation_status="static_checks_passed", syntax_valid=True, safe=True)

    monkeypatch.setattr(ExploitGenerator, "generate", generated)
    monkeypatch.setattr(template_runner, "_load_template",
                        lambda *args: pytest.fail("Unreviewed source reached execution"))
    with pytest.raises(ValueError, match="fingerprint"):
        asyncio.run(run_template_evaluation())
