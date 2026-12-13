"""Real detector execution on in-memory applications, with no target connections."""
import asyncio
import json
import socket
import subprocess

import pytest
from typer.testing import CliRunner

from agenticscanner import cli
from agenticscanner.evaluation.local_fixtures import FixtureCase, make_cases
from agenticscanner.evaluation.local_runner import run_local_evaluation
from agenticscanner.scanners.web_audit import HttpClient, Response


def test_local_matrix_scores_real_detectors_and_safe_controls_without_network(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("External transport or process must not be initialized")
    monkeypatch.setattr(HttpClient, "__init__", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    report = asyncio.run(run_local_evaluation())
    assert report["status_counts"] == {"tested": 24, "skipped": 0, "blocked": 1, "error": 0}
    assert report["totals"]["true_positives"] == 12
    assert report["totals"]["false_positives"] == report["totals"]["missed"] == 0
    assert report["totals"]["covered_units"] == 24
    assert report["totals"]["declared_scope_units"] == 25
    assert report["regression_passed"] is True
    assert report["detector_execution_verified"] is True
    assert report["lab_verified"] is report["platform_execution_verified"] is False
    assert report["evidence_kind"] == "local_detector_fixture_execution"
    assert {cell["profile"] for cell in report["cells"]} == {"in-memory-python"}
    assert len(report["detector_source_sha256"]) == len(report["fixture_source_sha256"]) == 64
    assert all(f["evidence"] and f["verified"] for detail in report["detector_details"] for f in detail["findings"])
    blocked = next(item for item in report["detector_details"] if item["fixture_id"] == "auth-form-unauthenticated")
    assert blocked["requests"] == 1 and not blocked["detector_invoked"]


def test_real_form_probe_mutations_retain_session_csrf_and_submit(monkeypatch):
    case = next(case for case in make_cases() if case.id == "auth-form-sqli-safe")
    transport = case.create_transport()
    monkeypatch.setattr(FixtureCase, "create_transport", lambda self: transport)
    report = asyncio.run(run_local_evaluation([case]))
    assert report["regression_passed"]
    assert transport.requests > 2
    from urllib.parse import parse_qs
    for request in transport.request_log:
        assert request.method == "POST" and request.content_type == "application/x-www-form-urlencoded"
        assert request.headers["Cookie"] == case.request.headers["Cookie"]
        params = parse_qs(request.body)
        assert params["csrf_token"] == ["fixture-csrf-token"]
        assert params["submit"] == ["Search"]


def test_budget_failure_is_error_and_not_clean_or_measured_miss(monkeypatch):
    case = make_cases()[0]
    transport = case.create_transport()
    transport.max_requests = 1
    monkeypatch.setattr(FixtureCase, "create_transport", lambda self: transport)
    report = asyncio.run(run_local_evaluation([case]))
    assert report["status_counts"]["error"] == 1
    assert report["totals"]["covered_units"] == report["totals"]["missed"] == 0
    assert report["totals"]["unassessed_expected"] == 1
    assert report["regression_passed"] is False
    assert report["failed_fixtures"] == [case.id]
    with pytest.raises(ValueError, match="closed"):
        asyncio.run(transport.send(case.request))


def test_response_error_remains_incomplete_when_detector_returns_no_findings(monkeypatch):
    case = make_cases()[0]
    transport = case.create_transport()
    original_send = transport.send
    async def send(request, **kwargs):
        if transport.requests:
            transport.requests += 1
            return Response(status=200, text="Not a SQL response", error="synthetic transport error")
        return await original_send(request, **kwargs)
    monkeypatch.setattr(transport, "send", send)
    monkeypatch.setattr(FixtureCase, "create_transport", lambda self: transport)
    report = asyncio.run(run_local_evaluation([case]))
    assert report["status_counts"]["error"] == 1
    assert report["cells"][0]["reason"] == "probe_transport_failed"
    assert report["cells"][0]["observed_findings"] == []
    assert report["totals"]["unassessed_expected"] == 1


def test_local_cli_executes_matrix_and_exits_nonzero_for_regression(monkeypatch):
    result = CliRunner().invoke(cli.app, ["evaluate-local"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["regression_passed"] is True
    from agenticscanner.evaluation import local_runner
    async def failure():
        return {"regression_passed": False, "failed_fixtures": ["fixture"]}
    monkeypatch.setattr(local_runner, "run_local_evaluation", failure)
    failed = CliRunner().invoke(cli.app, ["evaluate-local"])
    assert failed.exit_code == 2
    assert json.loads(failed.output)["failed_fixtures"] == ["fixture"]
