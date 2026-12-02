"""Identity matrix integration, including failure and expectation negatives."""
import asyncio
import json
import socket
import subprocess

import pytest
from typer.testing import CliRunner

from agenticscanner import cli
from agenticscanner.evaluation.auth_fixtures import AuthFixtureClient
from agenticscanner.evaluation.api_auth_fixture import ApiAuthFixtureClient
from agenticscanner.evaluation.identity_runner import run_identity_evaluation
from agenticscanner.scanners.web_audit import HttpClient, Response


def factories(html=None, api=None):
    return {"html": html or (lambda identity: AuthFixtureClient(role=identity)),
            "api": api or (lambda identity: ApiAuthFixtureClient(identity=identity))}


def test_two_application_matrix_runs_without_network_and_keeps_methods_separate(monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("External transport or process was initialized")
    monkeypatch.setattr(HttpClient, "__init__", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    report = asyncio.run(run_identity_evaluation())
    assert report["regression_passed"] and report["total_cells"] == 18
    assert not report["lab_verified"] and not report["platform_execution_verified"]
    assert not report["native_json_login_verified"]
    assert sum(f["summary"]["status_counts"]["allowed"] for f in report["fixtures"]) == 9
    assert sum(f["summary"]["status_counts"]["denied"] for f in report["fixtures"]) == 9
    api = next(f for f in report["fixtures"] if f["fixture"] == "api")
    assert {cell["method"] for cell in api["cells"]} == {"GET", "PATCH"}
    assert {cell["identity"] for cell in api["cells"]} == {"anonymous", "user", "admin"}
    serialized = json.dumps(report)
    assert "Bearer" not in serialized and "api-password" not in serialized
    assert "https://" not in serialized and "access_token" not in serialized


def test_failed_identity_never_enters_executable_worklist():
    clients = {}
    def html(identity):
        clients[identity] = AuthFixtureClient(role=identity, scenario="wrong_password" if identity == "user" else "good")
        return clients[identity]
    result = asyncio.run(run_identity_evaluation(factories(html=html)))
    assert not result["regression_passed"]
    html_report = next(f for f in result["fixtures"] if f["fixture"] == "html")
    user_cells = [cell for cell in html_report["cells"] if cell["identity"] == "user"]
    assert all(cell["status"] == "not_attempted" and cell["reason"] == "identity_unverified" for cell in user_cells)
    assert len(clients["user"].requests) == 4  # proof attempt only, no worklist requests
    assert all(client.closed for client in clients.values())


@pytest.mark.parametrize("failure", ["http_error", "exception", "unexpected_access"])
def test_matrix_reports_errors_and_policy_mismatch_without_finding_inference(failure):
    def api(identity):
        client = ApiAuthFixtureClient(identity=identity)
        original = client.send
        async def send(request, **kwargs):
            if identity == "user" and request.url.endswith("/api/admin") and request.method == "GET":
                if failure == "exception":
                    raise RuntimeError("private credential in exception")
                return Response(status=500 if failure == "http_error" else 200, text="fixture response", url=request.url)
            return await original(request, **kwargs)
        client.send = send
        return client
    result = asyncio.run(run_identity_evaluation(factories(api=api)))
    assert not result["regression_passed"]
    report = next(f for f in result["fixtures"] if f["fixture"] == "api")
    if failure == "unexpected_access":
        assert report["summary"]["expectations_mismatched"] == 1
    else:
        assert report["summary"]["status_counts"]["error"] == 1
    assert "findings" not in result
    assert "private credential" not in json.dumps(result)


def test_cli_identity_evaluation_and_regression_exit_code(monkeypatch):
    result = CliRunner().invoke(cli.app, ["evaluate-identities"])
    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["total_cells"] == 18
    from agenticscanner.evaluation import identity_runner
    async def failed():
        return {"regression_passed": False}
    monkeypatch.setattr(identity_runner, "run_identity_evaluation", failed)
    failed_result = CliRunner().invoke(cli.app, ["evaluate-identities"])
    assert failed_result.exit_code == 2
