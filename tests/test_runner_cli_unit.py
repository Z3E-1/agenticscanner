"""Offline runner configuration and CLI integration; no remote processes."""
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest
from typer.testing import CliRunner

from agenticscanner import cli
from agenticscanner.infra.runner_config import ssh_settings_from_environment

ROOT = Path(__file__).resolve().parents[1]


def test_kali_defaults_are_disabled_and_do_not_include_a_password():
    settings = ssh_settings_from_environment({})
    assert settings["enabled"] is False
    assert settings["password"] == ""


def test_general_settings_override_legacy_even_when_empty():
    settings = ssh_settings_from_environment({
        "SCANNER_RUNNER_PROFILE": "blackarch", "KALI_SSH_HOST": "old.invalid",
        "SCANNER_SSH_HOST": "new.invalid", "KALI_SSH_PASSWORD": "old-secret",
        "SCANNER_SSH_PASSWORD": "", "SCANNER_SSH_PORT": "2222",
        "SCANNER_SSH_ENABLED": "true",
    })
    assert settings["host"] == "new.invalid"
    assert settings["password"] == ""
    assert settings["port"] == 2222 and settings["enabled"] is True
    assert settings["runner_profile"] == "blackarch"


def test_legacy_settings_and_non_kali_defaults():
    legacy = ssh_settings_from_environment({"KALI_SSH_HOST": "old.invalid", "KALI_SSH_USER": "operator"})
    assert legacy["runner_profile"] == "kali" and legacy["username"] == "operator"
    for profile in ("blackarch", "generic-ssh"):
        new = ssh_settings_from_environment({"SCANNER_RUNNER_PROFILE": profile})
        assert new["username"] == new["password"] == ""
        assert new["enabled"] is False


@pytest.mark.parametrize("env", [
    {"SCANNER_RUNNER_PROFILE": "unknown"}, {"SCANNER_SSH_ENABLED": "maybe"},
    {"SCANNER_SSH_PORT": "0"}, {"SCANNER_SSH_TIMEOUT": "301"},
    {"SCANNER_SSH_PORT": "invalid"},
])
def test_bad_runner_config_fails_without_connecting(env):
    with pytest.raises(ValueError):
        ssh_settings_from_environment(env)


def test_runner_cli_plan_and_saved_report_do_not_connect(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "_ensure_ssh", lambda **_: pytest.fail("unexpected connection"))
    runner = CliRunner()
    plan = runner.invoke(cli.app, ["runner-preflight", "--profile", "blackarch", "--tools", "curl"])
    assert plan.exit_code == 0, plan.output
    data = json.loads(plan.output)
    assert data["evidence_kind"] == "unexecuted_preflight_plan"
    assert data["profile"]["vmware_api_supported"] is False
    assert len(data["checks"]) == 4
    saved = tmp_path / "observations.json"
    saved.write_text(json.dumps({"os_release": {"stdout": 'ID=blackarch\n', "exit_code": 0}}), encoding="utf-8")
    report = runner.invoke(cli.app, ["runner-preflight", "--profile", "blackarch", "--tools", "curl",
                                   "--observations", str(saved)])
    assert report.exit_code == 0, report.output
    data = json.loads(report.output)
    assert data["distribution"]["status"] == "match"
    assert data["unknown_tools"] == ["curl"]
    assert data["compatibility_validated"] is False


def test_runner_cli_rejects_unknown_tools_and_duplicate_json(tmp_path):
    runner = CliRunner()
    bad = runner.invoke(cli.app, ["runner-preflight", "--tools", "curl;whoami"])
    assert bad.exit_code == 1
    saved = tmp_path / "duplicate.json"
    saved.write_text('{"os_release": {}, "os_release": {}}', encoding="utf-8")
    bad = runner.invoke(cli.app, ["runner-preflight", "--observations", str(saved)])
    assert bad.exit_code == 1 and "Duplicate observation" in bad.output


def test_cli_ssh_configuration_preserves_profile_without_connection(monkeypatch):
    captured = []
    config = SimpleNamespace(**ssh_settings_from_environment({"SCANNER_RUNNER_PROFILE": "blackarch"}))
    monkeypatch.setitem(sys.modules, "agenticscanner.config", SimpleNamespace(config=SimpleNamespace(ssh=config)))
    executor = SimpleNamespace(is_configured=False, configure=captured.append,
                               connect=lambda: pytest.fail("unexpected SSH connection"))
    monkeypatch.setitem(sys.modules, "agenticscanner.tools.ssh_executor", SimpleNamespace(
        ssh_executor=executor, SSHConfig=lambda **kwargs: SimpleNamespace(**kwargs)))
    cli._ensure_ssh(connect=False)
    assert captured[0].runner_profile == "blackarch"
    assert captured[0].password == ""


def test_evaluation_cli_reports_saved_matrix_without_startup(monkeypatch):
    monkeypatch.setattr(cli, "_ensure_ssh", lambda **_: pytest.fail("unexpected connection"))
    fixture = ROOT / "tests/fixtures/evaluation"
    result = CliRunner().invoke(cli.app, ["evaluate-offline", str(fixture / "corpus_v1.json"),
                                         str(fixture / "observations_v1.json")])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["evidence_kind"] == "saved_observation_replay"
    assert report["lab_verified"] is False
    assert sum(report["status_counts"].values()) == 6
