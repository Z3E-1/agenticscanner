"""Offline tests for the `preflight` CLI command. The lab checks themselves are monkeypatched."""

import json

from typer.testing import CliRunner

from agenticscanner.cli import app
from agenticscanner import lab_preflight as preflight_lab

runner = CliRunner()


def _check(name, ok, detail="detail", path=None):
    entry = {"name": name, "ok": ok, "detail": detail}
    if path is not None:
        entry["path"] = path
    return entry


def test_preflight_success_exits_zero(monkeypatch):
    monkeypatch.setattr(preflight_lab, "check_browser",
                        lambda: [_check("Playwright Python", True, "Package found")])
    monkeypatch.setattr(preflight_lab, "check_wordlists",
                        lambda: [_check("password list", True, "Readable, nonempty file",
                                        "/usr/share/wordlists/rockyou.txt")])

    result = runner.invoke(app, ["preflight"])

    assert result.exit_code == 0
    assert "Local prerequisite check" in result.stdout
    assert "[OK] Playwright Python: Package found" in result.stdout
    assert "[OK] password list: Readable, nonempty file" in result.stdout


def test_preflight_failure_exits_one(monkeypatch):
    monkeypatch.setattr(preflight_lab, "check_browser",
                        lambda: [_check("Playwright Python", False, "Package missing")])

    result = runner.invoke(app, ["preflight", "--component", "browser"])

    assert result.exit_code == 1
    assert "[MISSING] Playwright Python: Package missing" in result.stdout


def test_preflight_json_output_is_valid_json(monkeypatch):
    monkeypatch.setattr(preflight_lab, "check_wordlists",
                        lambda: [_check("password list", False, "File unavailable")])

    result = runner.invoke(app, ["preflight", "--component", "wordlists", "--json"])

    assert result.exit_code == 1
    payload = json.loads(result.stdout)
    assert payload["ok"] is False
    assert payload["checks"] == [{"name": "password list", "ok": False,
                                  "detail": "File unavailable"}]


def test_preflight_component_selection_excludes_other_check(monkeypatch):
    def unexpected():
        raise AssertionError("unselected check must not run")

    monkeypatch.setattr(preflight_lab, "check_browser", unexpected)
    monkeypatch.setattr(preflight_lab, "check_wordlists",
                        lambda: [_check("password list", True, "Readable")])

    result = runner.invoke(app, ["preflight", "--component", "wordlists"])

    assert result.exit_code == 0
    assert "password list" in result.stdout
    assert "Playwright" not in result.stdout
    assert "Chromium" not in result.stdout

    monkeypatch.setattr(preflight_lab, "check_browser",
                        lambda: [_check("Playwright Python", True, "Package found")])
    monkeypatch.setattr(preflight_lab, "check_wordlists", unexpected)

    result = runner.invoke(app, ["preflight", "--component", "browser"])

    assert result.exit_code == 0
    assert "Playwright Python" in result.stdout
    assert "password list" not in result.stdout

