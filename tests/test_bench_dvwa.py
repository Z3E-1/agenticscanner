import json
import subprocess
from types import SimpleNamespace
from urllib.parse import parse_qsl

import httpx
import pytest

from scripts import bench_dvwa


@pytest.mark.parametrize("level", bench_dvwa.LEVELS)
def test_authenticate_preserves_csrf_and_checks_protected_page(level):
    form = """<form method="post" action="login.php">
      <input name="username"><input type="password" name="password">
      <input type="hidden" name="user_token" value="fresh+token">
      <input type="submit" name="Login" value="Login">
    </form>"""
    requests = []

    def receive(request):
        requests.append(request)
        if request.method == "POST":
            assert dict(parse_qsl(request.content.decode())) == {
                "username": "admin", "password": "s&cret", "user_token": "fresh+token", "Login": "Login",
            }
            return httpx.Response(302, headers={"Set-Cookie": "PHPSESSID=authenticated; Path=/"})
        if request.url.path.endswith("login.php"):
            return httpx.Response(200, text=form)
        assert request.url.path == "/dvwa/vulnerabilities/sqli/"
        assert request.headers["cookie"] == f"PHPSESSID=authenticated; security={level}"
        return httpx.Response(200, text="Protected SQLi form")

    with httpx.Client(transport=httpx.MockTransport(receive)) as client:
        assert bench_dvwa.authenticate(client, "http://lab.test/dvwa/", level, "admin", "s&cret") == (
            f"PHPSESSID=authenticated; security={level}"
        )
    assert [request.method for request in requests] == ["GET", "POST", "GET"]


def test_benchmark_selects_session_report_and_redacts_log(tmp_path, monkeypatch):
    monkeypatch.setattr(bench_dvwa, "authenticate", lambda *a: "PHPSESSID=testcookie; security=low")
    args = SimpleNamespace(username="admin", password="secret", iterations=30, provider="", timeout=45)
    directory = tmp_path / "low"

    def scan(command, *, capture_output, timeout):
        assert timeout == 45 and capture_output
        assert command[command.index("--iterations") + 1] == "30"
        assert command[command.index("--login-url") + 1] == "http://lab.test/login.php"
        assert command[command.index("--login-user") + 1] == "admin"
        assert command[command.index("--login-pass") + 1] == "secret"
        report = {
            "session_id": command[command.index("--session") + 1],
            "findings": [{"category": "sqli", "verified": True}, {"category": "xss", "verified": False},
                         {"category": "headers", "verified": True}],
            "actions_taken": 15,
            "actions_failed": 2,
            "coverage_summary": {"sqli": {"confirmed": 1}},
        }
        (directory / "agentic_report_live.json").write_text(json.dumps(report), encoding="utf-8")
        (directory / "agentic_report_old.json").write_text("{}", encoding="utf-8")
        return SimpleNamespace(stdout=b"testcookie", stderr=b"", returncode=0)

    monkeypatch.setattr(bench_dvwa.subprocess, "run", scan)
    row = bench_dvwa.run_level(args, "http://lab.test/", "low", directory)
    assert row["findings"] == 3 and row["confirmed_classes"] == {"sqli": 1}
    assert row["coverage"] == {"sqli": {"confirmed": 1}}
    assert "testcookie" not in (directory / "scan.log").read_text(encoding="utf-8")


@pytest.mark.parametrize("timed_out", [True, False])
def test_failed_scan_keeps_diagnostics_without_counting_findings(tmp_path, monkeypatch, timed_out):
    monkeypatch.setattr(bench_dvwa, "authenticate", lambda *a: "PHPSESSID=testcookie; security=low")
    args = SimpleNamespace(username="admin", password="secret", iterations=30, provider="", timeout=45)
    ticks = iter([100.0, 145.2])
    monkeypatch.setattr(bench_dvwa.time, "monotonic", lambda: next(ticks))
    output = (b"[AI] nvidia failed: Error code: 403 token=testcookie\n"
              b"[session] WARNING: the authenticated session is DEAD\n")

    def scan(command, **kwargs):
        if timed_out:
            raise subprocess.TimeoutExpired(command, 45, output=output)
        return SimpleNamespace(stdout=output, stderr=b"", returncode=2)

    monkeypatch.setattr(bench_dvwa.subprocess, "run", scan)
    row = bench_dvwa.run_level(args, "http://lab.test/", "low", tmp_path / "low")
    assert row["seconds"] == 45.2 and row["timeout_seconds"] == 45
    assert row["timed_out"] is timed_out
    assert row["returncode"] == (None if timed_out else 2)
    assert "error" in row and "findings" not in row and "confirmed" not in row
    assert len(row["diagnostics"]) == 2
    assert "testcookie" not in json.dumps(row)
    assert "testcookie" not in (tmp_path / "low" / "scan.log").read_text(encoding="utf-8")


def test_authentication_failure_keeps_complete_diagnostic_row(tmp_path, monkeypatch):
    def fail(*args):
        raise ValueError("DVWA login form was not found")

    monkeypatch.setattr(bench_dvwa, "authenticate", fail)
    args = SimpleNamespace(username="admin", password="secret", iterations=30, provider="", timeout=45)
    ticks = iter([100.0, 102.5])
    monkeypatch.setattr(bench_dvwa.time, "monotonic", lambda: next(ticks))
    directory = tmp_path / "low"

    row = bench_dvwa.run_level(args, "http://lab.test/", "low", directory)

    assert row["error"].startswith("DVWA login form was not found")
    assert row["seconds"] == 2.5 and row["timeout_seconds"] == 45
    assert row["timed_out"] is False and row["returncode"] is None
    assert row["log"] == "" and row["diagnostics"] == []
    assert not directory.exists()


def test_diagnostics_do_not_classify_target_http_errors_as_provider_errors():
    assert bench_dvwa.diagnose_log("target HTTP 403\nAI advice: HTTP 401\n") == []
