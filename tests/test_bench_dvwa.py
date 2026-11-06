import json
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
