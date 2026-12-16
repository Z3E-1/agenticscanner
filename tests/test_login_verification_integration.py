"""Actual login paths against stateful in-memory identities, never SSH or HTTP."""
import ast
import asyncio
from pathlib import Path
import re
import shlex
import json
from types import MethodType, SimpleNamespace
from typing import Optional

import pytest
from typer.testing import CliRunner

from agenticscanner import cli
from agenticscanner.evaluation.auth_fixtures import AuthFixtureClient
from agenticscanner.scanners.web_audit import _establish_login, Request


@pytest.mark.parametrize("role", ["user", "admin"])
@pytest.mark.parametrize("scenario,expected", [("good", True), ("wrong_password", False),
    ("expired_session", False), ("public_marker", False), ("redirect_login", False)])
def test_real_async_login_requires_protected_identity_signal(role, scenario, expected):
    client = AuthFixtureClient(role=role, scenario=scenario)
    assert asyncio.run(_establish_login(client, client.login_config)) is expected
    assert client.auth_verification["verified"] is expected
    assert len(client.requests) == 4
    assert client.requests[0].url == client.login_config["verify_url"]


def test_roles_do_not_share_sessions_or_administrator_access():
    user, admin = AuthFixtureClient(role="user"), AuthFixtureClient(role="admin")
    async def run():
        assert await _establish_login(user, user.login_config)
        assert await _establish_login(admin, admin.login_config)
        url = user.login_config["verify_url"].replace("/account", "/admin")
        assert (await user.send(Request(url=url))).status == 403
        assert (await admin.send(Request(url=url))).status == 200
        wrong_role = {**user.login_config, "success_marker": admin.success_marker, "role": "admin"}
        assert not await _establish_login(user, wrong_role)
    asyncio.run(run())


def test_existing_session_cannot_validate_new_wrong_credentials():
    client = AuthFixtureClient()
    async def run():
        assert await _establish_login(client, client.login_config)
        assert not await _establish_login(client, {**client.login_config, "password": "wrong"})
    asyncio.run(run())


def native(client):
    path = Path(__file__).parents[1] / "agenticscanner/agents/_tool_executor.py"
    cls = next(node for node in ast.parse(path.read_text(encoding="utf-8")).body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    methods = [node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name in {"_tool_login", "_tool_login_and_scan", "_session_alive"}]
    namespace = {"Optional": Optional, "re": re}
    exec(compile(ast.fix_missing_locations(ast.Module(body=methods, type_ignores=[])), str(path), "exec"), namespace)
    executor = SimpleNamespace(_auth_cookies={"old_admin_cookie": "old"},
        _auth_headers={"Authorization": "old-token"}, _last_authenticated=True, _auth_login={},
        _engine_ref=None, _validate_url=lambda url: url, _check_scope=lambda args: None,
        _sanitize_shell_arg=shlex.quote, _post_auth_recrawl=lambda: " recrawled",
        _load_cookie_jar=lambda text: {"fixture_session": client.role} if "fixture_session" in text else {},
        _LOGIN_REDIRECT_RE=re.compile("login|signin", re.I))
    for name, method in namespace.copy().items():
        if name.startswith("_tool_") or name == "_session_alive":
            setattr(executor, name, MethodType(method, executor))
    calls = []
    def ssh(command, timeout=30):
        calls.append(command)
        parts = shlex.split(command)
        if parts[0] == "cat":
            return "fixture_session=" + client.role, "", 0
        assert parts[0] == "curl" and "-L" not in parts
        target = parts[-1]
        method = "POST" if "-X" in parts else "GET"
        body = parts[parts.index("-d") + 1] if "-d" in parts else None
        request = Request(method=method, url=target, body=body,
                          content_type="form" if body else "",
                          headers={"Content-Type": "application/x-www-form-urlencoded"} if body else {})
        # First probe is explicitly anonymous and independent of the provisional cookie jar.
        active = client if "-b" in parts else AuthFixtureClient(role=client.role, scenario=client.scenario)
        response = asyncio.run(active.send(request, follow_redirects=False))
        headers = "".join(key + ": " + value + "\r\n" for key, value in response.headers.items())
        return f"HTTP/1.1 {response.status} Fixture\r\n{headers}\r\n{response.text}", "", 0
    executor._ssh = ssh
    executor.calls = calls
    return executor


@pytest.mark.parametrize("method", ["_tool_login", "_tool_login_and_scan"])
@pytest.mark.parametrize("scenario,expected", [("good", True), ("wrong_password", False), ("public_marker", False)])
def test_native_login_commits_only_verified_new_identity(method, scenario, expected):
    client = AuthFixtureClient(scenario=scenario)
    executor = native(client)
    ok, message = getattr(executor, method)({**client.login_config, "recrawl": "false"})
    assert ok is expected, message
    if expected:
        assert executor._auth_cookies == {"fixture_session": "user"}
        assert executor._auth_headers == {}
        assert executor._auth_login["verify_url"] == client.login_config["verify_url"]
    else:
        assert executor._auth_cookies == {"old_admin_cookie": "old"}
        assert executor._auth_headers == {"Authorization": "old-token"}
        assert "KEEPING" in message


def test_native_missing_verification_and_out_of_scope_probe_never_use_ssh():
    executor = native(AuthFixtureClient())
    assert not executor._tool_login({"url": "https://fixture.invalid/login"})[0]
    assert executor.calls == []
    executor._check_scope = lambda args: "outside_scope"
    assert not executor._tool_login(AuthFixtureClient().login_config)[0]
    assert executor.calls == []


def test_native_login_preserves_non_identity_application_cookie():
    client = AuthFixtureClient()
    executor = native(client)
    executor._auth_cookies["security"] = "high"

    ok, message = executor._tool_login(client.login_config)

    assert ok, message
    assert executor._auth_cookies == {
        "security": "high",
        "fixture_session": "user",
    }


def test_native_login_preexisting_application_cookie_overrides_server_default():
    client = AuthFixtureClient()
    executor = native(client)
    executor._auth_cookies["security"] = "impossible"
    original_loader = executor._load_cookie_jar
    executor._load_cookie_jar = lambda text: {
        **original_loader(text),
        "security": "low",
    }

    ok, message = executor._tool_login(client.login_config)

    assert ok, message
    assert executor._auth_cookies["security"] == "impossible"


def test_cli_rejects_login_without_proof_before_ssh(monkeypatch):
    monkeypatch.setattr(cli, "setup_logging", lambda *args: None)
    monkeypatch.setattr(cli, "_ensure_ssh", lambda **kwargs: pytest.fail("SSH must not start"))
    result = CliRunner().invoke(cli.app, ["scan", "https://fixture.invalid", "--legacy", "--yes",
        "--login-url", "https://fixture.invalid/login", "--login-user", "fixture"])
    assert result.exit_code == 1
    assert "Invalid login verification" in result.output


def test_session_liveness_rechecks_marker_and_anonymous_access():
    client = AuthFixtureClient()
    executor = native(client)
    executor._auth_login = client.login_config
    public = False
    expired = False
    def curl(url, **kwargs):
        if expired or (not kwargs["use_auth"] and not public):
            return "HTTP/1.1 401 Unauthorized\r\n\r\nDenied", "", 0
        return "HTTP/1.1 200 OK\r\n\r\n" + client.success_marker, "", 0
    executor._curl = curl
    assert executor._session_alive("https://unused.invalid") is True
    public = True
    assert executor._session_alive("https://unused.invalid") is False
    expired = True
    assert executor._session_alive("https://unused.invalid") is False


def test_http_client_reset_clears_inherited_credentials_without_io():
    from agenticscanner.scanners.web_audit import HttpClient
    client = HttpClient(default_headers={"Cookie": "old=admin", "Authorization": "old-token"})
    client._client = SimpleNamespace(cookies={"old": "admin"}, headers={"cookie": "old=admin", "authorization": "old-token", "user-agent": "fixture"})
    client.reset_auth_session()
    assert client._client.cookies == {}
    assert client._client.headers == {"user-agent": "fixture"}
    assert all(key.lower() not in {"authorization", "cookie"} for key in client.default_headers)


def test_auth_acceptance_cli_reports_both_roles_and_negative_controls():
    result = CliRunner().invoke(cli.app, ["evaluate-auth"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.output)
    assert report["regression_passed"] is True
    assert len(report["cells"]) == 10
    assert sum(cell["observed_verified"] for cell in report["cells"]) == 2
    assert report["evidence_kind"] == "local_auth_fixture_execution"
    assert report["lab_verified"] is report["platform_execution_verified"] is False
