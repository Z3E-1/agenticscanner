"""Offline tests for policy enforcement in the native HTTP auditor."""

import asyncio
import ast
import logging
import os
import time
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlparse

import httpx
import pytest

from agenticscanner.infra.execution_boundary import admitted_operation, make_transport_permit, policy_session
from agenticscanner.infra.ssh_policy import ssh_policy_active
from agenticscanner.infra.execution_policy import ExecutionPolicy, PolicyMode
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.infra.scan_control import ScanControl
from agenticscanner.scanners import web_audit


URL = "https://app.example.test/start"


@pytest.fixture
def operation():
    policy = ExecutionPolicy(targets=("https://app.example.test",),
                             excludes=("https://app.example.test/private",),
                             allowed_tools=frozenset({"web_audit"}), max_requests=3,
                             mode=PolicyMode.APPROVED)
    control = ScanControl()
    executor = SimpleNamespace(execution_policy=policy, _engine_ref=SimpleNamespace(_control=control))
    args = {"url": URL}
    policy.approve("web_audit", args)
    assert policy.admit("web_audit", args).allowed
    with policy_session(policy), admitted_operation(executor, "web_audit", args):
        yield SimpleNamespace(policy=policy, executor=executor, control=control,
                              permit=make_transport_permit(executor))


@pytest.fixture
def fake_transport(monkeypatch):
    seen, options = [], []
    real_client = httpx.AsyncClient

    def handle(request):
        seen.append((str(request.url), request.method))
        if request.url.path == "/redirect":
            return httpx.Response(302, headers={"Location": "https://outside.test/escaped"})
        return httpx.Response(200, text="fixture", headers={"Content-Type": "text/plain"})

    def factory(**kwargs):
        options.append(dict(kwargs))
        return real_client(transport=httpx.MockTransport(handle), **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    return SimpleNamespace(seen=seen, options=options)


def test_guarded_http_client_enforces_scope_method_budget_and_live_stop(operation, fake_transport):
    async def run():
        async with web_audit.HttpClient(request_guard=operation.permit) as client:
            assert (await client.send(web_audit.Request(url=URL))).status == 200
            with pytest.raises(PolicyBlockedError, match="out_of_scope"):
                await client.send(web_audit.Request(url="https://app.example.test/private"))
            operation.policy.mode = PolicyMode.OBSERVE
            with pytest.raises(PolicyBlockedError, match="observation_mode"):
                await client.send(web_audit.Request(method="POST", url=URL))
            operation.policy.mode = PolicyMode.BOUNDED
            operation.control.stop()
            with pytest.raises(PolicyBlockedError, match="stopped"):
                await client.send(web_audit.Request(url=URL))

    asyncio.run(run())
    assert fake_transport.seen == [(URL, "GET")]
    assert fake_transport.options[0]["trust_env"] is False
    assert fake_transport.options[0]["follow_redirects"] is False
    assert operation.policy.request_snapshot()[-1].admitted_requests == 1


def test_redirects_and_unreviewed_host_headers_never_reach_other_target(operation, fake_transport):
    async def run():
        async with web_audit.HttpClient(request_guard=operation.permit) as client:
            response = await client.send(web_audit.Request(url="https://app.example.test/redirect"),
                                         follow_redirects=True)
            assert response.status == 302 and "redirect_disabled" in client.policy_denials
            with pytest.raises(PolicyBlockedError, match="header_unreviewed"):
                await client.send(web_audit.Request(url=URL, headers={"Host": "outside.test"}))
    asyncio.run(run())
    assert fake_transport.seen == [("https://app.example.test/redirect", "GET")]


def test_retries_charge_each_attempt_and_fail_closed_when_budget_exhausted(operation, monkeypatch):
    calls = []
    real_client = httpx.AsyncClient
    def handle(request):
        calls.append(str(request.url))
        return httpx.Response(429)
    monkeypatch.setattr(httpx, "AsyncClient",
                        lambda **kw: real_client(transport=httpx.MockTransport(handle), **kw))
    async def no_wait(_seconds):
        pass
    monkeypatch.setattr(asyncio, "sleep", no_wait)
    operation.policy.max_requests = 2
    async def run():
        async with web_audit.HttpClient(request_guard=operation.permit) as client:
            with pytest.raises(PolicyBlockedError, match="request_budget_exhausted"):
                await client.send(web_audit.Request(url=URL))
    asyncio.run(run())
    assert calls == [URL, URL]
    assert operation.policy.request_snapshot()[-1].admitted_requests == 2


def test_real_audit_thread_reports_incomplete_redirect_without_following(operation, fake_transport, monkeypatch):
    monkeypatch.setenv("WEB_AUDIT_PARAM_MINING", "false")
    monkeypatch.setenv("WEB_AUDIT_STORED_XSS", "false")
    operation.policy.max_requests = 100
    result = web_audit.run_web_audit_sync("https://app.example.test/redirect",
                                          request_guard=operation.permit, max_pages=1,
                                          max_points=0, time_checks=False)
    assert result["incomplete"] is True
    assert result["coverage"]["status"] == "incomplete"
    assert "redirect_disabled" in result["coverage"]["policy_denials"]
    assert all(not url.startswith("https://outside.test") for url, _ in fake_transport.seen)


def test_ambient_policy_cannot_use_unprotected_scanner_or_proxy(operation, fake_transport):
    with pytest.raises(PolicyBlockedError, match="transport_unadmitted"):
        web_audit.run_web_audit_sync(URL)
    async def run():
        with pytest.raises(PolicyBlockedError, match="proxy_unreviewed"):
            async with web_audit.HttpClient(proxy="http://proxy.test", request_guard=operation.permit):
                pass
    asyncio.run(run())
    assert fake_transport.seen == []


def test_inflight_http_request_is_cancelled_after_stop(operation, monkeypatch):
    real_client = httpx.AsyncClient
    cancelled = []
    started = asyncio.Event()

    async def handle(_request):
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cancelled.append(True)
            raise

    monkeypatch.setattr(httpx, "AsyncClient",
                        lambda **kw: real_client(transport=httpx.MockTransport(handle), **kw))
    async def run():
        async with web_audit.HttpClient(request_guard=operation.permit) as client:
            task = asyncio.create_task(client.send(web_audit.Request(url=URL)))
            await started.wait()
            operation.control.stop()
            with pytest.raises(PolicyBlockedError, match="stopped"):
                await asyncio.wait_for(task, timeout=2)
    asyncio.run(run())
    assert cancelled == [True]


@pytest.mark.parametrize("initial_throttle", [False, True])
@pytest.mark.parametrize("reason", ["stopped", "time_budget_exhausted"])
def test_rate_limit_backoff_stops_promptly_without_retry(operation, monkeypatch, initial_throttle, reason):
    real_client = httpx.AsyncClient
    real_sleep = asyncio.sleep
    waiting = asyncio.Event()
    calls = []

    def handle(request):
        calls.append(str(request.url))
        return httpx.Response(429, headers={"Retry-After": "8"})

    async def backoff(seconds):
        waiting.set()
        await real_sleep(seconds)

    monkeypatch.setattr(httpx, "AsyncClient",
                        lambda **kwargs: real_client(transport=httpx.MockTransport(handle), **kwargs))
    monkeypatch.setattr(asyncio, "sleep", backoff)

    async def run():
        async with web_audit.HttpClient(request_guard=operation.permit) as client:
            if initial_throttle:
                client._throttle_until = time.monotonic() + 8
            task = asyncio.create_task(client.send(web_audit.Request(url=URL)))
            await asyncio.wait_for(waiting.wait(), timeout=2)
            if reason == "stopped":
                operation.control.stop()
            else:
                operation.policy._started -= operation.policy.duration_seconds
            with pytest.raises(PolicyBlockedError, match=reason):
                await asyncio.wait_for(task, timeout=2)
            assert reason in client.policy_denials

    asyncio.run(run())
    assert calls == ([] if initial_throttle else [URL])


def test_web_audit_requires_explicit_approval_for_high_impact_profile():
    policy = ExecutionPolicy(targets=("app.example.test",),
                             allowed_tools=frozenset({"web_audit"}))
    assert policy.admit("web_audit", {"url": URL}).reason == "operator_approval_required"


def test_real_executor_handler_passes_permit_and_disables_oob(operation, monkeypatch):
    source = Path(__file__).resolve().parents[1] / "agenticscanner" / "agents" / "_tool_executor.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "_tool_web_audit")
    method.decorator_list = []
    namespace = {"os": os, "urlparse": urlparse, "ssh_policy_active": ssh_policy_active,
                 "make_transport_permit": make_transport_permit, "PolicyBlockedError": PolicyBlockedError}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), str(source), "exec"), namespace)
    captured = {}
    def fake_audit(seed, **kwargs):
        captured.update(kwargs)
        return {"error": "fixture incomplete"}
    monkeypatch.setattr(web_audit, "run_web_audit_sync", fake_audit)
    monkeypatch.delenv("WEB_AUDIT_PROXY", raising=False)
    ex = operation.executor
    ex._validate_url = lambda url: url
    ex._REAL_USER_AGENTS = ["fixture"]
    ex._auth_headers = {}
    ex._auth_cookies = {}
    ex._oob_server = object()
    ex._discovered_request_limit = lambda: 10
    ex._scope_manager = None
    ok, output = namespace["_tool_web_audit"](ex, {"url": URL, "render": False})
    assert not ok and "guarded_audit_failed" in output
    assert captured["request_guard"]._policy is operation.policy
    assert captured["oob"] is None


def test_policy_constructor_skips_unreviewed_oob_and_baseline():
    source = Path(__file__).resolve().parents[1] / "agenticscanner" / "agents" / "_engine.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "AgenticPentestEngine")
    init = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == "__init__")
    branches = [node for node in init.body if isinstance(node, ast.If)
                and any(isinstance(child, ast.Name) and child.id in {"OOBServer", "FindingVerifier"}
                        for child in ast.walk(node.test))]
    assert len(branches) == 2
    def forbidden(*_args, **_kwargs):
        pytest.fail("unreviewed startup I/O")
    scope = {"OOBServer": forbidden, "FindingVerifier": forbidden, "execution_policy": object(),
             "self": SimpleNamespace(_oob=None), "ssh_executor": None, "target": URL,
             "logger": logging.getLogger(__name__)}
    exec(compile(ast.fix_missing_locations(ast.Module(body=branches, type_ignores=[])), str(source), "exec"), scope)
