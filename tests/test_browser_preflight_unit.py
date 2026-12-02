"""Real preflight/render methods with fake urllib/browser transports, never sockets."""

import ast
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
import urllib.error
import urllib.request

import pytest

from agenticscanner.infra.execution_boundary import (
    admitted_operation, io_policy_error, make_transport_permit, policy_session,
)
from agenticscanner.infra.execution_policy import ExecutionPolicy
from agenticscanner.infra.ssh_policy import ssh_policy_active


URL = "https://app.example.test/start"
ROOT = Path(__file__).resolve().parents[1]


def methods(names, **extras):
    path = ROOT / "agenticscanner/agents/_tool_executor.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ToolExecutor")
    nodes = [n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name in names]
    assert {n.name for n in nodes} == set(names)
    namespace = dict(Optional=Optional, io_policy_error=io_policy_error,
                     make_transport_permit=make_transport_permit,
                     ssh_policy_active=ssh_policy_active,
                     logger=logging.getLogger(__name__), **extras)
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])), str(path), "exec"), namespace)
    return {name: namespace[name] for name in names}


def executor(**options):
    config = dict(targets=("app.example.test",), allowed_tools=frozenset({"browser_crawl"}))
    config.update(options)
    return SimpleNamespace(execution_policy=ExecutionPolicy(**config), _engine_ref=None)


@pytest.fixture
def http(monkeypatch):
    state = SimpleNamespace(calls=[], handlers=[], closed=0, status=200)

    class Response:
        def close(self):
            state.closed += 1

    def open_response(request, **kwargs):
        state.calls.append((request, kwargs))
        if state.status >= 300:
            raise urllib.error.HTTPError(request.full_url, state.status, "fixture", {}, Response())
        return Response()

    def build(*handlers):
        state.handlers.extend(handlers)
        return SimpleNamespace(open=open_response)

    monkeypatch.setattr(urllib.request, "build_opener", build)
    monkeypatch.setattr(urllib.request, "urlopen", open_response)
    return state


@pytest.mark.parametrize("admitted,url", [(False, URL), (True, "https://outside.test/")])
def test_local_probe_denies_before_io(http, admitted, url):
    ex = executor()
    probe = methods(["_local_can_reach"])["_local_can_reach"]
    if admitted:
        with admitted_operation(ex, "browser_crawl", {"url": URL}):
            assert probe(ex, url) is False
    else:
        assert probe(ex, url) is False
    assert http.calls == []


@pytest.mark.parametrize("status", [200, 302, 403, 500])
def test_local_probe_counts_one_head_disables_redirect_proxy_and_closes(http, status):
    ex = executor(max_requests=1)
    http.status = status
    probe = methods(["_local_can_reach"])["_local_can_reach"]
    with admitted_operation(ex, "browser_crawl", {"url": URL}):
        assert probe(ex, URL)
        assert probe(ex, URL) is False
    assert len(http.calls) == 1 and http.closed == 1
    request, options = http.calls[0]
    assert request.get_method() == "HEAD" and options == {"timeout": 6}
    assert any(isinstance(h, urllib.request.ProxyHandler) and h.proxies == {} for h in http.handlers)
    redirect = next(h for h in http.handlers if isinstance(h, urllib.request.HTTPRedirectHandler))
    assert redirect.redirect_request(request, None, 302, "fixture", {}, "https://outside.test/") is None
    assert ex.execution_policy.request_snapshot()[-1].reason == "request_budget_exhausted"


def test_ambient_policy_cannot_fall_back_to_legacy_probe(http):
    ex = executor()
    probe = methods(["_local_can_reach"])["_local_can_reach"]
    with policy_session(ex.execution_policy):
        assert probe(SimpleNamespace(execution_policy=None), URL) is False
    assert http.calls == []


def test_legacy_probe_closes_successful_response(http):
    probe = methods(["_local_can_reach"])["_local_can_reach"]
    assert probe(SimpleNamespace(execution_policy=None), URL)
    assert http.closed == 1


def test_guarded_preflight_checks_admission_without_probe_or_remote_fallback():
    ex = executor()
    ex._local_can_reach = lambda *_: pytest.fail("guarded preflight must not probe")
    ex._curl = lambda *_, **__: pytest.fail("guarded preflight must not fall back")
    preflight = methods(["_browser_preflight"])["_browser_preflight"]
    assert "unadmitted_operation" in preflight(ex, URL)
    with admitted_operation(ex, "browser_crawl", {"url": URL}):
        assert preflight(ex, URL) is None
        assert "out_of_scope" in preflight(ex, "https://outside.test/")
        ex.execution_policy.stop()
        assert "stopped" in preflight(ex, URL)
    assert not ex.execution_policy.request_snapshot()


@pytest.mark.parametrize("name", ["_render_crawl_endpoints", "_ingest_render_crawl_forms"])
@pytest.mark.parametrize("fails", [False, True])
def test_render_crawls_close_scanner_on_success_and_failure(name, fails):
    instances = []

    class Scanner:
        def __init__(self, **_options):
            self.closed = False
            self.api_calls = []
            instances.append(self)

        async def scan_page(self, _url):
            if fails:
                raise RuntimeError("fixture browser error")
            return {}

        async def crawl_spa(self, _url, max_pages):
            if fails:
                raise RuntimeError("fixture browser error")
            return {"pages": []}

        async def close(self):
            self.closed = True

    ex = executor()
    ex._auth_cookies = {}
    ex._auth_headers = {}
    ex._engine_ref = SimpleNamespace(kb=SimpleNamespace(urls_discovered=[], parameters_found=[]))
    ex._browser_preflight = lambda _: None
    ex._render_crawl_to_extra = lambda *_args, **_kwargs: []
    invoke = methods([name], ModernWebScanner=Scanner)[name]
    with admitted_operation(ex, "browser_crawl", {"url": URL}):
        invoke(ex, URL)
    assert len(instances) == 1 and instances[0].closed
