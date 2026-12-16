"""Browser preflight/render methods with fake urllib/browser transports, never sockets."""
import ast
import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Optional
import urllib.error
import urllib.request

import pytest

URL = "https://app.example.test/start"
ROOT = Path(__file__).resolve().parents[1]


def methods(names, **extras):
    path = ROOT / "agenticscanner/agents/_tool_executor.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and n.name == "ToolExecutor")
    nodes = [n for n in cls.body if isinstance(n, ast.FunctionDef) and n.name in names]
    assert {n.name for n in nodes} == set(names)
    namespace = dict(Optional=Optional, logger=logging.getLogger(__name__), **extras)
    exec(compile(ast.fix_missing_locations(ast.Module(body=nodes, type_ignores=[])), str(path), "exec"), namespace)
    return {name: namespace[name] for name in names}


@pytest.fixture
def http(monkeypatch):
    state = SimpleNamespace(calls=[], closed=0, status=200)

    class Response:
        def close(self):
            state.closed += 1

    def open_response(request, **kwargs):
        state.calls.append((request, kwargs))
        if state.status >= 300:
            raise urllib.error.HTTPError(request.full_url, state.status, "fixture", {}, Response())
        return Response()

    monkeypatch.setattr(urllib.request, "urlopen", open_response)
    return state


@pytest.mark.parametrize("status", [200, 302, 403, 500])
def test_legacy_probe_uses_get_and_closes_response(http, status):
    http.status = status
    probe = methods(["_local_can_reach"])["_local_can_reach"]
    assert probe(SimpleNamespace(), URL) is True
    assert len(http.calls) == 1 and http.closed == 1
    request, options = http.calls[0]
    assert request.get_method() == "GET" and options == {"timeout": 6}


def test_legacy_probe_returns_false_without_http_response(http):
    probe = methods(["_local_can_reach"])["_local_can_reach"]
    http.status = 0
    monkeypatch_error = urllib.error.URLError("offline")
    def fail(*args, **kwargs):
        raise monkeypatch_error
    import urllib.request as request_module
    request_module.urlopen = fail
    assert probe(SimpleNamespace(), URL) is False


def test_preflight_uses_local_then_remote_reachability():
    preflight = methods(["_browser_preflight"])["_browser_preflight"]
    local = SimpleNamespace(_local_can_reach=lambda _: True,
                            _curl=lambda *_, **__: pytest.fail("remote fallback not needed"))
    assert preflight(local, URL) is None
    remote = SimpleNamespace(_local_can_reach=lambda _: False,
                             _curl=lambda *_, **__: ("HTTP/1.1 200 OK", "", 0))
    assert "browser unavailable" in preflight(remote, URL)
    unreachable = SimpleNamespace(_local_can_reach=lambda _: False,
                                  _curl=lambda *_, **__: ("", "offline", 1))
    assert "unreachable" in preflight(unreachable, URL)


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

    executor = SimpleNamespace(
        _auth_cookies={}, _auth_headers={},
        _engine_ref=SimpleNamespace(kb=SimpleNamespace(urls_discovered=[], parameters_found=[])),
        _browser_preflight=lambda _: None,
        _render_crawl_to_extra=lambda *_args, **_kwargs: [],
    )
    invoke = methods([name], ModernWebScanner=Scanner)[name]
    invoke(executor, URL)
    assert len(instances) == 1 and instances[0].closed
