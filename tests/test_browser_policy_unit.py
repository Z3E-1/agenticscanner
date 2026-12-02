"""Request interception and delegation with fake browsers/routes; no browser launch."""

import ast
import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest

from agenticscanner.infra.execution_boundary import admitted_operation, make_transport_permit
from agenticscanner.infra.execution_policy import ExecutionPolicy, PolicyMode
from agenticscanner.infra.scan_control import ScanControl
from agenticscanner.tools.browser_automation import ModernWebScanner


URL = "https://app.example.test/start"
ARGS = {"url": URL}


class FakeResponse:
    def __init__(self, status=200):
        self.status = status
        self.disposed = False

    async def dispose(self):
        self.disposed = True


class FakeRoute:
    def __init__(self, url=URL, method="GET", status=200, fail=False):
        self.request = SimpleNamespace(url=url, method=method)
        self.response = FakeResponse(status)
        self.fetches = []
        self.aborted = False
        self.fulfilled = False
        self.fail = fail

    async def fetch(self, **options):
        self.fetches.append(options)
        if self.fail:
            raise RuntimeError("fake transport error with private details")
        return self.response

    async def abort(self):
        self.aborted = True

    async def fulfill(self, *, response):
        assert response is self.response
        self.fulfilled = True


class FakeContext:
    def __init__(self):
        self.closed = False
        self.routes = {}

    async def route(self, pattern, callback):
        self.routes[pattern] = callback

    async def route_web_socket(self, pattern, callback):
        self.socket_route = callback

    async def close(self):
        self.closed = True


class FakeBrowser:
    def __init__(self, context=None):
        self.context = context or FakeContext()
        self.options = []

    async def new_context(self, **options):
        self.options.append(options)
        return self.context


def executor(**options):
    config = {"targets": ("app.example.test",), "allowed_tools": frozenset({"browser_crawl"})}
    config.update(options)
    return SimpleNamespace(execution_policy=ExecutionPolicy(**config), _engine_ref=SimpleNamespace(_control=ScanControl()))


def scanner(ex):
    result = ModernWebScanner(request_guard=make_transport_permit(ex))
    result._browser = FakeBrowser()
    return result


def test_intercepted_request_is_checked_once_before_single_hop_fetch():
    ex = executor(max_calls=1, max_requests=1)
    assert ex.execution_policy.admit("browser_crawl", ARGS).allowed
    with admitted_operation(ex, "browser_crawl", ARGS):
        browser = scanner(ex)
        context = asyncio.run(browser._new_context(URL))
        assert browser._browser.options == [{"service_workers": "block"}]
        assert not ex.execution_policy.request_snapshot()  # Preflight does not spend a request.
        route = FakeRoute()
        asyncio.run(context.routes["**/*"](route))
        assert route.fetches == [{"max_redirects": 0, "max_retries": 0}]
        assert route.fulfilled and route.response.disposed and not route.aborted
        second = FakeRoute()
        asyncio.run(context.routes["**/*"](second))
        assert second.aborted and not second.fetches
        assert ex.execution_policy.snapshot()[-1].admitted_calls == 1
        assert ex.execution_policy.request_snapshot()[-1].reason == "request_budget_exhausted"


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_redirect_response_is_never_delivered_to_browser(status):
    ex = executor()
    with admitted_operation(ex, "browser_crawl", ARGS):
        browser = scanner(ex)
        context = asyncio.run(browser._new_context(URL))
        route = FakeRoute(status=status)
        asyncio.run(context.routes["**/*"](route))
        assert route.fetches == [{"max_redirects": 0, "max_retries": 0}]
        assert route.aborted and not route.fulfilled and route.response.disposed
        assert list(browser.policy_denials) == ["redirect_disabled"]


@pytest.mark.parametrize("url", ["https://outside.test/", "https://app.example.test.evil.test/", "https://outside.test/?next=app.example.test"])
def test_external_subresource_or_navigation_is_aborted_before_fetch(url):
    ex = executor()
    with admitted_operation(ex, "browser_crawl", ARGS):
        browser = scanner(ex)
        context = asyncio.run(browser._new_context(URL))
        route = FakeRoute(url=url)
        asyncio.run(context.routes["**/*"](route))
        assert route.aborted and not route.fetches
        assert list(browser.policy_denials) == ["out_of_scope"]


def test_observation_rejects_javascript_post_before_fetch():
    ex = executor(mode=PolicyMode.OBSERVE)
    with admitted_operation(ex, "browser_crawl", ARGS):
        browser = scanner(ex)
        context = asyncio.run(browser._new_context(URL))
        route = FakeRoute(method="POST")
        asyncio.run(context.routes["**/*"](route))
        assert route.aborted and not route.fetches
        assert ex.execution_policy.request_snapshot()[-1].reason == "observation_mode"


def test_preflight_rejects_unadmitted_or_external_url_before_context_creation():
    ex = executor()
    browser = scanner(ex)
    with pytest.raises(RuntimeError, match="unadmitted_operation"):
        asyncio.run(browser._new_context(URL))
    assert browser._browser.options == []
    with admitted_operation(ex, "browser_crawl", ARGS):
        browser = scanner(ex)
        with pytest.raises(RuntimeError, match="out_of_scope"):
            asyncio.run(browser._new_context("https://outside.test"))
        assert browser._browser.options == []


def test_delegation_crosses_explicit_thread_boundary_and_expires_with_operation():
    ex = executor()
    with admitted_operation(ex, "browser_crawl", ARGS):
        permit = make_transport_permit(ex)
        with ThreadPoolExecutor(max_workers=1) as pool:
            assert pool.submit(permit.admit, URL).result() is None
    assert permit.check(URL) == "unadmitted_operation"
    assert permit.admit(URL) == "unadmitted_operation"


def test_live_control_and_policy_replacement_revoke_existing_permit():
    ex = executor()
    with admitted_operation(ex, "browser_crawl", ARGS):
        permit = make_transport_permit(ex)
        ex._engine_ref._control.pause()
        assert permit.admit(URL) == "paused"
        ex._engine_ref._control.resume()
        assert permit.check(URL) is None
        original = ex.execution_policy
        ex.execution_policy = executor().execution_policy
        assert permit.admit(URL) == "policy_changed"
        ex.execution_policy = original
        ex._engine_ref._control.stop()
        assert permit.admit(URL) == "stopped"


def test_atomic_request_budget_across_concurrent_routes():
    ex = executor(max_requests=4)
    with admitted_operation(ex, "browser_crawl", ARGS):
        permit = make_transport_permit(ex)
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: permit.admit(URL), range(30)))
        assert results.count(None) == 4
        assert ex.execution_policy.request_snapshot()[-1].admitted_requests == 4


def test_unsupported_websocket_guard_closes_context_before_page_creation():
    ex = executor()
    with admitted_operation(ex, "browser_crawl", ARGS):
        browser = scanner(ex)
        browser._browser.context.route_web_socket = None
        with pytest.raises(RuntimeError, match="WebSocket routing"):
            asyncio.run(browser._new_context(URL))
        assert browser._browser.context.closed


def test_websocket_is_closed_without_opening_server_connection():
    ex = executor()
    with admitted_operation(ex, "browser_crawl", ARGS):
        browser = scanner(ex)
        context = asyncio.run(browser._new_context(URL))
        socket = SimpleNamespace(closed=False)

        async def close():
            socket.closed = True

        socket.close = close
        asyncio.run(context.socket_route(socket))
        assert socket.closed
        assert list(browser.policy_denials) == ["websocket_disabled"]


def test_transport_failure_aborts_instead_of_continuing_unchecked():
    ex = executor()
    with admitted_operation(ex, "browser_crawl", ARGS):
        browser = scanner(ex)
        context = asyncio.run(browser._new_context(URL))
        route = FakeRoute(fail=True)
        asyncio.run(context.routes["**/*"](route))
        assert route.aborted and not route.fulfilled
        assert "private details" not in repr(browser.policy_denials)


def test_inflight_browser_fetch_is_aborted_on_stop():
    ex = executor()
    with admitted_operation(ex, "browser_crawl", ARGS):
        browser = scanner(ex)
        async def run():
            context = await browser._new_context(URL)
            route = FakeRoute()
            started = asyncio.Event()
            cancelled = []
            async def fetch(**_options):
                started.set()
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    cancelled.append(True)
                    raise
            route.fetch = fetch
            task = asyncio.create_task(context.routes["**/*"](route))
            await started.wait()
            ex._engine_ref._control.stop()
            await asyncio.wait_for(task, timeout=2)
            assert route.aborted and not route.fulfilled
            assert cancelled == [True]
            assert list(browser.policy_denials) == ["stopped"]
        asyncio.run(run())


def test_legacy_browser_context_is_unchanged_without_policy():
    browser = ModernWebScanner()
    browser._browser = FakeBrowser()
    context = asyncio.run(browser._new_context(URL, viewport={"width": 800, "height": 600}))
    assert browser._browser.options == [{"viewport": {"width": 800, "height": 600}}]
    assert context.routes == {}


def test_every_browser_context_and_executor_factory_has_policy_wiring():
    root = Path(__file__).resolve().parents[1]
    browser = ast.parse((root / "agenticscanner/tools/browser_automation.py").read_text(encoding="utf-8"))
    for node in ast.walk(browser):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            calls = [child for child in ast.walk(node) if isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and child.func.attr == "new_context"]
            if calls:
                assert node.name == "_new_context"
    tree = ast.parse((root / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"))
    constructors = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "ModernWebScanner"]
    assert len(constructors) == 5
    assert all(any(keyword.arg == "request_guard" for keyword in node.keywords) for node in constructors)


@pytest.mark.parametrize("options", [{"max_requests": 0}, {"max_requests": True}])
def test_invalid_request_budget_is_rejected(options):
    with pytest.raises(ValueError, match="request budget"):
        executor(**options)


@pytest.mark.parametrize("name", ["_tool_browser_scan", "_tool_browser_crawl"])
@pytest.mark.parametrize("running_loop", [False, True])
@pytest.mark.parametrize("fails", [False, True])
def test_real_browser_handlers_delegate_once_and_close_on_success_or_failure(name, running_loop, fails):
    instances = []

    class Scanner:
        def __init__(self, **kwargs):
            self.guard = kwargs["request_guard"]
            self.closed = False
            self.calls = 0
            instances.append(self)

        async def scan_page(self, url):
            self.calls += 1
            assert self.guard.admit(url) is None
            if fails:
                raise RuntimeError("fake browser failure")
            return {"unique_endpoints": [url], "policy_denials": ["out_of_scope"]}

        async def crawl_spa(self, url, max_pages):
            return await self.scan_page(url)

        async def close(self):
            self.closed = True

    root = Path(__file__).resolve().parents[1]
    tree = ast.parse((root / "agenticscanner/agents/_tool_executor.py").read_text(encoding="utf-8"))
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "ToolExecutor")
    method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == name)
    namespace = {"ModernWebScanner": Scanner, "make_transport_permit": make_transport_permit}
    exec(compile(ast.fix_missing_locations(ast.Module(body=[method], type_ignores=[])), "<browser handler>", "exec"), namespace)
    ex = executor(allowed_tools=frozenset({"browser_scan", "browser_crawl"}))
    ex._validate_url = lambda url: url
    ex._truncate = lambda text: text
    ex._ingest_browser_requests = lambda _result: None
    with admitted_operation(ex, name[len("_tool_"):], ARGS):
        async def invoke():
            return namespace[name](ex, ARGS)

        result = asyncio.run(invoke()) if running_loop else namespace[name](ex, ARGS)
    assert result[0] is (not fails)
    assert len(instances) == 1 and instances[0].calls == 1 and instances[0].closed
    if not fails:
        assert "Policy-limited coverage: out_of_scope" in result[1]
    assert instances[0].guard.check(URL) == "unadmitted_operation"


def test_dom_canary_uses_guarded_context_and_closes_it():
    ex = executor()
    with admitted_operation(ex, "browser_crawl", ARGS):
        browser = scanner(ex)
        context = browser._browser.context

        class Page:
            def on(self, _event, callback):
                self.console = callback

            async def goto(self, _url, **_options):
                self.console(SimpleNamespace(text="fixture-canary"))

            async def wait_for_timeout(self, _milliseconds):
                pass

        async def new_page():
            assert "**/*" in context.routes
            return Page()

        context.new_page = new_page
        assert asyncio.run(browser.check_dom_xss_canary(URL, "fixture-canary"))
        assert context.closed


@pytest.mark.parametrize("fails", [False, True])
def test_browser_close_always_stops_playwright_and_is_idempotent(fails):
    calls = []

    async def close():
        calls.append("browser")
        if fails:
            raise RuntimeError("fixture close failure")

    async def stop():
        calls.append("playwright")

    browser = ModernWebScanner()
    browser._browser = SimpleNamespace(close=close)
    browser._playwright = SimpleNamespace(stop=stop)
    if fails:
        with pytest.raises(RuntimeError, match="fixture close failure"):
            asyncio.run(browser.close())
    else:
        asyncio.run(browser.close())
    asyncio.run(browser.close())
    assert calls == ["browser", "playwright"]
    assert browser._browser is None and browser._playwright is None
