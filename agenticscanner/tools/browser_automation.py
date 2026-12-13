"""
Modern Web Scanner — Playwright-based browser automation for SPA/React/Vue apps.
Features: JS rendering, API interception, form discovery, JWT detection, storage analysis.

Direct Playwright mode (policy system removed).
"""
import asyncio
from collections import deque
import json
import logging
import os
from pathlib import Path
import re
import tempfile
from typing import Optional
from urllib.parse import urlparse, urljoin, urlsplit, urlunsplit
from agenticscanner.infra.guarded_curl import PolicyBlockedError
from agenticscanner.infra.ssh_policy import ssh_policy_active

logger = logging.getLogger(__name__)


# Policy system removed - no isolated runners, no TransportPermit
class TransportPermit:
    """Stub class for removed TransportPermit."""
    pass


class IsolatedBrowserRunner:
    """Stub class for removed isolated runner."""
    pass


def create_browser_runner(*args, **kwargs):
    """Stub function for removed isolated runner creation."""
    return None


class IsolatedContextProxy:
    """Proxy context that delegates to an IsolatedBrowserRunner.
    
    This allows ModernWebScanner to use the same API whether using
    direct Playwright or an isolated runner.
    """
    
    def __init__(self, runner: IsolatedBrowserRunner, base_url: str):
        self._runner = runner
        self._base_url = base_url
        self._closed = False
    
    async def new_page(self):
        """Create a new page via the isolated runner."""
        if self._closed:
            raise RuntimeError("Context is closed")
        # The isolated runner manages pages internally
        # We return a proxy page that delegates to the runner
        return IsolatedPageProxy(self._runner, self._base_url)
    
    async def close(self):
        """Close the context (no-op for isolated runner)."""
        self._closed = True
    
    async def route(self, pattern: str, handler):
        """Route is handled by the isolated runner internally."""
        pass
    
    async def route_web_socket(self, pattern: str, handler):
        """WebSocket routing is handled by the isolated runner internally."""
        pass
    
    async def set_extra_http_headers(self, headers: dict):
        """Set extra headers on the isolated runner."""
        if hasattr(self._runner, '_extra_headers'):
            self._runner._extra_headers = headers


class IsolatedPageProxy:
    """Proxy page that delegates to an IsolatedBrowserRunner."""
    
    def __init__(self, runner: IsolatedBrowserRunner, base_url: str):
        self._runner = runner
        self._base_url = base_url
        self._closed = False
        self._console_logs = []
        self._page_errors = []
    
    async def goto(self, url: str, wait_until: str = "domcontentloaded", timeout: int = 30000):
        """Navigate to a URL via the isolated runner."""
        if self._closed:
            raise RuntimeError("Page is closed")
        # Delegate to isolated runner's execute method
        result = await self._runner.execute(url, action="scan")
        if not result.success:
            raise RuntimeError(f"Navigation failed: {result.error}")
        return result
    
    async def wait_for_timeout(self, timeout: int):
        """Wait for a timeout."""
        await asyncio.sleep(timeout / 1000)
    
    async def wait_for_load_state(self, state: str, timeout: int = 30000):
        """Wait for load state."""
        await asyncio.sleep(0.1)
    
    async def evaluate(self, expression: str, *args):
        """Evaluate JavaScript in the page context."""
        # This would need to be implemented in the isolated runner
        # For now, return a default value
        return None
    
    async def content(self):
        """Get page content."""
        # This would need to be implemented in the isolated runner
        return ""
    
    async def title(self):
        """Get page title."""
        return ""
    
    def on(self, event: str, handler):
        """Register event handler."""
        if event == "console":
            self._console_handler = handler
        elif event == "pageerror":
            self._error_handler = handler
        elif event == "request":
            self._request_handler = handler
        elif event == "response":
            self._response_handler = handler
    
    async def close(self):
        """Close the page."""
        self._closed = True


class ModernWebScanner:
    """Headless browser scanner for JavaScript-heavy applications.

    Supports two modes:
    - Direct Playwright (legacy): Full browser access, no isolation
    - Isolated Runner (SAFE-1): Network-isolated, budgeted, scoped execution
    """

    def __init__(self, headless: bool = True, timeout: int = 30000,
                 cookies: dict = None, extra_headers: dict = None,
                 request_guard: Optional[TransportPermit] = None,
                 isolated_runner: Optional[IsolatedBrowserRunner] = None):
        self.headless = headless
        self.timeout = timeout
        self.api_calls: list[dict] = []
        self.js_errors: list[str] = []
        self._browser = None
        self._playwright = None
        self._request_guard = request_guard
        self.policy_denials: deque[str] = deque(maxlen=1000)
        # CRAWL-1: a captured session so the render-crawl browses the AUTHENTICATED app. Without this
        # the crawler loads the login page, finds only the login form, and never maps the post-login
        # surface (e.g. the app's menu → the real vuln endpoints) — the DVWA bench's discovery gap.
        self._auth_cookies: dict = cookies or {}
        self._extra_headers: dict = extra_headers or {}
        
        # Isolated runner support (SAFE-1)
        self._isolated_runner = isolated_runner
        self._use_isolated = isolated_runner is not None

    def _playwright_cookies(self, url: str) -> list:
        """Convert the {name: value} jar into Playwright add_cookies() records scoped to ``url``."""
        recs = []
        for k, v in (self._auth_cookies or {}).items():
            if k and v is not None:
                recs.append({"name": str(k), "value": str(v), "url": url})
        return recs

    async def _apply_auth(self, context, url: str) -> None:
        """Attach the captured session (cookies + headers) to a fresh browser context so every page
        it loads is authenticated. Best-effort — never breaks the crawl if it can't apply."""
        try:
            recs = self._playwright_cookies(url)
            if recs:
                await context.add_cookies(recs)
            if self._extra_headers:
                await context.set_extra_http_headers(
                    {str(k): str(v) for k, v in self._extra_headers.items()})
        except Exception as e:
            logger.warning(f"[Browser] could not apply auth to context: {e}")

    async def _ensure_browser(self):
        """Lazy-init Playwright browser (legacy mode only)."""
        if self._browser:
            return
        if self._use_isolated:
            raise PolicyBlockedError("isolated_browser_runner_required")
        if self._request_guard is not None or ssh_policy_active():
            # HTTP routing does not contain WebRTC/WebTransport/background traffic.
            # A policy session must not launch an unrestricted browser process.
            raise PolicyBlockedError("isolated_browser_runner_required")
        old_temp = {name: os.environ.get(name) for name in ("TEMP", "TMP", "TMPDIR")}
        try:
            from playwright.async_api import async_playwright
            self._playwright = await async_playwright().start()
            try:
                self._browser = await self._playwright.chromium.launch(
                    headless=self.headless,
                    args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"]
                )
            except Exception as launch_error:
                if "EPERM" not in str(launch_error) and "mkdtemp" not in str(launch_error):
                    raise
                await self._playwright.stop()
                self._playwright = None
                self._runtime_tmp = tempfile.TemporaryDirectory(
                    prefix="agenticscanner-playwright-", dir=Path.cwd()
                )
                for name in old_temp:
                    os.environ[name] = self._runtime_tmp.name
                self._playwright = await async_playwright().start()
                self._browser = await self._playwright.chromium.launch(
                    headless=self.headless,
                    args=["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"]
                )
        except ImportError:
            raise RuntimeError("Playwright not installed. Run: pip install playwright && playwright install chromium")
        finally:
            for name, value in old_temp.items():
                if value is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = value

    async def _new_context(self, url: str, **options):
        """Install request controls before any page can load or send credentials.
        
        Supports two modes:
        - Direct Playwright (legacy): Uses Playwright routing with guard
        - Isolated Runner (SAFE-1): Delegates to IsolatedBrowserRunner
        """
        if self._use_isolated:
            # In isolated mode, we don't create a context directly
            # The isolated runner manages its own context and handles
            # all network requests via page.route("**/*", ...) including
            # WebSocket blocking - no need for WebSocket routing here.
            if self._isolated_runner is None:
                raise RuntimeError("Isolated runner not initialized")
            # Return a mock context that delegates to the isolated runner
            return IsolatedContextProxy(self._isolated_runner, url)
        
        guard = self._request_guard
        if guard is not None:
            error = guard.check(url)
            if error:
                raise RuntimeError(f"BLOCKED by execution policy: {error}")
            options["service_workers"] = "block"
        await self._ensure_browser()
        context = await self._browser.new_context(**options)
        try:
            if guard is not None:
                # In legacy mode, we need WebSocket routing to block WebSocket connections
                if not callable(getattr(context, "route_web_socket", None)):
                    raise RuntimeError("Policy browser requires Playwright WebSocket routing support")

                async def block_socket(socket):
                    self.policy_denials.append("websocket_disabled")
                    await socket.close()

                async def guarded_route(route):
                    response = None
                    try:
                        error = guard.admit(route.request.url, route.request.method)
                        if error:
                            self.policy_denials.append(error)
                            await route.abort()
                            return
                        # Playwright routing alone does not re-check every redirect.
                        # Fetch one hop and never deliver a redirect to the browser.
                        response = await await_policy_io(
                            guard, lambda: route.fetch(max_redirects=0, max_retries=0))
                        error = guard.continuation_error()
                        if error and error != "paused":
                            self.policy_denials.append(error)
                            await route.abort()
                            return
                        if 300 <= response.status < 400:
                            self.policy_denials.append("redirect_disabled")
                            await route.abort()
                            return
                        else:
                            await route.fulfill(response=response)
                    except PolicyBlockedError as error:
                        self.policy_denials.append(error.reason)
                        await route.abort()
                    except Exception:
                        self.policy_denials.append("request_transport_error")
                        await route.abort()
                    finally:
                        if response is not None:
                            await response.dispose()

                await context.route("**/*", guarded_route)
                await context.route_web_socket("**/*", block_socket)
            return context
        except BaseException:
            await context.close()
            raise

    async def check_dom_xss_canary(self, url: str, canary: str) -> bool:
        """Check a console canary through the same guarded browser context."""
        context = await self._new_context(url)
        try:
            page = await context.new_page()
            console_logs = []
            page.on("console", lambda message: console_logs.append(message.text))
            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=self.timeout)
                await page.wait_for_timeout(2000)
            except Exception:
                return False
            return any(canary in message for message in console_logs)
        finally:
            await context.close()

    async def scan_page(self, url: str) -> dict:
        """
        Full page scan: render JS, intercept APIs, analyze forms/storage.
        Returns comprehensive page analysis.
        
        Supports two modes:
        - Direct Playwright (legacy): Uses Playwright directly
        - Isolated Runner (SAFE-1): Delegates to IsolatedBrowserRunner
        """
        if self._use_isolated:
            return await self._scan_page_isolated(url)
        
        self.api_calls = []
        self.js_errors = []

        context = await self._new_context(url,
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
            viewport={"width": 1920, "height": 1080},
        )
        await self._apply_auth(context, url)   # CRAWL-1: authenticate the render
        page = await context.new_page()

        # Intercept network requests
        page.on("request", lambda req: self._on_request(req))
        page.on("response", lambda resp: asyncio.ensure_future(self._on_response(resp)))
        page.on("pageerror", lambda err: self.js_errors.append(str(err)))

        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=self.timeout)
            await page.wait_for_timeout(2000)  # Extra wait for lazy-loaded content

            # Extract everything
            content = await page.content()
            forms = await self._extract_forms(page)
            links = await self._extract_links(page, url)
            inputs = await self._extract_inputs(page)
            storage = await self._check_storage(page)
            meta = await self._extract_meta(page)
            jwt_tokens = self._find_jwt_tokens(content, storage)
            api_endpoints = self._categorize_api_calls()
            frameworks = self._detect_frameworks(content)
            try:
                pp = (await self.check_prototype_pollution(url)).get("prototype_pollution", [])
            except Exception:
                pp = []
            try:
                _dc = await self.check_dom_clobbering(url)
            except Exception:
                _dc = {"dom_clobbering": [], "clobber_surface": 0}

            return {
                "url": url,
                "title": await page.title(),
                "content_length": len(content),
                "forms": forms,
                "links": links,
                "inputs": inputs,
                "storage": storage,
                "meta": meta,
                "jwt_tokens": jwt_tokens,
                "api_endpoints": api_endpoints,
                "js_errors": self.js_errors[:10],
                "frameworks": frameworks,
                "prototype_pollution": pp,
                "dom_clobbering": _dc.get("dom_clobbering", []),
                "clobber_surface": _dc.get("clobber_surface", 0),
                "total_api_calls": len(self.api_calls),
                "policy_denials": list(self.policy_denials),
            }
        except Exception as e:
            return {"url": url, "error": str(e), "policy_denials": list(self.policy_denials)}
        finally:
            await context.close()
    
    async def _scan_page_isolated(self, url: str) -> dict:
        """Scan page using isolated browser runner."""
        if self._isolated_runner is None:
            return {"url": url, "error": "Isolated runner not initialized", "policy_denials": []}
        
        # Execute scan via isolated runner
        result = await self._isolated_runner.execute(url, action="scan")
        
        if not result.success:
            return {"url": url, "error": result.error, "policy_denials": result.audit_trail}
        
        # Parse the result from the isolated runner
        try:
            scan_data = json.loads(result.stdout)
            # Add policy denials from audit trail
            scan_data["policy_denials"] = [entry.get("error", "") for entry in result.audit_trail if "error" in entry]
            return scan_data
        except Exception as e:
            return {"url": url, "error": f"Failed to parse isolated scan result: {e}", "policy_denials": []}

    async def check_prototype_pollution(self, url: str) -> dict:
        """Client-side prototype pollution — a real DOM check (execution-confirmed, not heuristic).
        Places __proto__ / constructor.prototype payloads in BOTH the query string AND the URL
        fragment (SPAs are hash-routed: a query gadget reads location.search, a hash gadget reads
        location.hash), then asks the BROWSER whether Object.prototype was actually polluted.
        
        Supports two modes:
        - Direct Playwright (legacy): Uses Playwright directly
        - Isolated Runner (SAFE-1): Delegates to IsolatedBrowserRunner
        """
        if self._use_isolated:
            return await self._check_prototype_pollution_isolated(url)
        
        ctx = await self._new_context(url)
        page = await ctx.new_page()
        canary = "ppz9x"
        sp = urlsplit(url)
        payloads = [f"__proto__[{canary}]={canary}v", f"constructor[prototype][{canary}]={canary}v"]
        tests = []
        # (a) query vectors — inserted BEFORE the fragment via urlsplit; blindly appending would land
        # the payload in location.hash for a '#/route' SPA URL and never reach location.search.
        for p in payloads:
            q = (sp.query + "&" + p) if sp.query else p
            tests.append(("query:" + p.split("[")[0], urlunsplit((sp.scheme, sp.netloc, sp.path, q, sp.fragment))))
        # (b) fragment vectors — hash-reading deep-merge gadgets (a large real-world PP class).
        for p in payloads:
            frag = (sp.fragment + "&" + p) if sp.fragment else p
            tests.append(("hash:" + p.split("[")[0], urlunsplit((sp.scheme, sp.netloc, sp.path, sp.query, frag))))
        hits = []
        try:
            for label, test in tests:
                try:
                    await page.goto(test, wait_until="domcontentloaded", timeout=self.timeout)
                    await page.wait_for_timeout(400)
                except Exception:
                    continue
                polluted = await page.evaluate(
                    "(c) => { try { return Object.prototype[c] === c + 'v'; } catch(e){ return false; } }",
                    canary)
                await page.evaluate("(c) => { try { delete Object.prototype[c]; } catch(e){} }", canary)
                if polluted:
                    hits.append({"vector": label, "url": test})
                    break
        finally:
            await ctx.close()
        return {"prototype_pollution": hits}
    
    async def _check_prototype_pollution_isolated(self, url: str) -> dict:
        """Check prototype pollution using isolated browser runner."""
        if self._isolated_runner is None:
            return {"prototype_pollution": [], "error": "Isolated runner not initialized"}
        
        # Execute prototype pollution check via isolated runner
        result = await self._isolated_runner.execute(url, action="prototype_pollution")
        
        if not result.success:
            return {"prototype_pollution": [], "error": result.error}
        
        try:
            return json.loads(result.stdout)
        except Exception as e:
            return {"prototype_pollution": [], "error": f"Failed to parse result: {e}"}

    async def check_dom_clobbering(self, url: str) -> dict:
        """DOM clobbering detection (execution-grounded, a real detector — not a payload template).
        Loads the page in a real browser and, in the LIVE DOM: (1) confirms named elements are exposed
        on the global namespace (injects a probe element and reads window[probe] -> Element), and
        (2) flags id/name elements whose identifier the page's OWN scripts read as an UNDECLARED global
        (no var/let/const and no `window.x =` writer) AND use near a sink (.innerHTML/.src/.href/eval/
        insertAdjacentHTML/setAttribute) — a genuine clobbering GADGET (exploitable once an HTML/markup
        injection point exists). Returns {dom_clobbering:[{name,element,evidence,url}], clobber_surface}.
        
        Supports two modes:
        - Direct Playwright (legacy): Uses Playwright directly
        - Isolated Runner (SAFE-1): Delegates to IsolatedBrowserRunner
        """
        if self._use_isolated:
            return await self._check_dom_clobbering_isolated(url)
        
        _JS = r"""() => {
  const out = {surface: 0, hits: [], probe: false};
  try {
    const p = document.createElement('a'); p.id = 'clbrprobezz'; p.setAttribute('name', 'clbrprobezz');
    document.body.appendChild(p);
    const w = window['clbrprobezz'];
    out.probe = (w instanceof Element) || (w && typeof w.length === 'number' && w.length > 0);
    p.remove();
  } catch (e) {}
  let code = '';
  try { for (const s of document.scripts) { code += '\n' + (s.textContent || ''); } } catch (e) {}
  const sinks = /(\.innerHTML|\.outerHTML|\.src\b|\.href\b|\.action\b|document\.write|eval\(|insertAdjacentHTML|setAttribute)/;
  const named = new Set();
  try {
    document.querySelectorAll('[id],[name]').forEach(el => {
      const n = el.id || el.getAttribute('name');
      if (n && /^[A-Za-z_$][\w$]*$/.test(n) && n.length >= 2) named.add(n);
    });
  } catch (e) {}
  out.surface = named.size;
  named.forEach(n => {
    try {
      const readG = new RegExp('(window\\.' + n + '\\b|document\\.' + n + '\\b|\\b' + n + '\\.(href|src|value|action|innerHTML))');
      const decl = new RegExp('((var|let|const)\\s+' + n + '\\b|window\\.' + n + '\\s*=|\\b' + n + '\\s*=[^=])');
      if (readG.test(code) && !decl.test(code)) {
        const m = code.match(readG);
        if (m) {
          const i = code.indexOf(m[0]);
          const win = code.slice(Math.max(0, i - 50), i + 120);
          if (sinks.test(win)) {
            const el = document.getElementById(n);
            out.hits.push({name: n, element: el ? el.tagName : 'named', evidence: win.replace(/\s+/g, ' ').slice(0, 140)});
          }
        }
      }
    } catch (e) {}
  });
  return out;
}"""
        ctx = await self._new_context(url)
        page = await ctx.new_page()
        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=self.timeout)
            await page.wait_for_timeout(500)
            res = await page.evaluate(_JS)
        except Exception:
            res = {"surface": 0, "hits": [], "probe": False}
        finally:
            await ctx.close()
        res = res if isinstance(res, dict) else {}
        hits = res.get("hits", []) or []
        for h in hits:
            if isinstance(h, dict):
                h["url"] = url
        return {"dom_clobbering": hits, "clobber_surface": res.get("surface", 0),
                "clobber_probe": res.get("probe", False)}
    
    async def _check_dom_clobbering_isolated(self, url: str) -> dict:
        """Check DOM clobbering using isolated browser runner."""
        if self._isolated_runner is None:
            return {"dom_clobbering": [], "clobber_surface": 0, "error": "Isolated runner not initialized"}
        
        # Execute DOM clobbering check via isolated runner
        result = await self._isolated_runner.execute(url, action="dom_clobbering")
        
        if not result.success:
            return {"dom_clobbering": [], "clobber_surface": 0, "error": result.error}
        
        try:
            return json.loads(result.stdout)
        except Exception as e:
            return {"dom_clobbering": [], "clobber_surface": 0, "error": f"Failed to parse result: {e}"}

    async def crawl_spa(self, base_url: str, max_pages: int = 15) -> dict:
        """Crawl a SPA by clicking links and buttons, capturing all routes.
        
        Supports two modes:
        - Direct Playwright (legacy): Uses Playwright directly
        - Isolated Runner (SAFE-1): Delegates to IsolatedBrowserRunner
        """
        if self._use_isolated:
            return await self._crawl_spa_isolated(base_url, max_pages)
        
        visited = set()
        pages_data = []
        to_visit = [base_url]

        context = await self._new_context(base_url,
            user_agent="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
        )
        await self._apply_auth(context, base_url)   # CRAWL-1: crawl the AUTHENTICATED surface
        page = await context.new_page()
        page.on("request", lambda req: self._on_request(req))

        while to_visit and len(visited) < max_pages:
            url = to_visit.pop(0)
            if url in visited:
                continue
            visited.add(url)

            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=self.timeout)
                await page.wait_for_timeout(1500)

                content = await page.content()
                links = await self._extract_links(page, base_url)
                forms = await self._extract_forms(page)

                pages_data.append({
                    "url": url,
                    "title": await page.title(),
                    "forms": forms,
                    "links_count": len(links),
                })

                for link in links:
                    parsed = urlparse(link)
                    base_parsed = urlparse(base_url)
                    if parsed.netloc == base_parsed.netloc and link not in visited:
                        to_visit.append(link)

            except Exception as e:
                logger.warning(f"[Browser] Failed to crawl {url}: {e}")

        await context.close()

        return {
            "base_url": base_url,
            "pages_crawled": len(pages_data),
            "pages_attempted": len(visited),
            "policy_denials": list(self.policy_denials),
            "pages": pages_data,
            "api_calls": self._categorize_api_calls(),
            "unique_endpoints": list(visited),
        }
    
    async def _crawl_spa_isolated(self, base_url: str, max_pages: int = 15) -> dict:
        """Crawl SPA using isolated browser runner."""
        if self._isolated_runner is None:
            return {"base_url": base_url, "error": "Isolated runner not initialized", "policy_denials": []}
        
        # Execute crawl via isolated runner
        result = await self._isolated_runner.execute(base_url, action="crawl", max_pages=max_pages)
        
        if not result.success:
            return {"base_url": base_url, "error": result.error, "policy_denials": result.audit_trail}
        
        try:
            crawl_data = json.loads(result.stdout)
            crawl_data["policy_denials"] = [entry.get("error", "") for entry in result.audit_trail if "error" in entry]
            return crawl_data
        except Exception as e:
            return {"base_url": base_url, "error": f"Failed to parse crawl result: {e}", "policy_denials": []}

    def _on_request(self, request):
        """Capture outgoing requests."""
        url = request.url
        if self._is_api_call(url, request.resource_type):
            self.api_calls.append({
                "url": url,
                "method": request.method,
                "resource_type": request.resource_type,
                "post_data": request.post_data[:500] if request.post_data else None,
                "headers": dict(request.headers),
            })

    async def _on_response(self, response):
        """Capture responses for API calls."""
        try:
            url = response.url
            for call in self.api_calls:
                if call["url"] == url and "status" not in call:
                    call["status"] = response.status
                    ct = response.headers.get("content-type", "")
                    call["content_type"] = ct
                    break
        except Exception:
            pass

    def _is_api_call(self, url: str, resource_type: str) -> bool:
        """Detect if request is an API call."""
        if resource_type in ("xhr", "fetch", "websocket"):
            return True
        api_patterns = ["/api/", "/v1/", "/v2/", "/graphql", "/rest/", "/json", ".json"]
        return any(p in url.lower() for p in api_patterns)

    async def _extract_forms(self, page) -> list[dict]:
        """Extract all forms with their inputs."""
        return await page.evaluate("""() => {
            return Array.from(document.querySelectorAll('form')).map(form => ({
                action: form.action || '',
                method: form.method || 'GET',
                id: form.id || '',
                inputs: Array.from(form.querySelectorAll('input, textarea, select')).map(inp => ({
                    name: inp.name || '',
                    type: inp.type || 'text',
                    value: inp.value || '',
                    id: inp.id || '',
                    required: inp.required,
                    placeholder: inp.placeholder || '',
                })),
                has_csrf_token: !!form.querySelector('input[name*="csrf"], input[name*="token"], input[name*="_token"]'),
            }));
        }""")

    async def _extract_links(self, page, base_url: str) -> list[str]:
        """Extract all navigable links."""
        raw_links = await page.evaluate("""() => {
            const links = new Set();
            document.querySelectorAll('a[href]').forEach(a => links.add(a.href));
            document.querySelectorAll('[onclick], [data-href], [data-url]').forEach(el => {
                const href = el.getAttribute('data-href') || el.getAttribute('data-url');
                if (href) links.add(href);
            });
            return [...links];
        }""")
        parsed_base = urlparse(base_url)
        return [l for l in raw_links if urlparse(l).netloc == parsed_base.netloc and not l.endswith(('.css', '.js', '.png', '.jpg', '.gif', '.ico', '.svg', '.woff', '.woff2'))]

    async def _extract_inputs(self, page) -> list[dict]:
        """Extract all input fields (including outside forms)."""
        return await page.evaluate("""() => {
            return Array.from(document.querySelectorAll('input, textarea, select')).map(inp => ({
                name: inp.name || '',
                type: inp.type || 'text',
                id: inp.id || '',
                form: inp.form ? inp.form.id : 'none',
                value: inp.value || '',
            })).filter(i => i.name || i.id);
        }""")

    async def _check_storage(self, page) -> dict:
        """Check localStorage and sessionStorage for sensitive data."""
        return await page.evaluate("""() => {
            const result = {localStorage: {}, sessionStorage: {}, cookies: document.cookie};
            try {
                for (let i = 0; i < localStorage.length; i++) {
                    const key = localStorage.key(i);
                    result.localStorage[key] = localStorage.getItem(key).substring(0, 200);
                }
            } catch(e) {}
            try {
                for (let i = 0; i < sessionStorage.length; i++) {
                    const key = sessionStorage.key(i);
                    result.sessionStorage[key] = sessionStorage.getItem(key).substring(0, 200);
                }
            } catch(e) {}
            return result;
        }""")

    async def _extract_meta(self, page) -> dict:
        """Extract page metadata."""
        return await page.evaluate("""() => {
            const meta = {};
            document.querySelectorAll('meta').forEach(m => {
                const name = m.getAttribute('name') || m.getAttribute('property') || '';
                if (name) meta[name] = m.content || '';
            });
            meta['generator'] = document.querySelector('meta[name=generator]')?.content || '';
            return meta;
        }""")

    def _find_jwt_tokens(self, content: str, storage: dict) -> list[dict]:
        """Find JWT tokens in page content and storage."""
        jwt_pattern = r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+'
        tokens = []
        seen = set()

        # Search in storage
        for store_type in ["localStorage", "sessionStorage"]:
            for key, val in storage.get(store_type, {}).items():
                for match in re.findall(jwt_pattern, str(val)):
                    if match not in seen:
                        seen.add(match)
                        tokens.append({"token": match[:80] + "...", "source": f"{store_type}.{key}", "full_token": match})

        # Search in cookies
        for match in re.findall(jwt_pattern, storage.get("cookies", "")):
            if match not in seen:
                seen.add(match)
                tokens.append({"token": match[:80] + "...", "source": "cookie", "full_token": match})

        # Search in page content (limited)
        for match in re.findall(jwt_pattern, content[:50000]):
            if match not in seen:
                seen.add(match)
                tokens.append({"token": match[:80] + "...", "source": "page_content", "full_token": match})

        return tokens

    def _categorize_api_calls(self) -> list[dict]:
        """Categorize captured API calls."""
        unique = {}
        for call in self.api_calls:
            key = f"{call['method']}:{urlparse(call['url']).path}"
            if key not in unique:
                unique[key] = {
                    "method": call["method"],
                    "url": call["url"],
                    "path": urlparse(call["url"]).path,
                    "has_auth": any(h in call.get("headers", {}) for h in ["authorization", "x-auth-token", "x-api-key"]),
                    "content_type": call.get("content_type", ""),
                    "count": 0,
                }
            unique[key]["count"] += 1
        return list(unique.values())

    def _detect_frameworks(self, content: str) -> list[str]:
        """Detect frontend frameworks."""
        frameworks = []
        checks = {
            "React": ["__NEXT_DATA__", "react-root", "_reactRootContainer", "data-reactroot"],
            "Vue.js": ["__vue__", "v-cloak", "data-v-", "Vue.config"],
            "Angular": ["ng-version", "ng-app", "_nghost", "ng-controller"],
            "Svelte": ["__svelte", "svelte-"],
            "jQuery": ["jquery", "jQuery"],
            "Bootstrap": ["bootstrap"],
            "Tailwind": ["tailwind"],
            "Next.js": ["__NEXT_DATA__", "_next/"],
            "Nuxt.js": ["__NUXT__", "_nuxt/"],
        }
        for name, patterns in checks.items():
            if any(p in content for p in patterns):
                frameworks.append(name)
        return frameworks

    async def close(self):
        """Close browser."""
        browser, self._browser = self._browser, None
        playwright, self._playwright = self._playwright, None
        try:
            if browser:
                await browser.close()
        finally:
            if playwright:
                await playwright.stop()
            runtime_tmp = getattr(self, "_runtime_tmp", None)
            if runtime_tmp is not None:
                runtime_tmp.cleanup()
                self._runtime_tmp = None


class AuthTester:
    """JWT and authentication flow vulnerability tester."""

    def test_jwt(self, token: str) -> list[dict]:
        """Test JWT token for vulnerabilities."""
        findings = []
        try:
            import base64
            parts = token.split(".")
            if len(parts) != 3:
                return [{"severity": "info", "title": "Invalid JWT format", "description": f"Token has {len(parts)} parts instead of 3"}]

            # Decode header
            header_b64 = parts[0] + "=" * (4 - len(parts[0]) % 4)
            header = json.loads(base64.urlsafe_b64decode(header_b64))

            # Decode payload
            payload_b64 = parts[1] + "=" * (4 - len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))

            # Check none algorithm
            alg = header.get("alg", "")
            if alg.lower() in ("none", ""):
                findings.append({
                    "severity": "critical",
                    "category": "jwt",
                    "title": "JWT None Algorithm Accepted",
                    "description": f"Token uses algorithm '{alg}' — signature verification may be bypassed",
                })

            # Check weak HS256 with common secrets
            if alg.startswith("HS"):
                try:
                    import hmac, hashlib as hl
                    common_secrets = ["secret", "password", "123456", "jwt_secret", "key",
                                     "supersecret", "changeme", "test", "admin"]
                    for secret in common_secrets:
                        signing_input = f"{parts[0]}.{parts[1]}".encode()
                        expected_sig = base64.urlsafe_b64encode(
                            hmac.new(secret.encode(), signing_input, hl.sha256).digest()
                        ).rstrip(b"=").decode()
                        if expected_sig == parts[2]:
                            findings.append({
                                "severity": "critical",
                                "category": "jwt",
                                "title": f"JWT Weak Secret: '{secret}'",
                                "description": f"Token signed with weak secret '{secret}'. Full compromise possible.",
                            })
                            break
                except Exception:
                    pass

            # Check expiration
            import time as _time
            exp = payload.get("exp")
            if exp:
                if exp < _time.time():
                    findings.append({
                        "severity": "medium",
                        "category": "jwt",
                        "title": "JWT Token Expired But Accepted",
                        "description": f"Token expired at {exp}, still being used",
                    })
            else:
                findings.append({
                    "severity": "medium",
                    "category": "jwt",
                    "title": "JWT Missing Expiration",
                    "description": "Token has no 'exp' claim — never expires",
                })

            # Check sensitive data in payload
            sensitive_keys = ["password", "passwd", "secret", "ssn", "credit_card", "cc"]
            for key in payload:
                if key.lower() in sensitive_keys:
                    findings.append({
                        "severity": "high",
                        "category": "jwt",
                        "title": f"JWT Contains Sensitive Data: {key}",
                        "description": f"Token payload contains '{key}' field",
                    })

        except Exception as e:
            findings.append({"severity": "info", "title": "JWT Parse Error", "description": str(e)})

        return findings
