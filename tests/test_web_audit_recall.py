"""Recall (true-positive) tests for the DEEPENED ActiveAuditor detectors in core/web_audit.py.

Each test wires the real ActiveAuditor to a `VulnServer` mock HttpClient that reproduces the EXACT
confirmation signal each detector's oracle looks for — a server-executed `id`, an evaluated template
product, /etc/passwd contents, cloud-metadata fields, a SQL error, a verbatim-surviving XSS breakout —
and asserts the detector CONFIRMS the vuln. This proves the deepened logic works end-to-end against a
vulnerable target (not merely that it imports), with zero network/live-host dependency.

The mock never returns a WAF-block signature, so _send_evasive's retry path is not exercised here (that
path is covered by test_web_hardening). Confirmation here rides on each detector's primary oracle.
"""
import re
import base64
import asyncio
from urllib.parse import urlparse, parse_qsl, unquote

import pytest

from agenticscanner.scanners.web_audit import (
    ActiveAuditor, HttpClient, Request, Response, InsertionPoint,
    enumerate_insertion_points, parse_links_and_forms,
)


def test_multipart_form_mutation_reaches_http_transport():
    import httpx
    from email import policy
    from email.parser import BytesParser

    html = """
        <form action="/upload" method="post" enctype="multipart/form-data">
          <input name="title" value="original"><input name="tag" value="one">
          <input name="tag" value="two"><input type="file" name="upload">
          <input type="hidden" name="csrf_token" value="abc+123">
        </form>
    """
    _, forms = parse_links_and_forms("http://lab.test/page", html)
    request = forms[0]
    point = next(p for p in enumerate_insertion_points(request) if p.name == "title")

    async def run():
        calls = []
        def receive(req):
            calls.append(req.method)
            if req.method == "GET":
                assert req.url.path == "/page"
                return httpx.Response(200, text=html.replace("abc+123", "fresh+token"))
            envelope = b"Content-Type: " + req.headers["content-type"].encode() + b"\r\n\r\n"
            message = BytesParser(policy=policy.default).parsebytes(envelope + req.content)
            parts = list(message.iter_parts())
            fields = [(part.get_param("name", header="content-disposition"), part.get_payload())
                      for part in parts if not part.get_filename()]
            assert fields == [("title", "changed"), ("tag", "one"), ("tag", "two"), ("csrf_token", "fresh+token")]
            assert parts[-1].get_param("name", header="content-disposition") == "upload"
            assert parts[-1].get_filename() == "scanner-probe.txt"
            assert parts[-1].get_payload(decode=True) == b"agenticscanner form probe\n"
            assert req.method == "POST" and req.url.path == "/upload"
            return httpx.Response(200)

        client = HttpClient(default_headers={"content-type": "application/json"})
        client._sem = asyncio.Semaphore(1)
        async with httpx.AsyncClient(transport=httpx.MockTransport(receive)) as transport:
            client._client = transport
            assert (await client.send(point.mutate("changed"))).status == 200
            assert calls == ["GET", "POST"]

    asyncio.run(run())


def test_protected_form_does_not_submit_stale_token_if_refresh_fails():
    import httpx
    request = Request("POST", "http://lab.test/submit", body="csrf=stale&q=probe",
                      content_type="form", form_source="http://lab.test/form")

    async def run():
        def receive(req):
            assert req.method == "GET"
            return httpx.Response(302, headers={"Location": "http://outside.test/login"})

        client = HttpClient()
        client._sem = asyncio.Semaphore(1)
        async with httpx.AsyncClient(transport=httpx.MockTransport(receive)) as transport:
            client._client = transport
            response = await client.send(request)
            assert response.status == 0 and "refresh" in response.error

    asyncio.run(run())

PASSWD = ("root:x:0:0:root:/root:/bin/bash\n"
          "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n")
ID_OUT = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"
AWS_META = '{"instance-id":"i-0abc123","ami-id":"ami-0def456","accountId":"111122223333","privateIp":"10.0.0.7"}'

_TPL_SIGILS = ("{{", "${", "#{", "<%", "%{", "[[", "*{", "@(", "{%", "~{", "${{")
_XSS_MARK = re.compile(r"<\s*/?\s*(svg|img|script|iframe|body|details|marquee|a|math|style)\b"
                       r"|javascript:|on(?:error|load|click|mouseover)\s*=", re.I)


class VulnServer:
    """A deliberately-vulnerable origin: every injected input flows into every sink. Branch order
    matters — the most structurally-specific sinks are checked before the generic reflect, so a
    class-specific payload is answered the way that vulnerable sink would answer it."""

    def __init__(self):
        self.hits = 0

    def _inj(self, req: Request) -> str:
        vals = []
        p = urlparse(req.url)
        vals += [v for _, v in parse_qsl(p.query, keep_blank_values=True)]
        # also the twice-unquoted raw query so %252f / %00 traversal forms normalise
        vals.append(unquote(unquote(p.query)))
        if req.body:
            try:
                vals += [v for _, v in parse_qsl(req.body, keep_blank_values=True)]
            except Exception:
                vals.append(req.body)
        for hk, hv in (req.headers or {}).items():
            if hk.lower() in ("cookie", "referer", "x-forwarded-for"):
                vals.append(hv)
        return " ".join(v for v in vals if v)

    async def send(self, req: Request, follow_redirects=None) -> Response:
        self.hits += 1
        v = self._inj(req)
        dec = unquote(unquote(v)).replace("\x00", "")
        low = dec.lower()
        H = {"content-type": "text/html; charset=utf-8"}

        def R(text, status=200, headers=None):
            return Response(status=status, headers=headers or H, text=text, url=req.url,
                            elapsed_ms=5.0, first_status=status)

        # 1) XSS — reflect the injected value VERBATIM into an HTML text sink (no encoding).
        if _XSS_MARK.search(dec):
            return R(f"<html><body><h1>Results</h1><p>Results for: {v}</p></body></html>")

        # 2) SSTI — a template sink that EVALUATES expressions (returns only the computed output,
        #    never the literal template, so the detector's reflection guards pass).
        if any(s in dec for s in _TPL_SIGILS):
            # per-engine RCE gadget running `id`
            if re.search(r"\bid\b", dec) and re.search(
                    r"popen|system|exec|runtime|process|os\.|subprocess|read\(|import|globals|"
                    r"getclass|lookup|freemarker|new\s|\.call|open\(|passthru|shell", low):
                return R(ID_OUT)
            # arithmetic executed in a shell: echo $((A+B))
            m = re.search(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)", dec)
            if m:
                return R(str(int(m.group(1)) + int(m.group(2))))
            # computed math A*B inside a template sigil
            m = re.search(r"(\d{3,7})\s*\*\s*(\d{3,7})", dec)
            if m:
                return R(str(int(m.group(1)) * int(m.group(2))))
            return R("<html><body>template ok</body></html>")   # sigil but nothing evaluable

        # 3) OS command injection — a shell sink. Layer-1 `id`, then the nested-echo marker.
        if re.search(r"[;|&\n]\s*id\b", dec) or "$(id" in dec or "`id" in dec or "& id" in dec:
            return R(f"<html><body>ping stats {ID_OUT}</body></html>")
        # reflection-proof echo marker: a nested $(echo A)$(echo B)... produces a CONTIGUOUS glued
        # token the literal payload never contains. Emulate the shell gluing the echoed canaries.
        mg = re.findall(r"echo\s+([A-Za-z0-9]+)", dec)
        if len(mg) >= 2:
            return R("<html><body>" + "".join(mg) + "</body></html>")

        # 4) LFI / path traversal — a file-read sink.
        if "php://filter" in low and "resource=" in low and "passwd" in low:
            return R("<pre>" + base64.b64encode(PASSWD.encode()).decode() + "</pre>")
        if re.search(r"etc[/\\]+passwd", dec):
            return R(PASSWD)

        # 5) SSRF — a URL-fetch sink that returns FETCHED content (cloud metadata / local file).
        if "169.254.169.254" in dec or "169.254.169.254" in v:
            return R(AWS_META, headers={"content-type": "application/json"})
        if "file:///etc/passwd" in low:
            return R(PASSWD)

        # 6) SQLi — an unsanitised query sink that surfaces the DB error on a broken quote.
        if re.search(r"['\"\\]", v) and not any(s in dec for s in _TPL_SIGILS):
            return R("<html><body>Database error: You have an error in your SQL syntax; check the "
                     "manual that corresponds to your MySQL server version near \"'\"</body></html>")

        # default — benign, but still REFLECTS the value so XSS phase-1 canary discovery works.
        return R(f"<html><body><h1>Results</h1><p>Results for: {v}</p></body></html>")


class SafeServer:
    """A properly-hardened origin: it REFLECTS input but HTML-escapes it, never surfaces a DB error,
    never executes shells/templates, never reads files or fetches URLs. Every structural detector must
    stay silent against it — this is the false-positive guard."""

    def __init__(self):
        self.hits = 0

    async def send(self, req: Request, follow_redirects=None) -> Response:
        self.hits += 1
        p = urlparse(req.url)
        vals = [v for _, v in parse_qsl(p.query, keep_blank_values=True)]
        if req.body:
            try:
                vals += [v for _, v in parse_qsl(req.body, keep_blank_values=True)]
            except Exception:
                pass
        import html as _h
        safe = " ".join(_h.escape(v) for v in vals)
        body = f"<html><body><h1>Results</h1><p>Results for: {safe}</p></body></html>"
        return Response(status=200, headers={"content-type": "text/html; charset=utf-8"},
                        text=body, url=req.url, elapsed_ms=5.0, first_status=200)


def _mk(kind="query", name="q", original="hello", url=None):
    url = url or f"http://target.test/app?{name}={original}"
    base = Request(method="GET", url=url)
    return InsertionPoint(kind=kind, name=name, base=base, original=original)


def _auditor():
    return ActiveAuditor(VulnServer(), oob=None, time_checks=False)


def _baseline(text="<html><body>welcome, search below</body></html>"):
    return Response(status=200, headers={"content-type": "text/html"}, text=text,
                    url="http://target.test/app?q=hello", elapsed_ms=5.0, first_status=200)


def _run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


# ───────────────────────────── recall tests ─────────────────────────────

def test_sqli_error_based_confirms():
    aa = _auditor()
    f = _run(aa._sqli(_mk(name="id", original="1"), _baseline()))
    assert f, "SQLi error-based should confirm on a broken-quote DB error"
    assert f[0].category == "sqli"
    assert f[0].verified
    assert "sql" in f[0].evidence.lower()


def test_xss_reflected_text_context_confirms():
    aa = _auditor()
    f = _run(aa._xss(_mk(name="q", original="hi"), _baseline()))
    assert f, "reflected XSS should confirm: breakout survives unencoded in HTML text context"
    assert any(x.category == "xss" and x.verified and x.technique.startswith("reflected")
               for x in f), [x.to_dict() for x in f]


def test_lfi_traversal_passwd_confirms():
    aa = _auditor()
    f = _run(aa._lfi(_mk(name="file", original="home.txt"), _baseline()))
    assert f, "LFI should confirm via /etc/passwd signature (php filter base64 or raw traversal)"
    assert f[0].category == "lfi" and f[0].verified


def test_ssti_math_and_rce_confirm():
    aa = _auditor()
    f = _run(aa._ssti(_mk(name="name", original="world"), _baseline()))
    assert f, "SSTI should confirm by computed template math (cross-verified)"
    cats = {x.category for x in f}
    assert cats & {"ssti", "rce"}, [x.to_dict() for x in f]
    assert any(x.verified for x in f)


def test_cmdi_inband_id_confirms():
    aa = _auditor()
    f = _run(aa._cmdi(_mk(name="host", original="127.0.0.1"), _baseline()))
    assert f, "command injection should confirm via in-band `id` output"
    assert f[0].category == "rce" and f[0].verified
    assert "uid=" in f[0].evidence


def test_ssrf_cloud_metadata_confirms():
    aa = _auditor()
    ip = _mk(name="url", original="http://example.com/logo.png",
             url="http://target.test/fetch?url=http://example.com/logo.png")
    f = _run(aa._ssrf_inband(ip, _baseline()))
    assert f, "SSRF should confirm by fetching cloud metadata absent from baseline"
    assert f[0].category == "ssrf" and f[0].verified
    assert "metadata" in f[0].technique


def test_no_false_positive_against_hardened_server():
    """Against a hardened server that escapes reflections and never errors/executes, EVERY structural
    detector must stay silent — payloads are sent but no oracle fires (reflection-proof, not reflection-
    driven)."""
    aa = ActiveAuditor(SafeServer(), oob=None, time_checks=False)
    b = _baseline()
    for name, orig in (("id", "1"), ("q", "hello"), ("file", "home.txt"), ("name", "world")):
        ip = _mk(name=name, original=orig)
        assert _run(aa._sqli(ip, b)) == [], f"SQLi FP on {name}"
        assert _run(aa._lfi(ip, b)) == [], f"LFI FP on {name}"
        assert _run(aa._cmdi(ip, b)) == [], f"CMDi FP on {name}"
        assert _run(aa._ssti(ip, b)) == [], f"SSTI FP on {name}"
        # XSS must not fire when the breakout is HTML-escaped at the sink
        assert _run(aa._xss(ip, b)) == [], f"XSS FP on {name}"


# ───────────────── deepened open-redirect + CRLF (god-tier) ─────────────────

class _RedirVulnServer:
    """Vulnerable open-redirect origin: 302s to the user-supplied destination verbatim."""
    async def send(self, req, follow_redirects=None):
        q = dict(parse_qsl(urlparse(req.url).query, keep_blank_values=True))
        dest = q.get("redirect", "")
        return Response(status=302, headers={"location": dest}, text="", url=req.url, first_status=302)


class _SafeRedirServer:
    """Hardened: ignores the param, always redirects same-origin, and only REFLECTS the raw value in
    the body (must NOT trigger the host-based oracle)."""
    async def send(self, req, follow_redirects=None):
        q = dict(parse_qsl(urlparse(req.url).query, keep_blank_values=True))
        return Response(status=302, headers={"location": "/dashboard"},
                        text=f"<a href=\"{q.get('redirect','')}\">back</a>", url=req.url, first_status=302)


class _CrlfVulnServer:
    """Vulnerable: splits on CRLF in the param and emits the injected header / Set-Cookie."""
    async def send(self, req, follow_redirects=None):
        dec = unquote(unquote(urlparse(req.url).query))
        hdrs = {"content-type": "text/html"}
        m = re.search(r'(x-crlf-\w+):\s*(inj\w+)', dec)
        if m:
            hdrs[m.group(1).lower()] = m.group(2)
        m2 = re.search(r'Set-Cookie:\s*(crlf\w+=1)', dec)
        if m2:
            hdrs["set-cookie"] = m2.group(1)
        return Response(status=200, headers=hdrs, text="ok", url=req.url, first_status=200)


class _SafeCrlfServer:
    """Hardened: strips CR/LF and only reflects the value in the body — no injected header appears."""
    async def send(self, req, follow_redirects=None):
        q = dict(parse_qsl(urlparse(req.url).query, keep_blank_values=True))
        safe = (q.get("q", "") or "").replace("\r", "").replace("\n", "")
        return Response(status=200, headers={"content-type": "text/html"},
                        text=f"<p>{safe}</p>", url=req.url, first_status=200)


def test_open_redirect_confirms_off_site_host():
    aa = ActiveAuditor(_RedirVulnServer(), oob=None, time_checks=False)
    ip = _mk(kind="query", name="redirect", original="/home", url="http://t/go?redirect=/home")
    f = _run(aa._open_redirect(ip, _baseline()))
    assert f, "open redirect should confirm when Location resolves to the attacker host"
    assert f[0].category == "open_redirect" and f[0].verified


def test_open_redirect_no_fp_on_same_origin_reflection():
    aa = ActiveAuditor(_SafeRedirServer(), oob=None, time_checks=False)
    ip = _mk(kind="query", name="redirect", original="/home", url="http://t/go?redirect=/home")
    assert _run(aa._open_redirect(ip, _baseline())) == [], "same-origin 302 + body reflection is not open redirect"


def test_crlf_confirms_injected_response_header():
    aa = ActiveAuditor(_CrlfVulnServer(), oob=None, time_checks=False)
    ip = _mk(kind="query", name="q", original="1", url="http://t/p?q=1")
    f = _run(aa._crlf(ip, _baseline()))
    assert f, "CRLF should confirm when the injected canary header reaches the response headers"
    assert f[0].category == "crlf" and f[0].verified


def test_crlf_no_fp_when_stripped():
    aa = ActiveAuditor(_SafeCrlfServer(), oob=None, time_checks=False)
    ip = _mk(kind="query", name="q", original="1", url="http://t/p?q=1")
    assert _run(aa._crlf(ip, _baseline())) == [], "no CRLF when CR/LF stripped and only reflected in body"


# ───────────────── deepened XXE (god-tier, engine _xxe) ─────────────────

class _XxeVulnServer:
    """Vulnerable XML parser: resolves external entities (and XInclude) that read local files."""
    async def send(self, req, follow_redirects=None):
        body = req.body or ""
        if ("SYSTEM" in body or "xi:include" in body):
            low = body.lower()
            if "win.ini" in low:
                return Response(status=200, headers={"content-type": "application/xml"},
                                text="<d>[extensions]\n[fonts]</d>", url=req.url, first_status=200)
            if "passwd" in low or "base64" in low:
                # base64 vector → return the base64 of passwd; plain vectors → raw passwd
                if "base64" in low:
                    blob = base64.b64encode(b"root:x:0:0:root:/root:/bin/bash\n").decode()
                    return Response(status=200, headers={"content-type": "application/xml"},
                                    text=f"<d>{blob}</d>", url=req.url, first_status=200)
                return Response(status=200, headers={"content-type": "application/xml"},
                                text="<d>root:x:0:0:root:/root:/bin/bash</d>", url=req.url, first_status=200)
        return Response(status=200, headers={"content-type": "application/xml"},
                        text="<d>ok</d>", url=req.url, first_status=200)


class _SafeXmlServer:
    """Hardened XML endpoint: never resolves entities, just echoes a fixed doc."""
    async def send(self, req, follow_redirects=None):
        return Response(status=200, headers={"content-type": "application/xml"},
                        text="<d>ok</d>", url=req.url, first_status=200)


def test_xxe_confirms_file_disclosure():
    aa = ActiveAuditor(_XxeVulnServer(), oob=None, time_checks=False)
    ip = _mk(kind="body", name="xml", original="", url="http://t/api/xml")
    f = _run(aa._xxe(ip, _baseline()))
    assert f, "XXE should confirm when an external entity discloses /etc/passwd absent from baseline"
    assert f[0].category == "xxe" and f[0].verified


def test_xxe_no_fp_on_hardened_endpoint():
    aa = ActiveAuditor(_SafeXmlServer(), oob=None, time_checks=False)
    ip = _mk(kind="body", name="xml", original="", url="http://t/api/xml")
    assert _run(aa._xxe(ip, _baseline())) == [], "no XXE when entities are not resolved"


def test_xxe_no_fp_when_signatures_already_in_baseline():
    # If the page NATURALLY shows the file signatures (docs/CTF hint), XXE must NOT fire. The guard is
    # PER-signature, so the baseline must contain every signature the vulnerable server would disclose
    # (passwd AND win.ini markers) for the check to stay silent.
    aa = ActiveAuditor(_XxeVulnServer(), oob=None, time_checks=False)
    ip = _mk(kind="body", name="xml", original="", url="http://t/api/xml")
    b = _baseline(text="<html>docs: root:x:0:0:root:/root:/bin/bash ... [extensions] [fonts]</html>")
    assert _run(aa._xxe(ip, b)) == [], "signatures already in baseline must suppress the XXE finding"


# ───────────────── deepened SSI (computed-sum + #exec id RCE) ─────────────────

class _SsiVulnServer:
    """Vulnerable SSI: evaluates <!--#exec cmd="expr A + B"--> and <!--#exec cmd="id"-->."""
    async def send(self, req, follow_redirects=None):
        dec = unquote(unquote(urlparse(req.url).query))
        m = re.search(r'expr (\d+) \+ (\d+)', dec)
        if m:
            return Response(status=200, headers={"content-type": "text/html"},
                            text=f"<p>{int(m.group(1)) + int(m.group(2))}</p>", url=req.url, first_status=200)
        if 'cmd="id"' in dec:
            return Response(status=200, headers={"content-type": "text/html"},
                            text="<p>uid=33(www-data) gid=33(www-data) groups=33(www-data)</p>",
                            url=req.url, first_status=200)
        return Response(status=200, headers={"content-type": "text/html"}, text="<p>ok</p>",
                        url=req.url, first_status=200)


def test_ssi_confirms_computed_exec():
    aa = ActiveAuditor(_SsiVulnServer(), oob=None, time_checks=False)
    ip = _mk(kind="query", name="q", original="1", url="http://t/p?q=1")
    f = _run(aa._ssi(ip, _baseline()))
    assert f, "SSI should confirm when an #exec directive is evaluated server-side"
    assert f[0].category == "ssi" and f[0].verified


def test_ssi_no_fp_on_reflection():
    # SafeServer HTML-escapes/echoes the literal payload — the computed sum never appears.
    aa = ActiveAuditor(SafeServer(), oob=None, time_checks=False)
    ip = _mk(kind="query", name="q", original="1", url="http://t/p?q=1")
    assert _run(aa._ssi(ip, _baseline())) == [], "literal reflection must not confirm SSI"


# ───────────────── render-free API/endpoint discovery ─────────────────

def test_harvest_endpoints_from_js():
    from agenticscanner.scanners.web_audit import harvest_endpoints
    body = '''
      fetch("/api/users?id=1"); axios.get('/rest/user/login');
      const gql = "/graphql"; img.src = "/static/logo.png";
      load("/v2/products"); x = '/assets/app.js'; q = "/search?term=abc";
      bundle = "/api/config.js"; page = "/catalog?productId=3";
    '''
    got = harvest_endpoints("https://t/", body)
    assert "https://t/api/users?id=1" in got
    assert "https://t/rest/user/login" in got
    assert "https://t/graphql" in got
    assert "https://t/v2/products" in got
    assert "https://t/search?term=abc" in got
    assert "https://t/catalog?productId=3" in got          # path with a query
    assert not any("logo.png" in u for u in got)           # static asset skipped
    assert not any(u.endswith("app.js") for u in got)      # static asset skipped
    assert not any("config.js" in u for u in got)          # /api/*.js is still static -> skipped


def test_harvest_endpoints_empty_and_safe():
    from agenticscanner.scanners.web_audit import harvest_endpoints
    assert harvest_endpoints("https://t/", "") == []
    assert harvest_endpoints("https://t/", "<html>no endpoints here</html>") == []


# ───────────────── time-based SQLi: confirm clean sleep, reject jitter ─────────────────

def _extract_sleep_d(q):
    for pat in (r'sleep\((\d+)\)', r'pg_sleep\((\d+)\)', r"delay\s*'0:0:(\d+)'",
                r"receive_message\([^,]+,\s*(\d+)\)"):
        m = re.search(pat, q, re.I)
        if m:
            return int(m.group(1))
    return 0


class _TimeSqlServer:
    """Vulnerable: a SLEEP(d)/pg_sleep(d)/WAITFOR DELAY d in the query delays the response by ~d
    seconds over a LOW-jitter baseline — exactly what a genuine time-based SQLi looks like."""
    def __init__(self, base_ms=180.0):
        self.base_ms = base_ms

    async def send(self, req, follow_redirects=None):
        d = _extract_sleep_d(unquote(unquote(urlparse(req.url).query)))
        return Response(status=200, headers={"content-type": "text/html"}, text="<html>ok</html>",
                        url=req.url, elapsed_ms=self.base_ms + d * 1000.0, first_status=200)


class _JitterServer:
    """A NON-vulnerable but HIGH-JITTER host (e.g. a slow shared dyno): response time swings by
    multiple seconds regardless of any payload. The jitter pre-gate must skip time-based here so the
    swings never masquerade as an injected sleep (the Juice-Shop/Heroku false-positive cluster)."""
    def __init__(self):
        self.i = 0

    async def send(self, req, follow_redirects=None):
        self.i += 1
        swing = (self.i % 3) * 1400.0   # 0ms, 1400ms, 2800ms -> control spread > 1500ms
        return Response(status=200, headers={"content-type": "text/html"}, text="<html>ok</html>",
                        url=req.url, elapsed_ms=150.0 + swing, first_status=200)


def test_sqli_time_based_confirms_clean_sleep():
    aa = ActiveAuditor(_TimeSqlServer(), oob=None, time_checks=True)
    ip = _mk(kind="query", name="id", original="1", url="http://t/p?id=1")
    f = _run(aa._sqli(ip, _baseline()))
    assert f, "clean proportional sleep should confirm time-based SQLi"
    assert f[0].category == "sqli" and f[0].verified
    assert "time-based" in f[0].technique or "stacked" in f[0].technique


def test_sqli_time_based_rejects_jitter():
    # High-jitter target with NO real sleep: the pre-gate (control spread > 1.5s) must skip time-based
    # entirely, so no phantom SQLi is reported. This is the Juice-Shop/Heroku FP that 14 findings hit.
    aa = ActiveAuditor(_JitterServer(), oob=None, time_checks=True)
    ip = _mk(kind="query", name="id", original="1", url="http://t/p?id=1")
    assert _run(aa._sqli(ip, _baseline())) == [], "jittery host must NOT produce a time-based SQLi FP"
