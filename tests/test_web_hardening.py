"""
Regression tests for the web-layer hardening pass:

- Auth-aware central ``_curl`` builder injects the session cookie jar + auth
  headers into every web request (fixes the old split where most curl calls ran
  unauthenticated).
- ``_summarize_web_surface`` maps forms + parameterized URLs.
- Deterministic ``crawl_and_extract_params`` crawler (BFS, skips logout/assets).
- CSRF false-positive fix (GET/search forms and token-bearing forms are clean;
  only unprotected state-changing POST forms are flagged) and its engine-side
  auto-detection.
- IDOR false-positive fix (uniform responses are clean; only multiple distinct
  200 objects are a candidate).

All offline — no HTTP/SSH. Heavy optional deps are stubbed the same way the
other integration test modules do it.
"""
import re
import sys
from unittest.mock import MagicMock

# ── Stub heavy optional deps so agentic_pentest imports without them ──
_STUB_NAMES = [
    "pydantic", "aiohttp", "psutil", "paramiko", "paramiko.ssh_exception",
    "paramiko.RSAKey", "langchain_core", "langchain_core.language_models",
    "langchain_core.messages", "langchain_openai", "langchain_groq",
    "langchain_google_genai", "langchain_community", "langchain_community.chat_models",
    "langchain_community.llms", "groq", "google.generativeai", "openai",
    "chromadb", "tiktoken", "sentence_transformers", "dns", "dns.resolver",
    "shodan", "censys", "whois", "nmap", "jwt", "fpdf", "playwright",
    "playwright.async_api",
]
for _m in _STUB_NAMES:
    if _m not in sys.modules:
        sys.modules[_m] = MagicMock()
if not hasattr(sys.modules["pydantic"], "BaseModel") or isinstance(
        getattr(sys.modules["pydantic"], "BaseModel"), MagicMock):
    sys.modules["pydantic"].BaseModel = type("BaseModel", (), {})
    sys.modules["pydantic"].Field = lambda *a, **k: None

import pytest  # noqa: E402
from agenticscanner.agents.agentic_pentest import ToolExecutor, AgenticPentestEngine  # noqa: E402
from agenticscanner.agents.models import KnowledgeBase, Finding  # noqa: E402


def _executor(cookies=None, headers=None):
    ex = object.__new__(ToolExecutor)
    ex._scope_manager = None
    ex._auth_cookies = cookies or {}
    ex._auth_headers = headers or {}
    ex._http2_supported = False
    ex._engine_ref = None
    ex._oob_server = None
    ex._dumped_urls = set()
    ex._tested_targets = set()
    return ex


def _real_engine():
    """Engine using its REAL _verify_and_add_finding (verifier disabled) so the
    central FP/dedup guards actually run."""
    eng = object.__new__(AgenticPentestEngine)
    eng.target = "http://t"
    eng.kb = KnowledgeBase(target="http://t")
    eng._verifier = None
    eng._generate_poc = lambda *a, **k: ""
    return eng


# ───────────────────────── _curl ─────────────────────────

def test_curl_injects_session_cookie_and_auth_header():
    cap = {}
    ex = _executor(cookies={"session": "abc123"}, headers={"Authorization": "Bearer XYZ"})
    ex._ssh = lambda cmd, timeout=300: (cap.__setitem__("cmd", cmd), ("", "", 0))[1]
    ex._curl("http://t/page?id=1", timeout=10)
    assert "-b 'session=abc123'" in cap["cmd"]
    assert "Authorization: Bearer XYZ" in cap["cmd"]
    assert "'http://t/page?id=1'" in cap["cmd"]


def test_curl_no_auth_when_none_set():
    cap = {}
    ex = _executor()
    ex._ssh = lambda cmd, timeout=300: (cap.__setitem__("cmd", cmd), ("", "", 0))[1]
    ex._curl("http://t/x")
    assert " -b " not in cap["cmd"]


def test_curl_post_with_data_and_method():
    cap = {}
    ex = _executor()
    ex._ssh = lambda cmd, timeout=300: (cap.__setitem__("cmd", cmd), ("", "", 0))[1]
    ex._curl("http://t/x", method="POST", data="a=1", include_response_headers=True)
    assert "-X POST" in cap["cmd"] and "-d 'a=1'" in cap["cmd"] and " -i" in cap["cmd"]


# ─────────────────── surface extraction ───────────────────

def test_summarize_web_surface_finds_forms_and_params():
    ex = _executor()
    ex.target = "http://shop.test"
    html = (
        '<form action="/login.php" method="POST"><input name="user">'
        '<input name="pass" type="password"></form>'
        '<form action="/search.php" method="GET"><input name="q"></form>'
        '<a href="/product.php?id=42">p</a>'
    )
    surf = ex._summarize_web_surface(html, "http://shop.test/")
    assert "login.php" in surf and "POST" in surf
    assert "product.php?id=42" in surf


# ───────────────────────── CSRF ──────────────────────────

def test_csrf_flags_unprotected_post_but_not_get_or_search():
    ex = _executor()  # unauthenticated
    page = (
        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=1\r\n\r\n"
        '<form action="/transfer" method="POST"><input name="amount"><input name="to"></form>'
        '<form action="/search" method="GET"><input name="q"></form>'
    )
    ex._ssh = lambda cmd, timeout=300: (page, "", 0)
    ok, out = ex._tool_csrf_test({"url": "http://bank.test/"})
    assert ok
    assert "state-changing POST form" in out
    assert "/transfer" in out
    assert "/search" not in out  # GET/search form must not be flagged


def test_csrf_clean_when_token_present():
    ex = _executor()
    page = (
        "HTTP/1.1 200 OK\r\n\r\n"
        '<form action="/transfer" method="POST"><input name="csrf_token" value="x">'
        '<input name="amount"></form>'
    )
    ex._ssh = lambda cmd, timeout=300: (page, "", 0)
    ok, out = ex._tool_csrf_test({"url": "http://bank.test/"})
    assert ok
    assert "state-changing POST form" not in out


# ───────────────────────── IDOR ──────────────────────────

def test_idor_clean_on_uniform_responses():
    ex = _executor(cookies={"sid": "1"})
    ex._curl = lambda url, **kw: ("404:0" if "-w" in str(kw.get("extra", "")) else "HTTP/1.1 404 x\r\n\r\n", "", 0)
    ok, out = ex._tool_idor_test({"url": "http://api.test/user", "param": "id"})
    assert ok
    assert "No IDOR signal" in out


def test_idor_distinct_objects_is_info_not_confirmed():
    # Distinct 200 objects of differing sizes is NORMAL for a listing endpoint and must NOT be
    # reported as a confirmed/medium IDOR (the old false positive). Without a cross-identity check
    # it is [info] only. The size probes go through _curl; _fetch_identity (anon compare) returns a
    # non-200 here so no higher verdict is reached.
    sizes = iter(["200:1500", "200:800", "200:1200", "200:640", "404:0", "404:0", "404:0"])
    ex = _executor(cookies={"sid": "1"})
    ex._curl = lambda url, **kw: (next(sizes) if "-w" in str(kw.get("extra", "")) else "HTTP/1.1 404 x\r\n\r\n", "", 0)
    ok, out = ex._tool_idor_test({"url": "http://api.test/user", "param": "id"})
    assert ok
    assert "[info]" in out and "NOT a confirmed IDOR" in out
    assert "medium" not in out.lower() and "high" not in out.lower()


def test_idor_confirmed_cross_identity():
    # A real IDOR: the SAME object is served to a DIFFERENT account's session → confirmed high.
    ex = _executor(cookies={"sid": "1"})

    def fake_curl(url, **kw):
        if "-w" in str(kw.get("extra", "")):          # the enumeration size probes
            return ("200:1500", "", 0)
        # _fetch_identity for the second identity → substantive 200
        return ("HTTP/1.1 200 OK\r\n\r\n" + "x" * 1500, "", 0)

    ex._curl = fake_curl
    ok, out = ex._tool_idor_test({"url": "http://api.test/user", "param": "id",
                                  "other_cookie": "sid=2"})
    assert ok
    assert "IDOR CONFIRMED" in out and "[high]" in out


# ─────────────────── crawler ───────────────────

def test_crawler_bfs_harvests_params_and_skips_logout():
    pages = {
        "http://c.test/": (
            '<a href="/a.php?x=1">a</a><a href="/logout">out</a>'
            '<form action="/f" method="GET"><input name="q"></form>'
        ),
        "http://c.test/a.php?x=1": '<a href="/b.php?y=2">b</a>',
        "http://c.test/b.php?y=2": "end",
    }
    ex = _executor()
    ex.target = "http://c.test"
    ex._curl = lambda url, **kw: (pages.get(url, ""), "", 0)
    ex._ssh = lambda cmd, timeout=300: ("", "", 0)  # waybackurls empty
    ok, out = ex._tool_crawl_and_extract_params({"url": "http://c.test/", "max_pages": 10})
    assert ok
    assert "a.php?x=1" in out and "b.php?y=2" in out
    assert "/logout" not in out
    assert "f?q=1" in out


# ─────────────────── engine auto-detect ───────────────────

def _engine():
    eng = object.__new__(AgenticPentestEngine)
    eng.target = "http://t"
    eng.kb = KnowledgeBase(target="http://t")
    eng._verify_and_add_finding = lambda f, *a, **k: eng.kb.findings.append(f)
    return eng


def test_engine_auto_detect_csrf_new_format():
    eng = _engine()
    out = "[high] 1 state-changing POST form(s) without a CSRF token:\n    - /transfer"
    eng._auto_detect_findings("csrf_test", {"url": "http://t/"}, out)
    assert any(f.category == "csrf" and f.severity == "high" for f in eng.kb.findings)


def test_engine_auto_detect_csrf_clean_adds_nothing():
    eng = _engine()
    eng._auto_detect_findings("csrf_test", {"url": "http://t/"},
                              "[*] CSRF protections appear to be in place for http://t/")
    assert not any(f.category == "csrf" for f in eng.kb.findings)


def test_engine_auto_detect_nuclei_still_parses():
    eng = _engine()
    out = "[critical] [CVE-2021-1234] http://t/x\n[medium] [tech-detect] http://t"
    eng._auto_detect_findings("nuclei_scan", {"target": "http://t"}, out)
    assert any("CVE-2021-1234" in f.title for f in eng.kb.findings)


def test_engine_auto_detect_nikto_curated():
    eng = _engine()
    out = (
        "- Nikto v2.5\n"
        "+ Server: Apache/2.4.18\n"                       # skipped (server banner)
        "+ The X-Frame-Options header is not present.\n"  # skipped (covered by security_headers)
        "+ OSVDB-3268: /config/: Directory indexing found.\n"  # medium
        "+ /backup/: Backup directory found.\n"           # medium
        "+ Cookie sid created without the httponly flag\n"  # low
    )
    eng._auto_detect_findings("nikto_scan", {"target": "http://t"}, out)
    titles = [f.title for f in eng.kb.findings]
    assert any("Directory indexing" in t for t in titles), titles
    assert any("Backup directory" in t for t in titles), titles
    # skipped noise must NOT appear
    assert not any("X-Frame-Options" in t for t in titles), titles
    assert not any("Server: Apache" in t for t in titles), titles


def test_engine_auto_detect_nikto_caps_flood():
    eng = _engine()
    lines = "\n".join(f"+ OSVDB-{i}: /dir{i}/: Directory indexing found." for i in range(30))
    eng._auto_detect_findings("nikto_scan", {"target": "http://t"}, lines)
    nikto = [f for f in eng.kb.findings if f.category == "nikto"]
    assert len(nikto) <= 8, len(nikto)


def test_engine_auto_detect_idor_medium_only():
    # authed medium candidate → recorded
    eng = _engine()
    eng._auto_detect_findings(
        "idor_test", {"url": "http://t/u", "param": "id"},
        "[medium] POTENTIAL IDOR — 3 IDs each return a distinct 200 object (differing sizes: [800, 1200, 1500]).")
    assert any(f.category == "idor" and f.severity == "medium" for f in eng.kb.findings)

    # unauth info candidate → NOT recorded (left for LLM confirmation)
    eng2 = _engine()
    eng2._auto_detect_findings(
        "idor_test", {"url": "http://t/u", "param": "id"},
        "[info] POTENTIAL IDOR — 2 IDs each return a distinct 200 object (differing sizes: [800, 1200]).")
    assert not any(f.category == "idor" for f in eng2.kb.findings)


# ─────────────────── sqlmap auth propagation ───────────────────

def test_sqlmap_auth_flags_include_cookie_and_header():
    ex = _executor(cookies={"PHPSESSID": "abc"}, headers={"Authorization": "Bearer T"})
    flags = ex._get_sqlmap_auth_flags()
    assert "--cookie=" in flags and "PHPSESSID=abc" in flags
    assert "Authorization: Bearer T" in flags


def test_sqlmap_url_command_carries_session():
    cap = {}
    ex = _executor(cookies={"PHPSESSID": "abc"})
    ex._ssh = lambda cmd, timeout=300: (cap.__setitem__("cmd", cmd), ("", "", 0))[1]
    ex._waf_sqlmap_tamper = lambda: ""
    ok, out = ex._tool_sqlmap_url({"url": "http://t/p.php?id=1"})
    assert "--cookie=" in cap["cmd"] and "PHPSESSID=abc" in cap["cmd"]
    assert "--flush-session" in cap["cmd"]


def test_sqlmap_stale_session_output_is_not_success():
    ex = _executor(cookies={"PHPSESSID": "abc"})
    ex._ssh = lambda cmd, timeout=300: (
        "[02:55] sqlmap resumed the following injection point(s) from stored session:\n"
        "Parameter: id (GET)\n"
        "results above were resumed from a session file last updated 34 days ago",
        "",
        0,
    )
    ex._waf_sqlmap_tamper = lambda: ""
    ok, out = ex._tool_sqlmap_url({"url": "http://t/p.php?id=1"})
    assert not ok
    assert "STALE SESSION REJECTED" in out


def test_sqlmap_url_no_cookie_when_unauthenticated():
    cap = {}
    ex = _executor()
    ex._ssh = lambda cmd, timeout=300: (cap.__setitem__("cmd", cmd), ("", "", 0))[1]
    ex._waf_sqlmap_tamper = lambda: ""
    ex._tool_sqlmap_url({"url": "http://t/p.php?id=1"})
    assert "--cookie=" not in cap["cmd"]


# ─────────────────── CORS precise detection ───────────────────

def _cors_executor(responses):
    """responses: dict origin -> raw HTTP response string."""
    ex = _executor(cookies={"sid": "1"})
    ex._curl = lambda url, headers=None, **kw: (responses.get((headers or {}).get("Origin", ""), ""), "", 0)
    return ex


def test_cors_reflected_with_credentials_is_critical():
    resp = ("HTTP/1.1 200 OK\r\n"
            "Access-Control-Allow-Origin: https://evil.com\r\n"
            "Access-Control-Allow-Credentials: true\r\n\r\n")
    ex = _cors_executor({"https://evil.com": resp})
    ok, out = ex._tool_cors_test({"url": "http://api.test/data"})
    assert "origin reflected with credentials" in out.lower()


def test_cors_no_false_positive_on_star_in_body():
    # ACAO not present, but body contains "*" — must NOT be flagged.
    resp = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<p>rating: *****</p>"
    ex = _executor(cookies={"sid": "1"})
    ex._curl = lambda url, headers=None, **kw: (resp, "", 0)
    ok, out = ex._tool_cors_test({"url": "http://api.test/data"})
    assert "properly configured" in out.lower()


def test_cors_wildcard_is_low():
    resp = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n\r\n"
    ex = _executor()
    ex._curl = lambda url, headers=None, **kw: (resp, "", 0)
    ok, out = ex._tool_cors_test({"url": "http://api.test/data"})
    assert "wildcard cors" in out.lower()


# ─────────────────── graphql / xxe now via auth-aware _curl ───────────────────

def test_graphql_introspection_uses_authaware_curl():
    calls = []
    ex = _executor(cookies={"sid": "1"})

    def fake_curl(url, method=None, data=None, headers=None, **kw):
        calls.append({"url": url, "method": method, "data": data})
        # Return introspection success on the first endpoint
        return ('{"data":{"__schema":{"types":[]}}}', "", 0)

    ex._curl = fake_curl
    ex._ssh = lambda cmd, timeout=300: ("", "", 0)  # WS subscription sub-check
    ok, out = ex._tool_graphql_test({"url": "http://api.test/graphql"})
    assert ok
    assert any(c["method"] == "POST" and "__schema" in (c["data"] or "") for c in calls)
    assert "introspection enabled" in out.lower()


def test_xxe_uses_authaware_curl_and_detects_passwd():
    # Realistic mock: the server discloses /etc/passwd ONLY when the XML carries an external
    # entity; the benign baseline XML returns clean — so the baseline-absence gate is exercised.
    ex = _executor(cookies={"sid": "1"})

    def fake_curl(url, method=None, data=None, **kw):
        if data and ("SYSTEM" in data or "ENTITY" in data or "xi:include" in data):
            return ("root:x:0:0:root:/root:/bin/bash", "", 0)
        return ("<ok/>", "", 0)

    ex._curl = fake_curl
    ok, out = ex._tool_xxe_test({"url": "http://api.test/xml"})
    assert ok and "xxe confirmed" in out.lower()


# ─────────────────── target resolution + post-auth re-crawl ───────────────────

def test_get_target_resolves_via_engine_ref():
    ex = _executor()
    ex._engine_ref = type("E", (), {"target": "http://engine-target"})()
    assert ex._get_target() == "http://engine-target"


def test_get_target_prefers_own_attr():
    ex = _executor()
    ex.target = "http://own"
    ex._engine_ref = type("E", (), {"target": "http://engine"})()
    assert ex._get_target() == "http://own"


def _verified_login_ssh(fail=False):
    probes = 0
    def send(command, timeout=300):
        nonlocal probes
        if command.startswith("cat "):
            return "t\tFALSE\t/\tFALSE\t0\tPHPSESSID\tAUTHED\n", "", 0
        if "http://t/account" in command:
            probes += 1
            return ("HTTP/1.1 401 Unauthorized\r\n\r\nLogin required" if probes == 1 or fail
                    else "HTTP/1.1 200 OK\r\n\r\nAccount identity verified"), "", 0
        if "-X POST" in command:
            return "HTTP/1.1 302 Found\r\nLocation: /account\r\n\r\n", "", 0
        return ('HTTP/1.1 200 OK\r\n\r\n<form><input name="username"><input name="password" type="password"></form>'), "", 0
    return send


def test_login_triggers_authenticated_recrawl():
    ex = _executor()
    ex.target = "http://t"
    ex._ssh = _verified_login_ssh()
    called = {}
    def crawl(args):
        called["url"] = args["url"]
        return True, "Crawled 3 pages"
    ex._tool_crawl_and_extract_params = crawl
    ok, out = ex._tool_login({"url":"http://t/login", "username":"a", "password":"b",
        "verify_url":"http://t/account", "success_marker":"Account identity verified"})
    assert ok and "authenticated" in out.lower()
    assert "[authed re-crawl]" in out and called["url"] == "http://t"


def test_login_recrawl_can_be_disabled():
    ex = _executor()
    ex._ssh = _verified_login_ssh()
    ex._post_auth_recrawl = lambda: pytest.fail("recrawl disabled")
    ok, out = ex._tool_login({"url":"http://t/login", "username":"a", "password":"b",
        "verify_url":"http://t/account", "success_marker":"Account identity verified", "recrawl":"false"})
    assert ok and "[authed re-crawl]" not in out


def test_set_auth_triggers_recrawl():
    ex = _executor()
    ex.target = "http://t"
    called = {}
    ex._tool_crawl_and_extract_params = lambda a: (called.__setitem__("hit", True), (True, "[*] Crawled 2"))[1]
    ok, out = ex._tool_set_auth({"cookies": "sid=1"})
    assert ok
    assert called.get("hit")
    assert "[authed re-crawl]" in out


# ─────────────────── stored / persistent XSS (two-step) ───────────────────

import urllib.parse as _upq  # noqa: E402
import html as _html  # noqa: E402


def _stored_xss_executor(render_transform):
    """render_transform(payload)->str decides how the injected payload comes back on
    the check page (verbatim = vulnerable, escaped = safe, '' = absent)."""
    ex = _executor(cookies={"sid": "1"})
    state = {"injected": []}

    def fake_curl(url, method=None, data=None, headers=None,
                  include_response_headers=True, **kw):
        if data:  # step-1 injection (POST body param=<encoded>)
            val = _upq.unquote(data.split("=", 1)[1].split("&")[0])
            state["injected"].append(val)
            return ("", "", 0)
        # step-2 verification fetch
        if url == "http://t/view" and state["injected"]:
            rendered = render_transform(state["injected"][0])
            return (f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<div>{rendered}</div>", "", 0)
        return ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>nothing here</html>", "", 0)

    ex._curl = fake_curl
    return ex


def test_stored_xss_confirmed_when_payload_renders_verbatim():
    ex = _stored_xss_executor(lambda p: p)  # echoed unescaped
    ok, out = ex._tool_stored_xss_test(
        {"url": "http://t/comment", "param": "c", "check_url": "http://t/view"})
    assert ok
    assert "stored xss confirmed" in out.lower()
    assert "http://t/view" in out


def test_stored_xss_escaped_input_is_not_xss():
    ex = _stored_xss_executor(lambda p: _html.escape(p))  # stored but encoded
    ok, out = ex._tool_stored_xss_test(
        {"url": "http://t/comment", "param": "c", "check_url": "http://t/view"})
    assert ok
    assert "stored xss confirmed" not in out.lower()
    assert "escaped" in out.lower()


def test_stored_xss_absent_when_not_persisted():
    ex = _stored_xss_executor(lambda p: "")  # nothing rendered
    ok, out = ex._tool_stored_xss_test(
        {"url": "http://t/comment", "param": "c", "check_url": "http://t/view"})
    assert ok
    assert "not confirmed" in out.lower()


def test_stored_xss_requires_param():
    ex = _executor()
    ok, out = ex._tool_stored_xss_test({"url": "http://t/comment"})
    assert not ok and "param" in out.lower()


def test_engine_auto_detect_stored_xss_critical():
    eng = _engine()
    out = ("[!!!] STORED XSS CONFIRMED (persistent)!\nInjected at: POST http://t/comment "
           "(param 'c')\nRenders UNESCAPED at: http://t/view")
    eng._auto_detect_findings("stored_xss_test", {"url": "http://t/comment", "param": "c"}, out)
    assert any(f.category == "xss" and f.severity == "critical" and "Stored" in f.title
               for f in eng.kb.findings)


# ─────────────────── broken access control / privilege escalation ───────────────────

def _big200(n=800):
    return (f"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n{'X' * n}", "", 0)


def _login_redirect():
    return ("HTTP/1.1 302 Found\r\nLocation: /login\r\n\r\n", "", 0)


def test_access_control_flags_anonymous_reaching_admin():
    ex = _executor()  # no session → only anon tested
    ex._curl = lambda url, headers=None, **kw: _big200(500)
    ok, out = ex._tool_access_control_test({"urls": "http://t/admin/panel"})
    assert ok
    assert "broken access control" in out.lower()


def test_access_control_clean_when_login_required():
    ex = _executor()
    ex._curl = lambda url, headers=None, **kw: _login_redirect()
    ok, out = ex._tool_access_control_test({"urls": "http://t/admin/panel"})
    assert ok
    assert "no broken-access-control signal" in out.lower()


def test_access_control_detects_vertical_privilege_escalation():
    ex = _executor()

    def fake_curl(url, headers=None, **kw):
        ck = (headers or {}).get("Cookie", "")
        if not ck:                       # anonymous is properly blocked
            return _login_redirect()
        return _big200(1000)             # both low and high see the same admin content

    ex._curl = fake_curl
    ok, out = ex._tool_access_control_test(
        {"urls": "http://t/admin", "low_cookies": "low=1", "high_cookies": "high=1"})
    assert ok
    assert "privilege escalation" in out.lower()


def test_access_control_selects_sensitive_urls_from_kb():
    ex = _executor(cookies={"sid": "1"})
    kb = type("KB", (), {"urls_discovered": ["http://t/home", "http://t/admin/panel"]})()
    ex._engine_ref = type("E", (), {"kb": kb})()
    ex._curl = lambda url, headers=None, **kw: _big200(800)
    ok, out = ex._tool_access_control_test({})
    assert ok
    assert "admin/panel" in out
    assert "broken access control" in out.lower()


def test_engine_auto_detect_access_control_high():
    eng = _engine()
    out = ("[!!!] ACCESS CONTROL ISSUES:\n  [high] BROKEN ACCESS CONTROL — anonymous user "
           "receives HTTP 200 (500B, not a login/deny page) at privileged endpoint http://t/admin")
    eng._auto_detect_findings("access_control_test", {"url": "http://t/admin"}, out)
    assert any(f.category == "access_control" and f.severity == "high" for f in eng.kb.findings)


# ═══════════════════ native injection detectors (SQLi / NoSQLi / cmdi) ═══════════════════


def test_sqli_error_based_detects_mysql():
    ex = _executor()

    def fake_curl(url, method=None, data=None, **kw):
        val = _upq.unquote(data or url)
        if "'" in val or '"' in val:
            return ("<html>You have an error in your SQL syntax; check the manual that "
                    "corresponds to your MySQL server version</html>", "", 0)
        return ("<html>normal id=1</html>", "", 0)

    ex._curl = fake_curl
    ok, out = ex._tool_sqli_test({"url": "http://t/p.php?id=1", "param": "id"})
    assert ok
    assert "sql injection" in out.lower() and "error-based" in out.lower() and "mysql" in out.lower()


def test_sqli_boolean_based_differential():
    ex = _executor()

    def fake_curl(url, method=None, data=None, **kw):
        val = _upq.unquote(data or url)
        norm = val.replace("'", "").replace('"', "").replace(" ", "")
        # Evaluate the boolean generically so BOTH constant pairs (1=1/1=2 AND the 7=7/7=8
        # confirmation pair the hardened detector now requires) are handled: any N=M with N!=M
        # is a FALSE condition → diverges.
        if any(a != b for a, b in re.findall(r'(\d+)=(\d+)', norm)):
            return ("<html>no results</html>", "", 0)
        return ("<html>" + ("row " * 60) + "</html>", "", 0)  # baseline & TRUE

    ex._curl = fake_curl
    ok, out = ex._tool_sqli_test({"url": "http://t/p.php?id=1", "param": "id"})
    assert ok
    assert "boolean-based" in out.lower()


def test_sqli_time_based_blind():
    ex = _executor()
    ex._curl = lambda url, **kw: ("<html>same</html>", "", 0)  # no error, identical

    def fake_timed(url, method=None, data=None, timeout=25):
        val = _upq.unquote(data or url).lower()
        delayed = "sleep(5)" in val or "waitfor" in val or "pg_sleep" in val
        return (5.5 if delayed else 0.1, "200")

    ex._timed_request = fake_timed
    ok, out = ex._tool_sqli_test({"url": "http://t/p.php?id=1", "param": "id"})
    assert ok
    assert "time-based" in out.lower()


def test_sqli_clean_no_false_positive():
    ex = _executor()
    ex._curl = lambda url, **kw: ("<html>static page, no db</html>", "", 0)
    ex._timed_request = lambda url, **kw: (0.1, "200")
    ok, out = ex._tool_sqli_test({"url": "http://t/p.php?id=1", "param": "id"})
    assert ok
    assert "no sqli confirmed" in out.lower()


def test_nosqli_auth_bypass():
    ex = _executor()

    def fake_curl(url, headers=None, method=None, data=None, **kw):
        if "%24ne" in url or "$ne" in url:
            return ("HTTP/1.1 200 OK\r\n\r\n" + ("account " * 40), "", 0)
        return ("HTTP/1.1 401 Unauthorized\r\n\r\nplease log in", "", 0)

    ex._curl = fake_curl
    ok, out = ex._tool_nosqli_test({"url": "http://t/api?user=admin", "param": "user"})
    assert ok
    assert "nosql injection" in out.lower() and "bypass" in out.lower()


def test_nosqli_error_based():
    ex = _executor()

    def fake_curl(url, headers=None, method=None, data=None, **kw):
        if "%24ne" in url or "$ne" in url or (data and "$ne" in data):
            return ("HTTP/1.1 500 Error\r\n\r\nMongoError: unknown operator $ne in query", "", 0)
        return ("HTTP/1.1 200 OK\r\n\r\nok", "", 0)

    ex._curl = fake_curl
    ok, out = ex._tool_nosqli_test({"url": "http://t/api?user=x", "param": "user"})
    assert ok
    assert "nosql injection" in out.lower() and "error-based" in out.lower()


def test_cmdi_marker_in_band():
    ex = _executor()

    def fake_curl(url, method=None, data=None, **kw):
        val = _upq.unquote(data or url)
        m = re.search(r'echo ([0-9a-f]{12})', val)
        if m:  # simulate command execution: only the output comes back
            return ("output => " + m.group(1), "", 0)
        return ("normal", "", 0)

    ex._curl = fake_curl
    ok, out = ex._tool_cmdi_test({"url": "http://t/ping?host=1", "param": "host"})
    assert ok
    assert "command injection confirmed" in out.lower() and "in-band" in out.lower()


def test_cmdi_time_based():
    ex = _executor()
    ex._curl = lambda url, **kw: ("no marker echoed", "", 0)

    def fake_timed(url, method=None, data=None, timeout=25):
        val = _upq.unquote(data or url).lower()
        return (5.6 if ("sleep 5" in val or "ping -n 6" in val) else 0.1, "200")

    ex._timed_request = fake_timed
    ok, out = ex._tool_cmdi_test({"url": "http://t/ping?host=1", "param": "host"})
    assert ok
    assert "command injection confirmed" in out.lower() and "time-based" in out.lower()


def test_lfi_proc_self_environ():
    ex = _executor()

    def fake_curl(url, **kw):
        if "environ" in _upq.unquote(url):
            return ("USER=www-data\x00PATH=/usr/bin\x00HTTP_USER_AGENT=curl", "", 0)
        return ("nothing", "", 0)

    ex._curl = fake_curl
    ok, out = ex._tool_lfi_test({"url": "http://t/p.php?file=x", "param": "file"})
    assert ok
    assert "environ" in out.lower() and "confirmed" in out.lower()


def test_xss_context_detection_attribute():
    ex = _executor()

    def fake_curl(url, include_response_headers=True, **kw):
        val = _upq.unquote(url.split("q=", 1)[1]) if "q=" in url else ""
        return (f'<input name=q value="{val}">', "", 0)

    ex._curl = fake_curl
    payloads, contexts = ex._xss_context_payloads("http://t/s", "q")
    assert "attribute" in contexts
    assert any(p.startswith('"><svg') or "onfocus=alert" in p for p in payloads)


def test_xss_context_aware_confirms_attribute_breakout():
    ex = _executor()

    def fake_curl(url, include_response_headers=True, method=None, data=None, **kw):
        raw = data if data else url
        val = _upq.unquote(raw.split("q=", 1)[1]) if "q=" in raw else ""
        hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n" if include_response_headers else ""
        # Reflect the value verbatim inside an attribute (vulnerable — no encoding).
        return (f'{hdr}<input name=q value="{val}">', "", 0)

    ex._curl = fake_curl
    ok, out = ex._tool_xss_test({"url": "http://t/s", "param": "q"})
    assert ok
    assert "xss confirmed" in out.lower()
    assert "attribute" in out.lower()


def test_xxe_classic_passwd_disclosure():
    ex = _executor()

    def fake_curl(url, method=None, data=None, **kw):
        if data and ("SYSTEM" in data or "ENTITY" in data or "xi:include" in data):
            return ("<foo>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:</foo>", "", 0)
        return ("<foo>ok</foo>", "", 0)   # benign baseline → no passwd

    ex._curl = fake_curl
    ok, out = ex._tool_xxe_test({"url": "http://t/xml"})
    assert ok and "xxe confirmed" in out.lower() and "/etc/passwd" in out.lower()


def test_xxe_php_filter_base64_source_disclosure():
    import base64 as _b64
    passwd = (b"root:x:0:0:root:/root:/bin/bash\n"
              b"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
              b"www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n")
    passwd_b64 = _b64.b64encode(passwd).decode()

    def fake_curl(url, method=None, data=None, **kw):
        if data and "base64" in data:      # the php://filter payload
            return (passwd_b64, "", 0)
        return ("no entities parsed", "", 0)

    ex = _executor()
    ex._curl = fake_curl
    ok, out = ex._tool_xxe_test({"url": "http://t/xml"})
    assert ok and "php://filter" in out.lower() and "confirmed" in out.lower()


def test_xxe_expect_rce():
    def fake_curl(url, method=None, data=None, **kw):
        if data and "expect://" in data:
            return ("uid=33(www-data) gid=33(www-data) groups=33(www-data)", "", 0)
        return ("nope", "", 0)

    ex = _executor()
    ex._curl = fake_curl
    ok, out = ex._tool_xxe_test({"url": "http://t/xml"})
    assert ok and "rce confirmed" in out.lower()


def test_xxe_clean_when_no_parsing():
    ex = _executor()
    ex._curl = lambda url, **kw: ("<html>not xml</html>", "", 0)
    ex._oob_server = None
    ok, out = ex._tool_xxe_test({"url": "http://t/xml"})
    assert ok and "not detected" in out.lower()


def test_crlf_confirmed_via_canary_in_headers():
    def fake_curl(url, head=False, **kw):
        val = _upq.unquote(_upq.unquote(url))  # handle double-encoding too
        m = re.search(r'(x-crlf-[0-9a-f]{8}): injected', val)
        if m:  # vulnerable: server splits and emits the injected header
            return (f"HTTP/1.1 200 OK\r\n{m.group(1)}: injected\r\nContent-Type: text/html\r\n", "", 0)
        return ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n", "", 0)

    ex = _executor()
    ex._curl = fake_curl
    ok, out = ex._tool_crlf_test({"url": "http://t/redirect", "param": "next"})
    assert ok and "crlf injection" in out.lower()


def test_crlf_clean_when_not_reflected_in_headers():
    ex = _executor()
    ex._curl = lambda url, head=False, **kw: ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n", "", 0)
    ok, out = ex._tool_crlf_test({"url": "http://t/redirect", "param": "next"})
    assert ok and "not detected" in out.lower()


def test_ssti_escalates_to_rce():
    def fake_curl(url, **kw):
        val = _upq.unquote(url)
        m = re.search(r'echo (rce[0-9a-f]{8})', val)
        if m:                       # gadget executed → bare canary
            return ("result => " + m.group(1), "", 0)
        return ("<html>plain, no template eval</html>", "", 0)

    ex = _executor()
    ex._curl = fake_curl
    ok, out = ex._tool_ssti_test({"url": "http://t/render?name=1", "param": "name"})
    assert ok
    assert "remote code execution confirmed" in out.lower()


def test_ssti_math_only_without_rce():
    def fake_curl(url, **kw):
        val = _upq.unquote(url)
        # A vulnerable template engine EVALUATES injected arithmetic. Compute the TRUE product of any
        # 4-digit multiplication (the detector now uses RANDOM factors at runtime, so a fixed constant
        # can't be assumed). RCE gadgets (popen/echo/id) do nothing here → math-only, no RCE.
        m = re.search(r'(\d{3,6})\*(\d{3,6})', val)
        if m:
            return (f"<html>{int(m.group(1)) * int(m.group(2))}</html>", "", 0)
        return ("<html>nothing</html>", "", 0)

    ex = _executor()
    ex._curl = fake_curl
    ok, out = ex._tool_ssti_test({"url": "http://t/render?name=1", "param": "name"})
    assert ok
    assert "ssti confirmed" in out.lower()
    assert "remote code execution" not in out.lower()


def test_file_upload_rce_execution_verified():
    ex = _executor()
    ex._ssh = lambda cmd, timeout=300: ("File uploaded successfully", "", 0)

    def fake_curl(url, **kw):
        m = re.search(r'(up[0-9a-f]{8})\.php', url)   # the uploaded shell path
        if m:
            return (m.group(1), "", 0)                # executes → bare canary
        return ("", "", 0)

    ex._curl = fake_curl
    ok, out = ex._tool_file_upload_test({"url": "http://t/upload", "field": "file"})
    assert ok
    assert "rce confirmed" in out.lower()


def test_file_upload_accepted_but_not_executed():
    ex = _executor()

    def fake_ssh(cmd, timeout=300):
        return ("File uploaded successfully to /uploads/", "", 0)

    ex._ssh = fake_ssh
    ex._curl = lambda url, **kw: ("404 Not Found", "", 0)  # nothing executes
    ok, out = ex._tool_file_upload_test({"url": "http://t/upload", "field": "file"})
    assert ok
    assert "accepts dangerous file types" in out.lower()
    assert "rce confirmed" not in out.lower()


def test_ssrf_metadata_via_ip_bypass_representation():
    ex = _executor()
    ex._oob_server = None

    def fake_curl(url, extra="", **kw):
        val = _upq.unquote(url)
        if "2852039166" in val:                 # decimal form of 169.254.169.254
            return ("ami-id: ami-abc\ninstance-id: i-123\nlocal-ipv4: 10.0.0.5", "", 0)
        return ("<html>normal page</html>", "", 0)

    ex._curl = fake_curl
    ok, out = ex._tool_ssrf_test({"url": "http://t/fetch?url=x", "param": "url"})
    assert ok
    assert "ssrf confirmed" in out.lower()
    assert "filter-bypass" in out.lower() and "2852039166" in out


def test_ssrf_no_phantom_on_dynamic_page():
    """Regression for the LIVE false positive on ginandjuice.shop: injecting an internal URL into a
    normal param returns the app's own HTML page — which has a <title> and a per-request CSRF nonce
    that changes on every fetch. The OLD oracle fired ('<title>' indicator + 'response differs from
    the normal page'); the hardened oracle must stay SILENT (it requires a real back-end service
    banner absent from the baseline, never a generic HTML token or a dynamic-content diff)."""
    ex = _executor()
    ex._oob_server = None
    n = {"i": 0}

    def dyn_curl(url, **kw):
        n["i"] += 1  # every response differs (changing nonce) — exactly what fooled the old diff oracle
        return (f"<html><head><title>GinAndJuice Shop</title></head>"
                f"<body><form><input name=csrf value=tok{n['i']}></form>welcome</body></html>", "", 0)

    ex._curl = dyn_curl
    ok, out = ex._tool_ssrf_test({"url": "https://t/blog/post?postId=4", "param": "postId"})
    assert ok
    low = out.lower()
    assert "not confirmed" in low
    assert "internal service" not in low and "127.0.0.1:22" not in out
    assert "ssrf confirmed" not in low   # NO phantom finding


def test_engine_auto_detect_native_sqli_and_cmdi_and_nosqli():
    eng = _engine()
    eng._auto_detect_findings(
        "sqli_test", {"url": "http://t/p?id=1", "param": "id"},
        "[!!!] SQL INJECTION (time-based blind) CONFIRMED in param 'id'.")
    assert any(f.category == "sqli" and f.severity == "critical" for f in eng.kb.findings)

    eng2 = _engine()
    eng2._auto_detect_findings(
        "cmdi_test", {"url": "http://t/p?h=1", "param": "h"},
        "[!!!] COMMAND INJECTION CONFIRMED (in-band) in param 'h'.")
    assert any(f.category == "rce" and f.severity == "critical" for f in eng2.kb.findings)

    eng3 = _engine()
    eng3._auto_detect_findings(
        "nosqli_test", {"url": "http://t/api?u=x", "param": "u"},
        "[!!!] NoSQL INJECTION (auth/logic bypass) — operator 'u[$ne]' returned HTTP 200")
    assert any(f.category == "nosqli" for f in eng3.kb.findings)


# ═══════════════════ false-positive & efficiency fixes (from live-scan review) ═══════════════════


def test_jwt_none_confirmed_only_with_differential():
    ex = _executor()

    # A genuinely GATED endpoint: no token AND an invalid token are both rejected (401), while the
    # forged 'none' token is accepted (200). The hardened detector now requires the no-token rejection
    # too, so this differential is what confirms the bypass.
    def fake_ssh(cmd, timeout=300):
        if "aaaa.bbbb.cccc" in cmd:          # structurally-invalid token → rejected
            return ("401:0", "", 0)
        if "Authorization: Bearer" not in cmd:  # NO token → rejected (endpoint is gated)
            return ("401:0", "", 0)
        return ("200:800", "", 0)            # forged 'none' token → accepted

    ex._ssh = fake_ssh
    ok, out = ex._tool_jwt_test({
        "token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
        "url": "http://t/api/me"})
    assert ok
    assert "'none' algorithm accepted" in out.lower()


def test_jwt_none_inconclusive_when_no_auth_enforcement():
    ex = _executor()
    ex._ssh = lambda cmd, timeout=300: ("200:800", "", 0)   # everything returns 200
    ok, out = ex._tool_jwt_test({
        "token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig",
        "url": "http://t/vulnerabilities/xss_s/"})
    assert ok
    assert "inconclusive" in out.lower()
    assert "algorithm accepted" not in out.lower()   # must NOT claim the vuln


def test_sqli_test_skips_anti_csrf_param():
    ex = _executor()
    ok, out = ex._tool_sqli_test({"url": "http://t/setup.php?user_token=1", "param": "user_token"})
    assert ok
    assert "skipping sqli" in out.lower() and "anti-csrf" in out.lower()


def test_sqlmap_dump_runs_once_per_url():
    ex = _executor(cookies={"sid": "1"})
    calls = {"n": 0}
    ex._curl_sqli_probe = lambda url: ("clean", "no differential")

    def fake_ssh(cmd, timeout=300):
        calls["n"] += 1
        if "--dbs" not in cmd and "--current-db" not in cmd:
            return ("Parameter: id (GET)\nType: boolean-based blind", "", 0)
        return ("[*] no databases found", "", 0)

    ex._ssh = fake_ssh
    ex._tool_sqlmap_dump({"url": "http://t/p.php?id=1"})
    first = calls["n"]
    assert first > 0
    ok2, out2 = ex._tool_sqlmap_dump({"url": "http://t/p.php?id=1"})   # same URL again
    assert "skipped" in out2.lower()
    assert calls["n"] == first          # NO extra sqlmap runs on the repeat


def test_sqlmap_dump_confirms_before_enumeration():
    ex = _executor()
    ex._curl_sqli_probe = lambda url: ("clean", "no differential")
    commands = []

    def fake_ssh(cmd, timeout=300):
        commands.append(cmd)
        if "--dbs" not in cmd and "--current-db" not in cmd:
            return ("Parameter: id (GET)\nType: boolean-based blind", "", 0)
        return ("[*] no databases found", "", 0)

    ex._ssh = fake_ssh
    ok, _out = ex._tool_sqlmap_dump({"url": "http://t/p?id=1", "db": "app"})
    assert ok
    assert "-p 'id'" in commands[0] and "--dbs" not in commands[0]
    assert "--dbs" in commands[1]


def test_sqlmap_dump_refuses_unconfirmed_parameter():
    ex = _executor()
    ex._curl_sqli_probe = lambda url: ("clean", "no differential")
    commands = []
    ex._ssh = lambda cmd, timeout=300: (commands.append(cmd) or "no injection", "", 0)

    ok, out = ex._tool_sqlmap_dump({"url": "http://t/p?id=1"})
    assert not ok and "not confirmed" in out
    assert commands and all("--dbs" not in cmd and "--dump" not in cmd for cmd in commands)
    assert not ex._dumped_urls


def test_sqlmap_dump_requires_param_on_multi_parameter_url():
    ex = _executor()
    ex._ssh = lambda cmd, timeout=300: (_ for _ in ()).throw(AssertionError("no SSH expected"))

    ok, out = ex._tool_sqlmap_dump({"url": "http://t/p?id=1&mode=2"})
    assert not ok and "specify param" in out


def test_central_guard_drops_sqli_on_anti_csrf_param():
    eng = _real_engine()
    f = Finding(id="F1", severity="high", category="sqli", title="SQLi in user_token",
                description="d", evidence="e", url="http://t/setup.php?user_token=1")
    kept = eng._verify_and_add_finding(f, "sqlmap_url", {"url": "http://t/setup.php?user_token=1"}, "out")
    assert kept is False
    assert not any(x.category == "sqli" for x in eng.kb.findings)


def test_central_guard_dedups_same_endpoint_sqli():
    eng = _real_engine()
    f1 = Finding(id="F1", severity="high", category="sqli", title="SQLi in username",
                 description="d", evidence="e", url="http://t/vulnerabilities/brute/")
    f2 = Finding(id="F2", severity="high", category="sqli", title="SQLi in password",
                 description="d", evidence="e", url="http://t/vulnerabilities/brute/")
    eng._verify_and_add_finding(f1, "sqlmap_forms", {"param": "username"}, "out")
    kept2 = eng._verify_and_add_finding(f2, "sqlmap_forms", {"param": "password"}, "out")
    assert kept2 is False
    assert sum(1 for x in eng.kb.findings if x.category == "sqli") == 1   # collapsed


def test_central_guard_dedups_repeated_tech_fingerprint_evidence():
    eng = _real_engine()
    first = Finding(id="F1", severity="low", category="tech_fingerprint",
                    title="Missing CSP", description="d", evidence="Missing Content-Security-Policy",
                    url="http://t/", technique="header_analysis")
    duplicate = Finding(id="F2", severity="low", category="tech_fingerprint",
                        title="Missing CSP again", description="d",
                        evidence="Missing Content-Security-Policy\n\n[PoC]\ncurl -i http://t/",
                        url="http://t/", technique="header_analysis")
    distinct = Finding(id="F3", severity="low", category="tech_fingerprint",
                       title="Missing XFO", description="d", evidence="Missing X-Frame-Options",
                       url="http://t/", technique="header_analysis")

    assert eng._verify_and_add_finding(first, "web_audit", {}, "out") is True
    assert eng._verify_and_add_finding(duplicate, "web_audit", {}, "out") is False
    assert eng._verify_and_add_finding(distinct, "web_audit", {}, "out") is True
    assert len(eng.kb.findings) == 2


def test_central_guard_downgrades_hpp_severity():
    eng = _real_engine()
    f = Finding(id="F1", severity="medium", category="http_parameter_pollution",
                title="HPP in name", description="d", evidence="e", url="http://t/x")
    eng._verify_and_add_finding(f, "web_audit", {"param": "name"}, "out")
    hpp = [x for x in eng.kb.findings if x.category == "http_parameter_pollution"]
    assert hpp and hpp[0].severity == "low"


# ═══════════════════ live-scan-2 fixes (malformed URL, loop dedup, dead providers) ═══════════════════


def test_normalize_url_collapses_dot_artifacts():
    from agenticscanner.agents.agentic_pentest import _normalize_url
    assert _normalize_url("http://h:4280/vulnerabilities/fi/.?page=include.php") == \
        "http://h:4280/vulnerabilities/fi/?page=include.php"
    assert _normalize_url("https://h/a//b/./c/.") == "https://h/a/b/c/"
    assert _normalize_url("https://h/ok?x=1") == "https://h/ok?x=1"   # clean unchanged


def test_sqlmap_url_hard_dedup_blocks_repeat():
    ex = _executor(cookies={"sid": "1"})
    calls = {"n": 0}
    ex._ssh = lambda cmd, timeout=300: (calls.__setitem__("n", calls["n"] + 1), ("no injection", "", 0))[1]
    ex._waf_sqlmap_tamper = lambda: ""
    ex._tool_sqlmap_url({"url": "http://t/vulnerabilities/fi/.?page=include.php", "param": "page"})
    first = calls["n"]
    # A different malformed variant of the SAME endpoint/param must be treated as a repeat.
    ok2, out2 = ex._tool_sqlmap_url({"url": "http://t/vulnerabilities/fi/?page=x", "param": "page"})
    assert "skipped" in out2.lower()
    assert calls["n"] == first          # no extra sqlmap run


def test_already_tested_normalizes_and_dedups():
    ex = _executor()
    assert ex._already_tested("sqlmap_url", "http://t/fi/.?page=1", "page") is False
    assert ex._already_tested("sqlmap_url", "http://t/fi/?page=2", "page") is True   # same after normalize
    assert ex._already_tested("sqlmap_url", "http://t/other?id=1", "id") is False     # different endpoint


def test_get_available_providers_honours_disabled(monkeypatch):
    from agenticscanner.config import config
    monkeypatch.setenv("AI_DISABLED_PROVIDERS", "gemini,groq,openrouter,huggingface,ollama")
    provs = config.get_available_providers()
    for dead in ("gemini", "groq", "openrouter", "huggingface", "ollama"):
        assert dead not in provs


# ═══════════════════ stealth-by-default + WAF auto-detect (WAF hardening) ═══════════════════


def test_curl_applies_stealth_by_default():
    cap = {}
    ex = _executor()
    ex._ssh = lambda cmd, timeout=300: (cap.__setitem__("cmd", cmd), ("", "", 0))[1]
    ex._curl("http://t/x")
    cmd = cap["cmd"]
    assert "-A " in cmd                      # rotating real browser User-Agent
    assert "Accept-Language" in cmd
    assert "Sec-Fetch" in cmd


def test_curl_stealth_can_be_disabled():
    cap = {}
    ex = _executor()
    ex._ssh = lambda cmd, timeout=300: (cap.__setitem__("cmd", cmd), ("", "", 0))[1]
    ex._curl("http://t/x", use_stealth=False)
    assert "Sec-Fetch" not in cap["cmd"]


def test_curl_feeds_waf_detector_from_headers():
    from agenticscanner.scanners.waf import WAFDetector
    ex = _executor()
    waf = WAFDetector()
    ex._engine_ref = type("E", (), {"_waf": waf})()
    ex._ssh = lambda cmd, timeout=300: (
        "HTTP/2 200\r\nserver: cloudflare\r\ncf-ray: 8abc123-LHR\r\ncf-cache-status: DYNAMIC\r\n\r\n<html>ok</html>",
        "", 0)
    ex._curl("http://t/", include_response_headers=True)
    assert waf.status.detected and waf.status.waf_name == "cloudflare"


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))


# ───────────────── render-crawl -> extra_requests converter ─────────────────

def test_render_crawl_to_extra_builds_requests():
    # Mirrors ModernWebScanner's REAL output shape: raw intercepted XHR (with bodies) come via the
    # scanner's api_calls attribute (raw_api_calls); scan_page returns body-less `api_endpoints` +
    # `links` + `forms`; crawl_spa returns `unique_endpoints`.
    raw = [
        {"url": "https://t/rest/user/login", "method": "POST", "post_data": '{"email":"a","password":"b"}'},
        {"url": "https://t/api/products?q=1", "method": "GET", "post_data": None},
        {"url": "https://t/api/products?q=1", "method": "GET", "post_data": None},  # dup -> collapsed
    ]
    page = {
        "api_endpoints": [{"url": "https://t/api/basket", "method": "GET"}],   # categorized (no body)
        "links": ["https://t/about", "https://t/#/login"],
        "forms": [
            {"action": "https://t/contact", "method": "POST",
             "inputs": [{"name": "msg", "value": ""}, {"name": "email", "value": "x"}]},
            {"action": "https://t/search", "method": "GET", "inputs": [{"name": "term", "value": ""}]},
        ],
    }
    spa = {"unique_endpoints": ["https://t/dashboard", "https://t/orders"], "api_calls": []}
    extra = ToolExecutor._render_crawl_to_extra(page, spa, {"Cookie": "s=1"}, raw_api_calls=raw)
    pairs = {(e["method"], e["url"]) for e in extra}
    assert ("POST", "https://t/rest/user/login") in pairs
    assert ("GET", "https://t/api/products?q=1") in pairs
    assert ("GET", "https://t/api/basket") in pairs          # categorized api_endpoints
    assert ("GET", "https://t/about") in pairs               # rendered link
    assert ("POST", "https://t/contact") in pairs
    assert ("GET", "https://t/dashboard") in pairs and ("GET", "https://t/orders") in pairs
    # dup api_call collapsed
    assert sum(1 for e in extra if e["url"] == "https://t/api/products?q=1") == 1
    # JSON body + content_type detected and preserved (SQLi apostrophe-safe later)
    login = [e for e in extra if e["url"].endswith("/login")][0]
    assert login["content_type"] == "json" and "password" in login["body"]
    # GET form folded into the query string
    srch = [e for e in extra if "/search" in e["url"]][0]
    assert "term=" in srch["url"]
    # auth headers propagated to every discovered request
    assert all(e["headers"].get("Cookie") == "s=1" for e in extra)


def test_render_crawl_to_extra_empty_safe():
    assert ToolExecutor._render_crawl_to_extra({}, {}, None) == []
    assert ToolExecutor._render_crawl_to_extra(None, None, None) == []


def _stub_web_audit_call(monkeypatch, ex, result=None):
    from agenticscanner.scanners import web_audit
    captured = {}

    def run(seed, **kwargs):
        captured["seed"] = seed
        captured.update(kwargs)
        return result or {"pages": 0, "insertion_points": 0, "findings": [], "discovered": []}

    monkeypatch.setattr(web_audit, "run_web_audit_sync", run)
    ex._ingest_web_audit = lambda *a: None
    ex._render_crawl_endpoints = lambda *a, **k: ([], "")
    return captured


def test_tool_web_audit_forwards_options_and_discovered_requests(monkeypatch):
    ex = _executor()
    request = {"method": "POST", "url": "http://t/api", "body": '{"name":"test"}',
               "content_type": "json", "headers": {"Content-Type": "application/json"}}
    out_of_scope = {"method": "GET", "url": "http://elsewhere.test/api"}
    ex._discovered_requests = [request, out_of_scope]
    ex._scope_manager = type("Scope", (), {
        "is_in_scope": lambda _self, url: url.startswith("http://t/")
    })()
    captured = _stub_web_audit_call(monkeypatch, ex)
    ex._render_crawl_endpoints = lambda *a, **k: (
        [dict(request), {"method": "GET", "url": "http://t/rendered"}], "rendered")
    ex._tool_web_audit({
        "url": "http://t/", "render": "true", "crawl": "false", "time_checks": "false"
    })

    assert captured["crawl"] is False
    assert captured["time_checks"] is False
    assert [(r["method"], r["url"]) for r in captured["extra_requests"]] == [
        ("POST", "http://t/api"), ("GET", "http://t/rendered")
    ]
    assert captured["extra_requests"][0]["headers"] == {"Content-Type": "application/json"}
    assert ex._discovered_requests == [out_of_scope]


def test_tool_web_audit_extra_request_validation_and_cap(monkeypatch):
    ex = _executor()
    valid_a = {"method": "GET", "url": "http://t/a"}
    valid_b = {"method": "POST", "url": "http://t/b", "body": "q=ok"}
    duplicate_b = dict(valid_b)
    ex._discovered_requests = [
        valid_a, valid_b, duplicate_b,
        {"method": "TRACE", "url": "http://t/trace"},
        {"method": "POST", "url": "http://t/large", "body": "x" * 16385},
        {"method": "GET", "url": "http://t/headers",
         "headers": {"Accept": "x" * 4097}},
    ]
    ex._scope_manager = type("Scope", (), {
        "is_in_scope": lambda _self, url: url.startswith("http://t/")
    })()
    monkeypatch.setenv("RENDER_CRAWL_MAX_REQUESTS", "2")
    captured = _stub_web_audit_call(monkeypatch, ex)
    ex._tool_web_audit({"url": "http://t/", "render": False})

    assert [(r["method"], r["url"]) for r in captured["extra_requests"]] == [
        ("GET", "http://t/a"), ("POST", "http://t/b")
    ]
    assert ex._discovered_requests == [
        {"method": "TRACE", "url": "http://t/trace"},
        {"method": "POST", "url": "http://t/large", "body": "x" * 16385},
        {"method": "GET", "url": "http://t/headers",
         "headers": {"Accept": "x" * 4097}},
    ]


def test_tool_web_audit_defaults_and_safe_request_limit(monkeypatch):
    ex = _executor()
    ex._discovered_requests = [{"method": "GET", "url": "http://t/a"}]
    monkeypatch.setenv("WEB_AUDIT_RENDER", "false")
    monkeypatch.setenv("RENDER_CRAWL_MAX_REQUESTS", "not-an-int")
    captured = _stub_web_audit_call(monkeypatch, ex)
    ex._tool_web_audit({"url": "http://t/"})

    assert captured["crawl"] is True
    assert captured["time_checks"] is True
    assert [r["url"] for r in captured["extra_requests"]] == ["http://t/a"]


def test_tool_web_audit_keeps_pool_when_audit_fails(monkeypatch):
    ex = _executor()
    request = {"method": "GET", "url": "http://t/a"}
    ex._discovered_requests = [request]
    captured = _stub_web_audit_call(monkeypatch, ex, result={"error": "offline test failure"})

    ok, output = ex._tool_web_audit({"url": "http://t/", "render": False})

    assert not ok and "offline test failure" in output
    assert captured["extra_requests"][0]["url"] == request["url"]
    assert ex._discovered_requests == [request]


# ─────────────── session guard / cookie-clobber (bench-surfaced) ───────────────

def _auth_executor(cookies=None):
    """Executor with the session-guard attrs that __init__ would set (bypassed by object.__new__)."""
    ex = _executor(cookies=cookies)
    ex._last_authenticated = False
    ex._auth_login = {}
    ex._session_last_checked = 0.0
    ex._tmp_tag = "test"
    return ex


def test_session_alive_true_on_200():
    ex = _auth_executor(cookies={"PHPSESSID":"x"})
    ex._curl = lambda *a, **k: ("HTTP/1.1 200 OK\r\n\r\n<html>", "", 0)
    assert ex._session_alive("http://t/account") is None  # HTTP success alone is not identity proof.


def test_session_alive_false_on_login_redirect():
    ex = _auth_executor(cookies={"PHPSESSID": "x"})
    ex._curl = lambda *a, **k: ("HTTP/1.1 302 Found\r\nLocation: login.php\r\n\r\n", "", 0)
    assert ex._session_alive("http://t/vulnerabilities/sqli/") is False


def test_session_alive_none_on_non_login_redirect():
    ex = _auth_executor(cookies={"PHPSESSID": "x"})
    ex._curl = lambda *a, **k: ("HTTP/1.1 302 Found\r\nLocation: /dashboard\r\n\r\n", "", 0)
    assert ex._session_alive("http://t/x") is None


def test_ensure_session_relogins_on_dead_session():
    ex = _auth_executor(cookies={"PHPSESSID": "stale"})
    ex._auth_login = {"url": "http://t/login.php", "username": "admin", "password": "password"}
    ex._session_alive = lambda url: False

    def fake_login(a):
        ex._auth_cookies["PHPSESSID"] = "fresh"
        return True, "logged in"
    ex._tool_login = fake_login

    note = ex._ensure_session("http://t/vulnerabilities/sqli/")
    assert "re-logged in" in note.lower()
    assert ex._last_authenticated is True
    assert ex._auth_cookies["PHPSESSID"] == "fresh"


def test_ensure_session_warns_without_stored_creds():
    ex = _auth_executor(cookies={"PHPSESSID": "stale"})
    ex._session_alive = lambda url: False
    note = ex._ensure_session("http://t/vulnerabilities/sqli/")
    assert "WARNING" in note and "DEAD" in note
    assert ex._last_authenticated is False


def test_ensure_session_noop_when_unauthenticated():
    ex = _auth_executor()  # no cookies
    assert ex._ensure_session("http://t/x") == ""


def test_ensure_session_throttled_when_recently_verified():
    import time as _t
    ex = _auth_executor(cookies={"PHPSESSID": "x"})
    ex._last_authenticated = True
    ex._session_last_checked = _t.monotonic()
    called = {"n": 0}
    ex._session_alive = lambda url: called.__setitem__("n", called["n"] + 1)
    assert ex._ensure_session("http://t/x") == ""
    assert called["n"] == 0  # skipped the probe


def test_login_and_scan_does_not_clobber_good_session_on_failed_login():
    ex = _auth_executor(cookies={"PHPSESSID":"good", "security":"low"})
    ex._last_authenticated = True
    ex._ssh = _verified_login_ssh(fail=True)
    ok, msg = ex._tool_login_and_scan({"url":"http://t/login", "username":"admin", "password":"wrong",
        "verify_url":"http://t/account", "success_marker":"Account identity verified"})
    assert not ok and ex._auth_cookies["PHPSESSID"] == "good" and "KEEPING" in msg


def test_login_and_scan_commits_and_stores_creds_on_success():
    ex = _auth_executor()
    ex._ssh = _verified_login_ssh()
    ok, msg = ex._tool_login_and_scan({"url":"http://t/login", "username":"admin", "password":"password",
        "verify_url":"http://t/account", "success_marker":"Account identity verified"})
    assert ok and ex._auth_cookies["PHPSESSID"] == "AUTHED"
    assert ex._auth_login["username"] == "admin" and ex._auth_login["verify_url"] == "http://t/account"


def test_adaptive_verification_does_not_promote_unverified_findings():
    import asyncio
    from agenticscanner.scanners.adaptive_scanner import AdaptiveScanner, ScanState

    state = ScanState(target="http://t")
    original = {"id": "candidate-1", "category": "sqli", "url": "http://t/?id=1",
                "verified": False}
    state.findings = [original, {"id": "fp-1", "category": "xss", "url": "http://t/?q=1",
                                  "verified": True}]
    state.false_positives = ["fp-1"]
    scanner = AdaptiveScanner()
    verified = asyncio.run(scanner._verify_findings(state))
    assert verified == [original]
    assert verified[0]["verified"] is False


def test_recon_host_inventory_is_normalized_bounded_and_scope_aware():
    eng = _engine()
    eng.target = "http://t.example"
    eng.kb = KnowledgeBase(target=eng.target)
    eng._scope = None
    eng._extract_knowledge("subfinder", {"target": "t.example"},
                           "API.T.EXAMPLE.\nweb.t.example\nunrelated.example\n192.0.2.10")
    assert eng.kb.hosts_discovered == ["t.example", "api.t.example", "web.t.example", "192.0.2.10"]
    assert eng.kb.add_host("api.t.example") is False
    assert eng.kb.add_host("bad host") is False


def test_api_bola_false_json_or_candidate_does_not_create_finding():
    eng = _engine()
    eng._auto_detect_findings(
        "api_bola", {"url": "http://t/users/{id}"},
        '[*] BOLA candidates only — a second verified identity is required\n'
        '{"vulnerable": false, "candidate_ids": [{"id": "2"}]}')
    assert not any(f.category == "api_bola" for f in eng.kb.findings)


class _AdvancedSQLiClient:
    def __init__(self, handler):
        self.handler = handler
        self.payloads = []

    async def send(self, method, url, **kwargs):
        from types import SimpleNamespace
        payload = (kwargs.get("data") or kwargs.get("params") or {}).get("q", "")
        self.payloads.append((method, payload))
        status, text = self.handler(payload)
        return SimpleNamespace(status=status, text=text, headers={})


def test_advanced_sqli_baseline_sql_error_is_not_a_new_finding():
    import asyncio
    from agenticscanner.scanners.advanced_sqli import AdvancedSQLiScanner

    client = _AdvancedSQLiClient(lambda payload: (500, "MySQL SQL syntax error on every page"))
    scanner = AdvancedSQLiScanner(client)
    assert asyncio.run(scanner.scan_error_based("http://t/search", "q")) == []


def test_advanced_sqli_error_identifies_actual_new_dbms_error():
    import asyncio
    from agenticscanner.scanners.advanced_sqli import AdvancedSQLiScanner

    def respond(payload):
        if "extractvalue" in payload:
            return 500, "MySQL XPATH syntax error: '8.0'"
        return 200, "ordinary page"
    scanner = AdvancedSQLiScanner(_AdvancedSQLiClient(respond))
    findings = asyncio.run(scanner.scan_error_based("http://t/search", "q"))
    assert len(findings) == 1
    assert findings[0].verified is True and findings[0].dbms == "mysql"


def test_advanced_sqli_boolean_requires_two_matched_pairs_not_cross_product():
    import asyncio
    from agenticscanner.scanners.advanced_sqli import AdvancedSQLiScanner

    def respond(payload):
        comparisons = re.findall(r"(\d+)=(\d+)", payload)
        if any(left != right for left, right in comparisons):
            return 200, "no rows"
        return 200, "row " * 80
    scanner = AdvancedSQLiScanner(_AdvancedSQLiClient(respond))
    findings = asyncio.run(scanner.scan_boolean_based("http://t/search", "q"))
    assert len(findings) == 1 and findings[0].verified is True
    assert "173=173" in findings[0].payload or "1=1" in findings[0].payload


def test_advanced_sqli_union_requires_evaluated_arithmetic_not_keywords():
    import asyncio
    from agenticscanner.scanners.advanced_sqli import AdvancedSQLiScanner

    def respond(payload):
        fields = re.search(r"UNION SELECT (.*?)--", payload)
        if fields:
            expressions = re.findall(r"(\d+)\*(\d+)", fields.group(1))
            if expressions and fields.group(1).startswith("NULL,"):
                left, right = expressions[0]
                return 200, f"version user database <b>{int(left) * int(right)}</b>"
        return 200, "version user database ordinary application text"
    scanner = AdvancedSQLiScanner(_AdvancedSQLiClient(respond))
    findings = asyncio.run(scanner.scan_union_based("http://t/search", "q"))
    assert len(findings) == 1
    assert findings[0].verified is True and findings[0].dbms == "unknown"
    assert "arithmetic" in findings[0].evidence


def test_advanced_sqli_time_rejects_globally_slow_control():
    import asyncio
    from agenticscanner.scanners.advanced_sqli import AdvancedSQLiScanner

    scanner = AdvancedSQLiScanner(client=None)
    controls = 0

    async def response(url, param, payload, method=None):
        nonlocal controls
        if payload == "test":
            controls += 1
            elapsed = 0.1 if controls <= 3 else 5.2
        else:
            elapsed = 5.2
        return {"status": 200, "text": "same", "headers": {}, "elapsed": elapsed}

    scanner._send_payload = response
    assert asyncio.run(scanner.scan_time_based("http://t/search", "q")) == []


def test_advanced_sqli_stacked_never_fires_destructive_payloads():
    import asyncio
    from agenticscanner.scanners.advanced_sqli import AdvancedSQLiScanner

    scanner = AdvancedSQLiScanner(client=None)
    calls = []

    async def response(url, param, payload, method=None):
        calls.append(payload)
        return {"status": 200, "text": "same", "headers": {}, "elapsed": 0.1}

    scanner._send_payload = response
    assert asyncio.run(scanner.scan_stacked_queries("http://t/search", "q")) == []
    assert not any(re.search(r"INSERT|UPDATE|COPY|xp_cmdshell", payload, re.I) for payload in calls)
