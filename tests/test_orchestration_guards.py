"""Unit tests for the P0 orchestration guards (ORCH-1/2/3) added to AgenticPentestEngine.

These cover the pure helpers that gate the ReAct loop:
- ORCH-3 read-only churn cap (_readonly_cap_hit, _norm_base)
- ORCH-2 binding STOP block (_stop_block_message)
- ORCH-1 confirming-tool protection + confirm driver (_is_confirm_protected, _note_tool_outcome,
  _pending_sqli_confirm)

All offline — no HTTP/SSH. Heavy optional deps stubbed the same way the other test modules do.
"""
import sys, types
from unittest.mock import MagicMock

_STUB = [
    "pydantic", "aiohttp", "psutil", "paramiko", "paramiko.ssh_exception", "langchain_core",
    "langchain_core.language_models", "langchain_core.messages", "langchain_openai", "langchain_groq",
    "langchain_google_genai", "langchain_community", "langchain_community.chat_models",
    "langchain_community.llms", "groq", "google.generativeai", "openai", "chromadb", "tiktoken",
    "sentence_transformers", "dns", "dns.resolver", "shodan", "censys", "whois", "nmap", "jwt",
    "fpdf", "playwright", "playwright.async_api",
]
for _m in _STUB:
    if _m not in sys.modules:
        sys.modules[_m] = MagicMock()
if not hasattr(sys.modules["pydantic"], "BaseModel") or isinstance(getattr(sys.modules["pydantic"], "BaseModel"), MagicMock):
    sys.modules["pydantic"].BaseModel = type("BaseModel", (), {})
    sys.modules["pydantic"].Field = lambda *a, **k: None

import pytest  # noqa: E402
from agenticscanner.agents.agentic_pentest import AgenticPentestEngine  # noqa: E402


def _engine(iteration=5, urls=None):
    e = object.__new__(AgenticPentestEngine)
    e.iteration = iteration
    e._scope = None
    e._readonly_hits = {}
    e._stop_blocked = {}
    e._confirmed_inj_bases = set()
    e._sqli_candidates = set()
    e._sqlmap_driven = set()
    e.kb = types.SimpleNamespace(urls_discovered=urls or [], parameters_found=[], findings=[])
    return e


# ── ORCH-3: read-only churn cap ──────────────────────────────────────────────

def test_norm_base_collapses_variants():
    e = _engine()
    a = e._norm_base("http://t/Default.aspx?id=1")
    b = e._norm_base("http://t/default.aspx")
    c = e._norm_base("http://t/default.aspx/")
    assert a == b == c == "http://t/default.aspx"


def test_readonly_cap_blocks_after_threshold(monkeypatch):
    monkeypatch.setenv("SCAN_URL_FETCH_CAP", "3")
    e = _engine()
    url = {"url": "http://t/"}
    assert e._readonly_cap_hit("fetch_page", url) == ""   # 1
    assert e._readonly_cap_hit("fetch_page", url) == ""   # 2
    assert e._readonly_cap_hit("fetch_page", url) == ""   # 3
    msg = e._readonly_cap_hit("fetch_page", url)          # 4 -> blocked
    assert "BLOCKED" in msg and "exhausted" in msg


def test_readonly_cap_variants_share_one_counter(monkeypatch):
    monkeypatch.setenv("SCAN_URL_FETCH_CAP", "2")
    e = _engine()
    e._readonly_cap_hit("fetch_page", {"url": "http://t/Default.aspx"})
    e._readonly_cap_hit("curl_get", {"url": "http://t/default.aspx/"})
    # third hit on the same normalized base (different case/tool) is blocked
    assert "BLOCKED" in e._readonly_cap_hit("fetch_page", {"url": "http://t/default.aspx?x=1"})


def test_readonly_cap_ignores_non_readonly_tools():
    e = _engine()
    assert e._readonly_cap_hit("sqlmap_url", {"url": "http://t/?id=1"}) == ""


# ── ORCH-2: binding STOP block ───────────────────────────────────────────────

def test_stop_block_active_blocks_tool():
    e = _engine(iteration=5)
    e._stop_blocked = {"fetch_page": 7}
    msg = e._stop_block_message("fetch_page", {"url": "http://t/"})
    assert "BLOCKED" in msg and "STOP" in msg


def test_stop_block_expires():
    e = _engine(iteration=9)
    e._stop_blocked = {"fetch_page": 7}   # window ended at 7, now 9
    assert e._stop_block_message("fetch_page", {"url": "http://t/"}) == ""


def test_stop_block_never_blocks_unconfirmed_confirming_tool():
    e = _engine(iteration=5)
    e._stop_blocked = {"sqlmap_url": 7}
    # sqlmap_url on an UNCONFIRMED base is protected (ORCH-1 beats ORCH-2)
    assert e._stop_block_message("sqlmap_url", {"url": "http://t/vulnerabilities/sqli/?id=1"}) == ""


def test_stop_block_does_block_confirming_tool_once_confirmed():
    e = _engine(iteration=5)
    e._stop_blocked = {"sqlmap_url": 7}
    e._confirmed_inj_bases = {"http://t/vulnerabilities/sqli"}
    assert "BLOCKED" in e._stop_block_message("sqlmap_url", {"url": "http://t/vulnerabilities/sqli/?id=1"})


# ── ORCH-1: confirming-tool protection, outcome tracking, confirm driver ─────

def test_is_confirm_protected():
    e = _engine()
    assert e._is_confirm_protected("sqlmap_url", {"url": "http://t/?id=1"}) is True
    e._confirmed_inj_bases = {"http://t"}
    assert e._is_confirm_protected("sqlmap_url", {"url": "http://t/?id=1"}) is False
    assert e._is_confirm_protected("fetch_page", {"url": "http://t/?id=1"}) is False


def test_note_tool_outcome_records_confirmation():
    e = _engine()
    e._note_tool_outcome("sqlmap_url", True,
                         "GET parameter 'id' is vulnerable.\nParameter: id (GET)", {"url": "http://t/sqli/?id=1"})
    assert "http://t/sqli" in e._confirmed_inj_bases


def test_note_tool_outcome_records_candidate():
    e = _engine()
    e._note_tool_outcome("sqli_probe", True, "param looks like a SQLi candidate (boolean differs)",
                         {"url": "http://t/sqli/?id=1"})
    assert "http://t/sqli" in e._sqli_candidates


def test_pending_sqli_confirm_returns_unconfirmed_candidate():
    e = _engine(urls=["http://t/vulnerabilities/sqli/?id=1&Submit=Submit"])
    e._sqli_candidates = {"http://t/vulnerabilities/sqli"}
    assert e._pending_sqli_confirm() == "http://t/vulnerabilities/sqli/?id=1&Submit=Submit"


def test_pending_sqli_confirm_skips_confirmed_and_driven():
    e = _engine()
    e._sqli_candidates = {"http://t/a", "http://t/b"}
    e._confirmed_inj_bases = {"http://t/a"}
    e._sqlmap_driven = {"http://t/b"}
    assert e._pending_sqli_confirm() == ""   # a confirmed, b already driven
