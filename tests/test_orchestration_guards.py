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
    args = {"url": "http://t/vulnerabilities/sqli/?id=1"}
    e._note_tool_outcome("sqlmap_url", True, "Parameter: id (GET)", args)
    assert "BLOCKED" in e._stop_block_message("sqlmap_url", {"url": "http://t/vulnerabilities/sqli/?id=1"})


# ── ORCH-1: confirming-tool protection, outcome tracking, confirm driver ─────

def test_is_confirm_protected():
    e = _engine()
    assert e._is_confirm_protected("sqlmap_url", {"url": "http://t/?id=1"}) is True
    e._note_tool_outcome("sqlmap_url", True, "Parameter: id (GET)", {"url": "http://t/?id=1"})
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


# ─────────────── ORCH-4: deterministic coverage planner ───────────────

def test_form_fields_for_base_collects_all_get_fields():
    e = _engine()
    e.kb.parameters_found = [
        "http://t/vulnerabilities/sqli/?id=1",
        "http://t/vulnerabilities/sqli/?Submit=1",
        "http://t/other/?q=1",
    ]
    assert e._form_fields_for_base("http://t/vulnerabilities/sqli/") == ["id", "Submit"]


def test_build_param_url_includes_companion_fields():
    e = _engine()
    url = e._build_param_url("http://t/vulnerabilities/sqli/", "id", ["id", "Submit"])
    assert url == "http://t/vulnerabilities/sqli/?id=1&Submit=Submit"


def test_coverage_worklist_filters_benign_and_builds_companion_cells():
    e = _engine()
    e.kb.parameters_found = [
        "http://t/vulnerabilities/sqli/?id=1",
        "http://t/vulnerabilities/sqli/?Submit=1",   # companion, not a target
        "http://t/config/?C=1",                       # Apache sort link, benign target
        "http://t/vulnerabilities/fi/?page=1",        # LFI-hinted param
    ]
    cells = e._coverage_worklist()
    tools = {(c[0], c[2][2]) for c in cells}
    # id -> sqli + xss ; page -> sqli + xss + lfi ; benign C filtered out
    assert ("sqlmap_url", "sqli") in tools
    assert ("xss_test", "xss") in tools
    assert ("lfi_test", "lfi") in tools
    # the sqli cell for id carries the companion Submit field
    sqli_id = next(c for c in cells if c[2] == (e._norm_base("http://t/vulnerabilities/sqli/"), "id", "sqli"))
    assert "Submit=Submit" in sqli_id[1]["url"]
    # no cell targets the benign C param
    assert not any(c[2][1] == "C" for c in cells)


def test_coverage_worklist_post_form_param():
    e = _engine()
    e.kb.parameters_found = ["POST http://t/login.php -> username"]
    cells = e._coverage_worklist()
    assert ("sqlmap_forms", "sqli-form") in {(c[0], c[2][2]) for c in cells}


def test_planner_adds_transport_and_template_classes():
    e = _engine()
    e.kb.parameters_found = ["http://t/preview?url=1"]
    categories = {c[2][2] for c in e._coverage_worklist()}
    assert {"sqli", "xss", "ssti", "nosqli", "crlf", "ssrf", "redirect"} <= categories


def test_post_command_cell_retains_companions_and_deduplicates_form():
    e = _engine()
    e.kb.parameters_found = ["POST http://t/exec -> ip", "POST http://t/exec -> Submit"]
    cells = e._coverage_worklist()
    assert sum(c[0] == "sqlmap_forms" for c in cells) == 1
    command = next(c for c in cells if c[0] == "cmdi_test")
    assert command[1] == {"url": "http://t/exec", "param": "ip",
                           "method": "POST", "data": "Submit=Submit"}


def test_post_extension_does_not_schedule_foreign_hosts():
    e = _engine()
    e.target = "http://t/"
    e.kb.parameters_found = ["POST http://foreign/exec -> ip"]
    assert e._coverage_worklist() == []


def test_post_command_uses_captured_values_including_csrf():
    from urllib.parse import parse_qs
    e = _engine()
    e.kb.parameters_found = ["POST http://t/exec -> ip"]
    e._coverage_forms = {("POST", "http://t/exec"): {
        "ip": "127.0.0.1", "csrf_token": "a+b&c", "Submit": "Run", "optional": ""}}
    args = next(c[1] for c in e._coverage_worklist() if c[0] == "cmdi_test")
    assert parse_qs(args["data"], keep_blank_values=True) == {
        "csrf_token": ["a+b&c"], "Submit": ["Run"], "optional": [""]}


def test_planner_respects_same_host_scope_exclusion():
    e = _engine()
    e.target = "http://t/"
    e._scope = types.SimpleNamespace(is_in_scope=lambda url: "/excluded" not in url)
    e.kb.parameters_found = ["http://t/excluded?id=1", "POST http://t/excluded -> ip"]
    assert not e._coverage_worklist()


def test_post_planner_schedules_native_detectors_with_body():
    e = _engine()
    e.kb.parameters_found = ["POST http://t/preview -> url"]
    e._coverage_forms = {("POST", "http://t/preview"): {"url": "https://example.org", "csrf": "token"}}
    cells = e._coverage_worklist()
    assert {"xss-post", "ssti-post", "nosqli-post", "crlf-post", "ssrf-post", "redirect-post"} <= {c[2][2] for c in cells}
    for tool, args, key in cells:
        if key[2].endswith("-post"):
            assert args["method"] == "POST" and "csrf=token" in args["data"]


def test_planner_prioritizes_sqli_and_skips_attempted():
    e = _engine()
    e.kb.parameters_found = ["http://t/sqli/?id=1", "http://t/sqli/?Submit=1"]
    tool, args, key = e._planner_next_action()
    assert tool == "sqlmap_url" and key[2] == "sqli" and "Submit=Submit" in args["url"]
    # mark it attempted -> planner moves on to the xss cell
    e._mark_cov_attempted(key)
    tool2, _args2, key2 = e._planner_next_action()
    assert key2[2] == "xss"


def test_planner_skips_only_the_confirmed_sqli_input():
    e = _engine()
    e.kb.parameters_found = ["http://t/sqli/?id=1"]
    e._note_tool_outcome("sqlmap_url", True, "Parameter: id (GET)", {"url": "http://t/sqli/?id=1"})
    tool, args, key = e._planner_next_action()
    # sqli cell skipped (already confirmed) -> first cell offered is xss
    assert key is None or key[2] != "sqli"


def test_coverage_outcomes_report_untested_clean_and_confirmed_cells():
    e = _engine()
    e.kb.parameters_found = ["http://t/sqli/?id=1"]
    cells = e._coverage_worklist()
    sqli = next(c for c in cells if c[2][2] == "sqli")
    xss = next(c for c in cells if c[2][2] == "xss")
    e._mark_cov_attempted(sqli[2])
    e._note_tool_outcome("sqlmap_url", False, "all tested parameters do not appear to be injectable",
                         {"url": sqli[1]["url"], "param": "id"})
    outcomes = {row["class"]: row["outcome"] for row in e._coverage_outcomes()}
    assert outcomes["sqli"] == "clean"
    assert outcomes["xss"] == "untested"
    e._note_tool_outcome("xss_test", True, "[!!!] XSS CONFIRMED", xss[1])
    finding = types.SimpleNamespace(url=xss[1]["url"], category="xss", verified=False)
    e._record_verified_coverage("xss_test", xss[1], [finding])
    assert next(row for row in e._coverage_outcomes() if row["class"] == "xss")["outcome"] == "attempted"
    finding.verified = True
    e._record_verified_coverage("xss_test", xss[1], [finding])
    e.kb.parameters_found.append("http://t/sqli/?sort=1")
    xss_by_param = {row["parameter"]: row["outcome"]
                    for row in e._coverage_outcomes() if row["class"] == "xss"}
    assert xss_by_param == {"id": "confirmed", "sort": "untested"}


def test_failed_dump_and_timeout_do_not_veto_other_sqli_inputs():
    e = _engine()
    args = {"url": "http://t/sqli?id=1", "param": "id"}
    clean = "all tested parameters do not appear to be injectable"
    e._note_tool_outcome("sqlmap_dump", False, clean, args)
    e._note_tool_outcome("sqlmap_url", False, f"connection timed out\n{clean}", args)
    assert e._dead_sqli_bases() == set()
    e._note_tool_outcome("sqlmap_url", False, clean, args)
    assert e._dead_sqli_bases() == {"http://t/sqli"}
    assert not e._is_confirm_protected("sqlmap_url", args)
    assert e._is_confirm_protected("sqlmap_url", {"url": "http://t/sqli?sort=1", "param": "sort"})
    assert e._is_confirm_protected("sqlmap_post", {**args, "data": "id=1"})


# ─────────────── ORCH-4 scope filtering (out-of-scope never driven) ───────────────

def test_cell_in_scope_filters_foreign_host_when_target_set():
    e = _engine()
    e.target = "http://192.168.190.131:8080/"
    assert e._cell_in_scope("http://192.168.190.131:8080/vulnerabilities/sqli/?id=1") is True
    assert e._cell_in_scope("https://www.youtube.com/watch?v=1") is False
    assert e._cell_in_scope("http://www.irongeek.com/i.php?page=1") is False


def test_cell_in_scope_allows_when_unconfigured():
    e = _engine()  # no target, no scope
    assert e._cell_in_scope("http://t/x?id=1") is True


def test_coverage_worklist_drops_out_of_scope_params():
    e = _engine()
    e.target = "http://192.168.190.131:8080/"
    e.kb.parameters_found = [
        "http://192.168.190.131:8080/vulnerabilities/sqli/?id=1",
        "https://www.youtube.com/watch?v=1",
        "http://www.irongeek.com/i.php?page=1",
    ]
    cells = e._coverage_worklist()
    hosts = {c[2][0] for c in cells}
    assert any("192.168.190.131" in h for h in hosts)
    assert not any("youtube" in h or "irongeek" in h for h in hosts)
