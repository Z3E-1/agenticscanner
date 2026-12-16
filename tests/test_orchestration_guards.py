"""Unit tests for the P0 orchestration guards (ORCH-1/2/3) added to AgenticPentestEngine.

These cover the pure helpers that gate the ReAct loop:
- ORCH-3 read-only churn cap (_readonly_cap_hit, _norm_base)
- ORCH-2 binding STOP block (_stop_block_message)
- ORCH-1 confirming-tool protection + confirm driver (_is_confirm_protected, _note_tool_outcome,
  _pending_sqli_confirm)

All offline — no HTTP/SSH. Heavy optional deps stubbed the same way the other test modules do.
"""
import ast
import sys, types
from pathlib import Path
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
    e.target = "http://t"
    e.executor = types.SimpleNamespace(_auth_cookies={}, _auth_headers={}, _auth_login={},
                                      _last_authenticated=False)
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


def test_stop_block_respects_stop_after_first_negative_confirmation_attempt():
    e = _engine(iteration=5)
    e._stop_blocked = {"sqlmap_url": 7}
    args = {"url": "http://t/vulnerabilities/fi/?page=include.php"}
    e._note_tool_outcome(
        "sqlmap_url", True,
        "all tested parameters do not appear to be injectable", args,
    )
    assert "BLOCKED" in e._stop_block_message("sqlmap_url", args)


def test_confirmation_cell_exhaustion_blocks_repeat_without_supervisor_stop():
    e = _engine(iteration=5)
    args = {"url": "http://t/vulnerabilities/fi/?page=include.php"}
    e._note_tool_outcome(
        "sqlmap_url", True,
        "all tested parameters do not appear to be injectable", args,
    )
    assert "confirmation attempt" in e._confirm_exhausted_message("sqlmap_url", args)


def test_supervisor_cannot_force_exhausted_confirmation_cell():
    e = _engine(iteration=5)
    args = {"url": "http://t/vulnerabilities/fi/?page=include.php"}
    e._note_tool_outcome(
        "sqlmap_url", True,
        "all tested parameters do not appear to be injectable", args,
    )
    e._supervisor_directive = {
        "tool": "sqlmap_url",
        "url": args["url"],
        "param": "page",
        "raw": "run sqlmap_url",
    }
    e._supervisor_deviation = 1
    action, returned = e._enforce_supervisor("lfi_test", args)
    assert action == "lfi_test"
    assert returned == args
    assert e._supervisor_directive is None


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


def test_coverage_worklist_preserves_post_body_and_all_applicable_classes():
    e = _engine()
    e.executor._discovered_requests = [{
        "method": "POST",
        "url": "http://t/render",
        "body": "template=hello&next=/home&csrf=token",
        "content_type": "form",
    }]

    cells = e._coverage_worklist()
    by_class = {cell[2][2]: cell for cell in cells}

    assert set(("sqli-form", "xss", "ssti", "open_redirect", "csrf", "nosqli")) <= set(by_class)
    form_args = by_class["sqli-form"][1]
    assert form_args["method"] == "POST"
    assert "template=hello" in form_args["data"]
    assert "next=/home" in form_args["data"]
    assert form_args["target"].endswith("/render")


def test_coverage_worklist_preserves_nested_json_and_request_headers():
    e = _engine()
    e.executor._discovered_requests = [{
        "method": "PATCH",
        "url": "http://t/api/profile",
        "body": '{"user":{"name":"alice"},"next":"/home"}',
        "content_type": "json",
        "headers": {"Authorization": "Bearer fixture"},
    }]

    cells = e._coverage_worklist()
    xss = next(cell for cell in cells
               if cell[2][1] == "user.name" and cell[2][2] == "xss")

    assert xss[1]["method"] == "PATCH"
    assert xss[1]["content_type"] == "json"
    assert xss[1]["headers"]["Authorization"] == "Bearer fixture"
    assert xss[1]["data"] == '{"user":{"name":"alice"},"next":"/home"}'


def test_post_coverage_outcome_uses_method_aware_cell_key():
    e = _engine()
    e.kb.parameters_found = ["POST http://t/comment -> message"]
    _tool, _args, key = next(
        (tool, args, key) for tool, args, key in e._coverage_worklist()
        if key[2] == "xss"
    )
    expected = __import__(
        "agenticscanner.infra.identity_session",
        fromlist=["planner_attempt_key"],
    ).planner_attempt_key(e, key)

    e._note_tool_outcome("xss_test", True, "clean", {
        "url": "http://t/comment", "param": "message",
        "method": "POST", "data": "message=1",
    })

    assert expected in e._cov_attempted


def test_finish_is_gated_by_remaining_coverage_on_reporting_iteration():
    import asyncio
    e = _engine(iteration=1)
    e.max_iterations = 1
    e._current_phase = "reporting"
    e.kb.parameters_found = ["http://t/item?id=1"]

    should_break, should_continue, action, args = asyncio.run(
        e._handle_action_routing("finish", {"summary": "done"})
    )

    assert should_break is False and should_continue is False
    assert action == "sqlmap_url"
    assert args["param"] == "id"


def test_duplicate_finding_auto_finish_respects_remaining_coverage():
    import asyncio
    e = _engine(iteration=1)
    e._current_phase = "reporting"
    e._consecutive_dupes = 1
    e.kb.parameters_found = ["http://t/item?id=1"]
    e.kb.findings = [types.SimpleNamespace(
        category="headers", url="http://t/item", title="Missing CSP")]

    result = asyncio.run(e._handle_action_routing(
        "add_finding", {"category": "headers", "url": "http://t/item",
                        "title": "Missing CSP"}))

    assert result[0] is False and result[1] is False
    assert result[2] == "sqlmap_url"


def test_coverage_matrix_reports_pending_and_confirmed():
    e = _engine()
    e.kb.parameters_found = ["http://t/item?id=1"]
    e.kb.findings.append(types.SimpleNamespace(
        category="sqli", confirmed=True, verified=True, exploitable=True))
    report = e._coverage_matrix_report()

    assert report["status"] == "incomplete"
    assert report["classes"]["sqli"]["confirmed"] == 1
    assert report["classes"]["sqli"]["pending"] == 1
    assert report["classes"]["sqli"]["clean"] is None


def test_coverage_matrix_distinguishes_transport_errors_and_policy_blocks():
    for output, field in (("connection timed out", "errors"), ("BLOCKED: execution policy", "blocked")):
        e = _engine()
        e.kb.parameters_found = ["http://t/item?id=1"]
        e._note_tool_outcome("xss_test", False, output, {"url": "http://t/item?id=1", "param": "id"})
        row = e._coverage_matrix_report()["classes"]["xss"]
        assert row["attempted"] == 1 and row[field] == 1
        assert row["completed"] == 0 and row["clean"] is None


def test_run_loop_snapshots_progress_before_execution_and_marks_coverage_afterwards():
    source = (Path(__file__).resolve().parents[1] / "agenticscanner/agents/_engine.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == "AgenticPentestEngine")
    method = next(node for node in cls.body if isinstance(node, ast.AsyncFunctionDef) and node.name == "run")
    execute = next(node for node in ast.walk(method) if isinstance(node, ast.Call)
                   and isinstance(node.func, ast.Attribute) and node.func.attr == "execute"
                   and isinstance(node.func.value, ast.Attribute) and node.func.value.attr == "executor")
    snapshot = next(node for node in ast.walk(method) if isinstance(node, ast.Assign)
                    and any(isinstance(target, ast.Name) and target.id == "findings_before" for target in node.targets))
    assert snapshot.lineno < execute.lineno
    assert not any(isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                   and node.func.attr == "_mark_cov_attempted" for node in ast.walk(method))


def test_planner_prioritizes_sqli_and_skips_attempted():
    e = _engine()
    e.kb.parameters_found = ["http://t/sqli/?id=1", "http://t/sqli/?Submit=1"]
    tool, args, key = e._planner_next_action()
    assert tool == "sqlmap_url" and key[2] == "sqli" and "Submit=Submit" in args["url"]
    # mark it attempted -> planner moves on to the xss cell
    e._mark_cov_attempted(key)
    tool2, _args2, key2 = e._planner_next_action()
    assert key2[2] == "xss"


def test_planner_avoids_sqlmap_first_on_lfi_hinted_param():
    e = _engine()
    e.kb.parameters_found = [
        "http://t/files?page=include.php",
        "http://t/items?id=1",
    ]

    tool, args, key = e._planner_next_action()

    assert tool == "sqlmap_url"
    assert args["param"] == "id"
    assert key[2] == "sqli"


def test_sqlmap_action_adapts_to_lfi_parameter_before_heavy_run():
    e = _engine()

    action, args = e._adapt_action_to_parameter(
        "sqlmap_url", {"url": "http://t/file?page=include.php", "param": "page"})

    assert action == "lfi_test"
    assert args["param"] == "page"


def test_planner_does_not_treat_url_only_confirmation_as_identity_completion():
    e = _engine()
    e.kb.parameters_found = ["http://t/sqli/?id=1"]
    e._confirmed_inj_bases = {e._norm_base("http://t/sqli/")}
    tool, args, key = e._planner_next_action()
    # A URL-only legacy confirmation has no identity/parameter authority.
    assert key[2] == "sqli"


# ─────────────── ORCH-4 scope filtering (out-of-scope never driven) ───────────────

def test_cell_in_scope_filters_foreign_host_when_target_set():
    e = _engine()
    e.target = "http://192.168.190.131:8080/"
    assert e._cell_in_scope("http://192.168.190.131:8080/vulnerabilities/sqli/?id=1") is True
    assert e._cell_in_scope("https://www.youtube.com/watch?v=1") is False
    assert e._cell_in_scope("http://www.irongeek.com/i.php?page=1") is False


def test_cell_in_scope_allows_when_unconfigured():
    e = _engine()  # no target, no scope
    del e.target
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


def test_parameterized_seed_is_confirmed_on_first_exploitation_iteration():
    e = _engine(iteration=1)
    e.target = "http://t/vulnerabilities/sqli/?id=1&Submit=Submit"
    e._current_phase = "exploitation"
    tool, args = e._seed_target_confirmation()
    assert tool == "sqlmap_url"
    assert args == {"url": e.target, "param": "id"}
    e._note_tool_outcome("sqlmap_url", True, "not injectable", args)
    assert e._seed_target_confirmation() is None


def test_parameterized_seed_survives_replanner_reporting_phase():
    e = _engine(iteration=1)
    e.target = "http://t/vulnerabilities/sqli/?id=1&Submit=Submit"
    e._current_phase = "reporting"

    assert e._seed_target_confirmation() == (
        "sqlmap_url",
        {"url": e.target, "param": "id"},
    )


def test_root_seed_without_query_does_not_bypass_model_routing():
    e = _engine(iteration=1)
    e.target = "http://t/"
    e._current_phase = "exploitation"
    assert e._seed_target_confirmation() is None


# ── ORCH-1 (parse-time belt-and-suspenders) ─────────────────────────────────
# The dispatch-time guard (_stop_block_message) already protects unconfirmed
# confirming tools. These tests pin the PARSE-time exemption added to
# _parse_supervisor_directive so a supervisor "STOP sqlmap_url" line cannot
# strip the confirming tool from the suggested next action when the base has
# never been confirmed (the original DVWA zero-confirms failure mode).

def test_parse_supervisor_keeps_unconfirmed_confirming_tool():
    """ORCH-1: STOP sqlmap_url on an UNCONFIRMED base is ignored at parse time."""
    e = _engine()
    e._confirmed_inj_bases = set()
    tool, url, param = e._parse_supervisor_directive(
        "STOP sqlmap_url. sqlmap_url on http://t/vulnerabilities/sqli/?id=1 still needs confirming."
    )
    assert tool == "sqlmap_url", f"unconfirmed STOP must be ignored, got {tool!r}"
    assert "vulnerabilities/sqli" in url


def test_parse_supervisor_respects_stop_when_confirmed():
    """ORCH-1: once the base is confirmed, STOP sqlmap_url IS honored -> pivot."""
    e = _engine()
    e._confirmed_inj_bases = {"http://t/vulnerabilities/sqli"}
    tool, url, param = e._parse_supervisor_directive(
        "STOP sqlmap_url. Try xss_test on http://t/vulnerabilities/sqli/?id=1 instead."
    )
    assert tool != "sqlmap_url", f"confirmed STOP must be honored, got {tool!r}"
    assert tool == "xss_test"


def test_parse_supervisor_respects_stop_after_attempted_negative_confirmation():
    e = _engine()
    args = {"url": "http://t/vulnerabilities/fi/?page=include.php"}
    e._note_tool_outcome(
        "sqlmap_url", True,
        "all tested parameters do not appear to be injectable", args,
    )
    tool, url, param = e._parse_supervisor_directive(
        "STOP sqlmap_url. Try lfi_test on "
        "http://t/vulnerabilities/fi/?page=include.php instead."
    )
    assert tool == "lfi_test"
    assert "vulnerabilities/fi" in url


def test_parse_supervisor_uses_explicit_param_when_url_has_no_query():
    e = _engine()
    args = {"url": "http://t/vulnerabilities/fi/?page=include.php"}
    e._note_tool_outcome(
        "sqlmap_url", True,
        "all tested parameters do not appear to be injectable", args,
    )
    tool, _url, param = e._parse_supervisor_directive(
        'STOP sqlmap_url. xss_test({"url":"http://t/vulnerabilities/fi/",'
        '"param":"page"})'
    )
    assert tool == "xss_test"
    assert param == "page"
