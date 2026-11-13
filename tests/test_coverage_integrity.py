"""Offline regression checks for authentication-blocked coverage cells."""
import pytest
from types import SimpleNamespace

from agenticscanner.agents.agentic_pentest import AgenticPentestEngine


@pytest.mark.parametrize("param,method,expected", [
    ("sort", "GET", False), ("id", "POST", False), ("id", "GET", True),
])
def test_verified_coverage_requires_matching_input_and_method(param, method, expected):
    engine = object.__new__(AgenticPentestEngine)
    args = {"url": "http://lab.test/search?id=1&sort=name", "param": "id"}
    finding = SimpleNamespace(url=args["url"], category="xss", verified=True,
                              param=param, method=method)
    engine._record_verified_coverage("xss_test", args, [finding])
    key = engine._coverage_action_key("xss_test", args)
    assert (getattr(engine, "_coverage_results", {}).get(key) == "confirmed") is expected


def test_ambiguous_companion_query_and_unknown_post_method_are_not_confirmation():
    engine = object.__new__(AgenticPentestEngine)
    args = {"url": "http://lab.test/search?id=1&sort=name", "param": "id"}
    finding = SimpleNamespace(url=args["url"], category="xss", verified=True)
    engine._record_verified_coverage("xss_test", args, [finding])
    assert not getattr(engine, "_coverage_results", {})
    finding.param = "id"
    args.update(method="POST", data="id=1")
    engine._record_verified_coverage("xss_test", args, [finding])
    assert not getattr(engine, "_coverage_results", {})
    finding.full_evidence = SimpleNamespace(request="POST /search HTTP/1.1\r\n\r\nid=1")
    engine._record_verified_coverage("xss_test", args, [finding])
    assert engine._coverage_results[engine._coverage_action_key("xss_test", args)] == "confirmed"


@pytest.mark.parametrize("success,evidence", [
    (False, "all tested parameters do not appear to be injectable"),
    (True, "Parameter: id (GET)"),
])
def test_invalid_session_cannot_close_or_confirm_a_coverage_cell(success, evidence):
    engine = object.__new__(AgenticPentestEngine)
    args = {"url": "http://lab.test/sqli/?id=1", "param": "id"}
    key = engine._coverage_action_key("sqlmap_url", args)
    engine._cov_attempted = {key}  # Planner reserves the action before execution.
    engine._coverage_worklist = lambda: [("sqlmap_url", args, key)]
    output = "[session] WARNING: the authenticated session is DEAD; test not executed.\n" + evidence

    engine._note_tool_outcome("sqlmap_url", success, output, args)

    assert engine._coverage_outcomes()[0]["outcome"] == "skipped"
    assert not getattr(engine, "_positive_sqlmap_cells", set())
    assert not getattr(engine, "_negative_sqlmap_cells", {})
    assert engine._planner_next_action() == ("sqlmap_url", args, key)

    # A later, authenticated successful observation can confirm the cell normally.
    engine._note_tool_outcome("sqlmap_url", True, "Parameter: id (GET)", args)
    assert engine._coverage_outcomes()[0]["outcome"] == "confirmed"
    assert engine._planner_next_action() == (None, None, None)


@pytest.mark.parametrize("error", ["Connection reset by peer", "request timeout", "could not resolve host"])
def test_transient_failure_retries_once_after_fresh_cells(error):
    engine = object.__new__(AgenticPentestEngine)
    args = {"url": "http://lab.test/sqli/?id=1", "param": "id"}
    key = engine._coverage_action_key("sqlmap_url", args)
    other = {"url": "http://lab.test/search/?q=hello", "param": "q"}
    other_key = engine._coverage_action_key("xss_test", other)
    engine._cov_attempted = {key}
    engine._coverage_worklist = lambda: [("sqlmap_url", args, key), ("xss_test", other, other_key)]
    output = error + "\nall tested parameters do not appear to be injectable"
    engine._note_tool_outcome("sqlmap_url", False, output, args)
    assert engine._coverage_outcomes()[0]["outcome"] == "error"
    assert not getattr(engine, "_negative_sqlmap_cells", {})
    assert engine._planner_next_action() == ("xss_test", other, other_key)
    engine._mark_cov_attempted(other_key)
    assert engine._planner_next_action() == ("sqlmap_url", args, key)
    engine._note_tool_outcome("sqlmap_url", False, output, args)
    assert engine._planner_next_action() == (None, None, None)
    assert engine._coverage_outcomes()[0]["outcome"] == "error"


def test_successful_retry_confirms_after_transport_failure():
    engine = object.__new__(AgenticPentestEngine)
    args = {"url": "http://lab.test/sqli/?id=1", "param": "id"}
    key = engine._coverage_action_key("sqlmap_url", args)
    engine._coverage_worklist = lambda: [("sqlmap_url", args, key)]
    engine._note_tool_outcome("sqlmap_url", False, "Connection refused", args)
    assert engine._planner_next_action() == ("sqlmap_url", args, key)
    engine._note_tool_outcome("sqlmap_url", True, "Parameter: id (GET)", args)
    assert engine._coverage_outcomes()[0]["outcome"] == "confirmed"


def test_planner_retry_releases_executor_dedup_only_once():
    from agenticscanner.agents.agentic_pentest import ToolExecutor
    engine = object.__new__(AgenticPentestEngine)
    executor = object.__new__(ToolExecutor)
    executor._tested_targets = set()
    engine.executor = executor
    args = {"url": "http://lab.test/sqli/?id=1"}
    assert not executor._already_tested("sqlmap_url", args["url"])
    assert executor._already_tested("sqlmap_url", args["url"])
    engine._note_tool_outcome("sqlmap_url", False, "Connection reset", args)
    assert not executor._already_tested("sqlmap_url", args["url"])
    engine._note_tool_outcome("sqlmap_url", False, "Connection reset", args)
    assert executor._already_tested("sqlmap_url", args["url"])
