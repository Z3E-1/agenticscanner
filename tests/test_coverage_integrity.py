"""Offline regression checks for authentication-blocked coverage cells."""
import pytest

from agenticscanner.agents.agentic_pentest import AgenticPentestEngine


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
