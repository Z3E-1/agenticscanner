"""Triage diagnostics must not become confirmed coverage or candidate evidence."""
import pytest

from agenticscanner.agents.agentic_pentest import AgenticPentestEngine


@pytest.mark.parametrize("success,output,candidate", [
    (False, "[sqli_probe:error] boolean responses contain SQL errors; inconclusive", False),
    (False, "[sqli_probe:error] possible SQL candidate unavailable", False),
    (True, "[sqli_probe:clean] no boolean difference", False),
    (True, "[sqli_probe:error] candidate text inside an error", False),
    (True, "[session] session is DEAD; not executed\n[sqli_probe:maybe] candidate", False),
    (True, "[sqli_probe:maybe] candidate: repeated difference; confirmation required", True),
    (True, "param looks like a SQLi candidate (boolean differs)", True),
])
def test_triage_does_not_complete_confirmation_coverage(success, output, candidate):
    engine = object.__new__(AgenticPentestEngine)
    args = {"url": "http://lab.test/item?id=1", "param": "id"}
    engine._note_tool_outcome("sqli_probe", success, output, args)
    assert ("http://lab.test/item" in getattr(engine, "_sqli_candidates", set())) is candidate
    assert not getattr(engine, "_cov_attempted", set())
    assert not getattr(engine, "_coverage_results", {})
    assert not getattr(engine, "_positive_sqlmap_cells", set())
    assert not getattr(engine, "_negative_sqlmap_cells", {})


def test_triage_does_not_overwrite_previous_confirmation():
    engine = object.__new__(AgenticPentestEngine)
    args = {"url": "http://lab.test/item?id=1", "param": "id"}
    key = engine._coverage_action_key("sqlmap_url", args)
    engine._cov_attempted = {key}
    engine._coverage_results = {key: "confirmed"}
    engine._note_tool_outcome("sqli_probe", False, "[sqli_probe:error] timeout", args)
    assert engine._cov_attempted == {key}
    assert engine._coverage_results == {key: "confirmed"}
