from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import parse_qsl

import pytest

from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
from agenticscanner.agents import _tool_executor
from agenticscanner.intel.memory import ScanSession, SessionManager


def test_same_action_variants_survive_capture_planning_and_resume(monkeypatch, tmp_path):
    def form(mode):
        return {"action": "/save", "method": "POST", "inputs": [
            {"name": "ip", "value": "127.0.0.1"}, {"name": "mode", "value": mode},
            {"name": "csrf_token", "value": "old"}]}
    pages = [{"url": "http://lab.test/forms", "forms": [form("A"), form("B")]},
             {"url": "http://lab.test/other", "forms": [form("A")]}]
    scanner = SimpleNamespace(scan_page=AsyncMock(), crawl_spa=AsyncMock(return_value={"pages": pages}),
                              _browser=None, _playwright=None)
    monkeypatch.setattr(_tool_executor, "ModernWebScanner", lambda **kwargs: scanner)
    engine = object.__new__(AgenticPentestEngine)
    engine._scope = None
    engine.kb = SimpleNamespace(urls_discovered=[], parameters_found=[])
    executor = object.__new__(_tool_executor.ToolExecutor)
    executor._engine_ref = engine
    executor._auth_cookies = {}
    executor._auth_headers = {}
    executor._ingest_render_crawl_forms("http://lab.test/")
    assert len(engine._coverage_form_variants) == 3
    ids = set(engine._coverage_form_variants)
    pages[0]["forms"][0]["inputs"][-1]["value"] = "fresh"
    executor._ingest_render_crawl_forms("http://lab.test/")
    assert set(engine._coverage_form_variants) == ids
    engine.kb.parameters_found.append("http://lab.test/search?q=test")

    def verify(eng):
        cells = eng._coverage_worklist()
        selected = [(args, key) for tool, args, key in cells if tool == "sqlmap_post" and args["param"] == "ip"]
        assert len(selected) == len({key for _, key in selected}) == 3
        assert len({eng._sqlmap_cell("sqlmap_post", args) for args, _ in selected}) == 3
        assert {(args["form_source"], dict(parse_qsl(args["data"]))["mode"]) for args, _ in selected} == {
            ("http://lab.test/forms", "A"), ("http://lab.test/forms", "B"), ("http://lab.test/other", "A")}
        for args, key in selected:
            assert eng._coverage_action_key("sqlmap_post", args) == key
        assert all("form_variant" not in args for _, args, key in cells if key[0].endswith("/search"))
        eng._cov_attempted = {selected[0][1]}
        assert eng._planner_next_action()[2] != selected[0][1]
        assert len([row for row in eng._coverage_outcomes() if row["tool"] == "sqlmap_post" and row["parameter"] == "ip"]) == 3
        return selected

    before = verify(engine)
    manager = SessionManager(str(tmp_path))
    manager.save(ScanSession(session_id="variants", coverage_forms=engine._persisted_coverage_forms()))
    resumed = object.__new__(AgenticPentestEngine)
    resumed._scope = None
    resumed.kb = engine.kb
    resumed._restore_coverage_forms(manager.load("variants").coverage_forms)
    assert verify(resumed) == before


def test_refresh_selects_matching_companions_and_rejects_ambiguity():
    executor = object.__new__(_tool_executor.ToolExecutor)
    executor._native_form_tokens = lambda args, body: ("http://lab.test/forms", ["csrf_token"])
    def html(mode, token):
        return f'<form method="post" action="/save"><input name="ip" value="127.0.0.1"><input name="mode" value="{mode}"><input name="csrf_token" value="{token}"></form>'
    executor._curl = lambda *a, **kw: (html("A", "fresh-a") + html("B", "fresh-b"), "", 0)
    args = {"url": "http://lab.test/save", "form_variant": "variant-a", "param": "ip",
            "data": "ip=127.0.0.1&mode=A&csrf_token=old"}
    result = executor._refresh_native_form(args, "ip=probe&mode=A&csrf_token=old")
    assert dict(parse_qsl(result)) == {"ip": "probe", "mode": "A", "csrf_token": "fresh-a"}
    executor._curl = lambda *a, **kw: (html("A", "one") + html("A", "two"), "", 0)
    with pytest.raises(ValueError, match="Could not refresh"):
        executor._refresh_native_form(args, args["data"])
