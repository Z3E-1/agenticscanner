from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import parse_qsl

from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
from agenticscanner.agents import _tool_executor
from agenticscanner.intel.memory import ScanSession, SessionManager


def test_duplicate_fields_capture_plan_and_resume(monkeypatch, tmp_path):
    pairs = [("ip", "127.0.0.1"), ("tag", "one"), ("tag", "two"),
             ("optional", ""), ("csrf_token", "a+b&c"), ("Submit", "Run")]
    scanner = SimpleNamespace(
        scan_page=AsyncMock(), _browser=None, _playwright=None,
        crawl_spa=AsyncMock(return_value={"pages": [{"url": "http://lab.test/form", "forms": [
            {"action": "/exec", "method": "POST", "inputs": [
                {"name": name, "value": value} for name, value in pairs]}]}]}))
    monkeypatch.setattr(_tool_executor, "ModernWebScanner", lambda **kwargs: scanner)
    engine = object.__new__(AgenticPentestEngine)
    engine._scope = None
    engine.kb = SimpleNamespace(urls_discovered=[], parameters_found=[])
    executor = object.__new__(_tool_executor.ToolExecutor)
    executor._engine_ref = engine
    executor._auth_cookies = {}
    executor._auth_headers = {}
    assert executor._ingest_render_crawl_forms("http://lab.test/") > 0

    def check_plan(eng):
        cells = eng._coverage_worklist()
        for tool in ("sqlmap_post", "xss_test", "cmdi_test"):
            args = next(args for name, args, key in cells if name == tool and args.get("param") == "ip")
            expected = [(name, value) for name, value in pairs if tool != "cmdi_test" or name != "ip"]
            assert parse_qsl(args["data"], keep_blank_values=True) == expected
            assert args["form_source"] == "http://lab.test/form"

    check_plan(engine)
    manager = SessionManager(str(tmp_path))
    manager.save(ScanSession(session_id="duplicate-fields", coverage_forms=engine._persisted_coverage_forms()))
    resumed = object.__new__(AgenticPentestEngine)
    resumed._scope = None
    resumed.kb = engine.kb
    resumed._restore_coverage_forms(manager.load("duplicate-fields").coverage_forms)
    check_plan(resumed)


def test_restore_rejects_malformed_pair_records():
    engine = object.__new__(AgenticPentestEngine)
    engine._restore_coverage_forms([
        {"method": "POST", "url": "http://lab.test/bad", "fields": [["tag"]]},
        {"method": "POST", "url": "http://lab.test/invalid", "fields": [["tag", {}]]},
        {"method": "POST", "url": "http://lab.test/good", "fields": [["tag", "one"], ["tag", "two"]]},
    ])
    assert engine._coverage_forms == {("POST", "http://lab.test/good"): [["tag", "one"], ["tag", "two"]]}
