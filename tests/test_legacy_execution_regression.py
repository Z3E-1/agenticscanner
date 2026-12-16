"""Legacy execution regressions: no SAFE-1 admission, approval or policy mode."""
import asyncio
import inspect
import json
from types import SimpleNamespace

import pytest

from agenticscanner.agents._tool_executor import ToolExecutor
from agenticscanner.cli import scan
from agenticscanner.intel.memory import SessionManager
from agenticscanner.tools.browser_automation import ModernWebScanner


def bare_executor():
    executor = object.__new__(ToolExecutor)
    executor._scope_manager = None
    executor._engine_ref = None
    executor._auth_cookies = {}
    executor._auth_headers = {}
    executor._tool_registry = None
    return executor


def test_engine_accepts_nmap_host_alias():
    from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
    from agenticscanner.agents.models import ScanPhase

    engine = object.__new__(AgenticPentestEngine)
    engine._stop_blocked = {}
    engine._current_phase = ScanPhase.RECON
    engine.kb = SimpleNamespace(is_duplicate_action=lambda _action, _args: False)
    args = {"host": "fixture.invalid"}

    should_break, should_continue, action, normalized = asyncio.run(
        engine._handle_action_routing("nmap_scan", args)
    )

    assert should_break is False and should_continue is False
    assert action == "nmap_scan"
    assert normalized["target"] == "fixture.invalid"


def test_nmap_handler_accepts_host_alias_without_network():
    executor = bare_executor()
    commands = []

    def fake_ssh(command, timeout=0):
        commands.append(command)
        return "80/tcp open http", "", 0

    executor._ssh = fake_ssh
    ok, output = executor._tool_nmap_scan({"host": "fixture.invalid", "args": "-sV"})

    assert ok is True and "80/tcp" in output
    assert commands == ["nmap -sV 'fixture.invalid'"]



def test_recon_autorun_includes_technology_and_waf_fingerprinting():
    executor = bare_executor()
    commands = []
    executor._bg_jobs = {}
    executor._ssh = lambda command, timeout=0: (commands.append(command) or "123", "", 0)

    ok, output = executor._tool_recon_async({"target": "https://fixture.invalid/"})

    assert ok is True
    assert any(command.startswith("nohup whatweb ") for command in commands)
    assert any(command.startswith("nohup wafw00f ") for command in commands)
    assert "whatweb" in output and "wafw00f" in output



def test_scan_cli_has_no_policy_configuration():
    parameters = inspect.signature(scan).parameters
    assert not any(name.startswith("policy_") for name in parameters)
    assert "legacy" in parameters  # Existing scripts remain compatible.


def test_native_handler_runs_without_admission_or_allowlist():
    executor = bare_executor()
    calls = []
    executor._tool_nmap_scan = lambda args: calls.append(args) or (True, "nmap executed")
    ok, output = executor.execute("nmap_scan", {"target": "127.0.0.1"})
    assert ok is True and output == "nmap executed"
    assert calls == [{"target": "127.0.0.1"}]


def test_registry_fallback_runs_without_profile_review():
    executor = bare_executor()
    result = SimpleNamespace(success=True, summary=lambda: "registry executed")
    instance = SimpleNamespace(is_available=True, scan=lambda target: result)
    executor._tool_registry = SimpleNamespace(_tool_instances={"custom_tool": instance})
    ok, output = executor.execute("custom_tool", {"target": "127.0.0.1"})
    assert ok is True and output == "registry executed"


def test_old_policy_checkpoint_is_read_as_legacy_scan_state(tmp_path):
    manager = SessionManager(str(tmp_path))
    path = tmp_path / "old.json"
    path.write_text(json.dumps({
        "session_id": "old", "target": "https://fixture.invalid", "status": "paused",
        "iteration": 7, "findings": [{"id": "F1"}], "execution_policy": {"mode": "approved"},
        "policy_required": True, "policy_journal_required": True,
    }), encoding="utf-8")
    loaded = manager.load("old")
    assert loaded is not None and loaded.iteration == 7
    assert loaded.findings == [{"id": "F1"}]
    assert not hasattr(loaded, "execution_policy")


def test_browser_uses_direct_playwright_context():
    scanner = ModernWebScanner()
    context = SimpleNamespace(close=lambda: None)
    browser = SimpleNamespace(new_context=lambda **options: _async_value((context, options)))
    scanner._browser = browser
    actual, options = asyncio.run(scanner._new_context("https://fixture.invalid", accept_downloads=False))
    assert actual is context and options == {"accept_downloads": False}


async def _async_value(value):
    return value


def test_engine_initializes_oob_verifier_and_writable_rag(tmp_path, monkeypatch):
    from agenticscanner.agents import _engine as module
    from agenticscanner.intel import memory

    executor = SimpleNamespace(_auth_cookies={}, _auth_headers={}, _oob_server=None)
    oob = SimpleNamespace(mode="fixture", initialize=lambda: True)
    verifier = SimpleNamespace(measure_baseline_latency=lambda target: None)
    rag = SimpleNamespace(read_only=False, _initialized=False, _collections={},
                          initialize=lambda: None, stats={})
    monkeypatch.setattr(module, "ToolExecutor", lambda: executor)
    monkeypatch.setattr(module, "OOBServer", lambda ssh_executor: oob)
    monkeypatch.setattr(module, "FindingVerifier", lambda **kwargs: verifier)
    monkeypatch.setattr(module, "ContextCompressor", None)
    monkeypatch.setattr(module, "ExploitChain", None)
    monkeypatch.setattr(module, "BountyReportGenerator", None)
    monkeypatch.setattr(memory, "SessionManager", lambda: SimpleNamespace())
    import agenticscanner.intel.rag as rag_module
    monkeypatch.setattr(rag_module, "RAGSystem", lambda read_only=False: rag)
    ai = SimpleNamespace(_providers={}, _provider_order=[],
                         get_context_window=lambda task_type: 4096)
    engine = module.AgenticPentestEngine(
        target="https://fixture.invalid", ai=ai, output_dir=str(tmp_path), enable_rag=True)
    try:
        assert engine._oob is oob
        assert engine._verifier is verifier
        assert engine._rag is rag and engine._rag.read_only is False
    finally:
        engine.close_session()
