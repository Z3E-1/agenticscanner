from pathlib import Path
import json

from jinja2 import Environment, FileSystemLoader, select_autoescape

from agenticscanner.reporting.exporter import export_markdown


def test_markdown_discloses_reduced_coverage_without_findings():
    text = export_markdown({"findings": [], "coverage_warnings": ["Static HTTP crawling only."]})
    assert "## Coverage limitations" in text
    assert "Static HTTP crawling only." in text
    assert "## Coverage limitations" not in export_markdown({"findings": []})


def test_html_discloses_and_escapes_coverage_warnings():
    templates = Path(__file__).resolve().parents[1] / "agenticscanner" / "templates"
    env = Environment(loader=FileSystemLoader(str(templates)), autoescape=select_autoescape(["html"]))
    report = {"findings": [], "findings_count": dict.fromkeys(("critical", "high", "medium", "low", "info", "total"), 0),
              "knowledge_base": {}, "coverage_warnings": ["Static only <script>bad()</script>"]}
    text = env.get_template("report.html").render(**report)
    assert "Coverage limitations" in text
    assert "&lt;script&gt;bad()&lt;/script&gt;" in text
    assert "<script>bad()</script>" not in text


def test_bounty_exports_preserve_limitations_without_findings(tmp_path):
    from agenticscanner.reporting.bounty_report import BountyReportGenerator

    warning = "Static only <script>bad()</script>"
    report = BountyReportGenerator(str(tmp_path)).generate(
        {"target": "http://lab.test", "findings": [], "coverage_warnings": [warning]})
    assert report["total_findings"] == 0
    saved = json.loads(next(tmp_path.glob("*.json")).read_text(encoding="utf-8"))
    assert saved["coverage_warnings"] == [warning]
    for extension in ("md", "html"):
        text = next(tmp_path.glob("*." + extension)).read_text(encoding="utf-8")
        assert "Coverage limitations" in text
        assert "&lt;script&gt;bad()&lt;/script&gt;" in text
        assert "<script>bad()</script>" not in text


def test_engine_exports_zero_findings_with_coverage_warnings(tmp_path, monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import AsyncMock, Mock
    from test_orchestration_guards import AgenticPentestEngine
    from agenticscanner.agents.models import KnowledgeBase

    engine = object.__new__(AgenticPentestEngine)
    engine.target = "http://lab.test"
    engine.session_id = "offline-report"
    engine.iteration = 0
    engine.start_time = 0
    engine.output_dir = tmp_path
    engine.log_file = tmp_path / "scan.log"
    engine.kb = KnowledgeBase()
    engine._interrupted = False
    engine._coverage_warnings = ["Static HTTP crawling only."]
    engine._coverage_outcomes = lambda: []
    for name in ("_waf", "_token_mgr", "_rag", "_secret_mgr", "_notifier", "_session_mgr"):
        setattr(engine, name, None)
    engine.ai = SimpleNamespace(chat=AsyncMock(return_value="No findings."))
    engine._bounty_report = SimpleNamespace(generate=Mock(return_value={"total_findings": 0}))
    export = Mock(return_value={})
    namespace = engine._generate_report.__func__.__globals__
    monkeypatch.setitem(namespace, "export_report", export)
    asyncio.run(engine._generate_report(0))
    assert export.call_count == 1
    assert export.call_args.args[0]["coverage_warnings"] == engine._coverage_warnings
    assert engine._bounty_report.generate.call_count == 1
    assert engine._bounty_report.generate.call_args.args[0]["coverage_warnings"] == engine._coverage_warnings
