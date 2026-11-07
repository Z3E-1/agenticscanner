from pathlib import Path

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
