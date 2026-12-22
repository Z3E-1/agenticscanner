"""Unit tests for second-order SSTI/SQLi detection and HTML report sections."""
from __future__ import annotations

import asyncio
from pathlib import Path
from types import SimpleNamespace

from jinja2 import Template

from agenticscanner.scanners.web_audit import (
    InsertionPoint,
    Request,
    SiteMap,
    _detect_second_order_ssti_sqli,
)


def test_detect_second_order_ssti_and_sqli():
    store: dict[str, str] = {"comment": ""}

    class _FakeClient:
        async def send(self, req: Request, **kwargs):
            from urllib.parse import unquote_plus
            if req.method == "POST":
                # Simulate persisting the decoded user comment
                store["comment"] = unquote_plus(req.body or "")
                return SimpleNamespace(status=200, text="saved", headers={}, url=req.url, error="")
            body = store["comment"]
            # Simulate template engine evaluating {{700*131}} -> 91700
            if "zqssti0{{700*131}}" in body:
                return SimpleNamespace(status=200, text="<p>zqssti091700</p>", headers={}, url=req.url, error="")
            # Simulate SQL syntax error triggered on later read
            if "zqsql0'" in body:
                return SimpleNamespace(
                    status=500,
                    text="You have an error in your SQL syntax near zqsql0",
                    headers={},
                    url=req.url,
                    error="",
                )
            return SimpleNamespace(status=200, text="<p>clean</p>", headers={}, url=req.url, error="")

    sm = SiteMap("https://example.test")
    get_req = Request(method="GET", url="https://example.test/comments", headers={})
    sm.requests.append(get_req)

    from agenticscanner.scanners.web_audit import enumerate_insertion_points
    post_req = Request(method="POST", url="https://example.test/comments", headers={}, body="comment=hi", content_type="application/x-www-form-urlencoded")
    ip = [p for p in enumerate_insertion_points(post_req) if p.name == "comment"][0]

    findings = asyncio.run(_detect_second_order_ssti_sqli(_FakeClient(), sm, [ip]))
    cats = {f.category for f in findings}
    assert "ssti" in cats
    assert "sqli" in cats


def test_report_html_renders_ledger_asset_graph_and_correlations():
    html_src = Path("agenticscanner/templates/report.html").read_text(encoding="utf-8")
    tpl = Template(html_src)
    rendered = tpl.render(
        target="https://example.test",
        findings=[],
        findings_count={"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "total": 0},
        knowledge_base={"technologies": [], "open_ports": [], "urls_discovered": []},
        api_coverage_html="",
        coverage_ledger={"summary": {"total_cells": 22, "terminal_cells": 20, "open_cells": 2, "completion_ratio": 0.909}},
        asset_graph={"summary": {"total_assets": 4, "by_type": {"root_domain": 1, "endpoint": 3}}},
        correlations=[{
            "category": "sqli",
            "static_rule_id": "PY-SQL-FSTRING",
            "static_file": "app/search.py",
            "static_line": 18,
            "dynamic_url": "https://example.test/search",
            "combined_confidence": 0.99,
        }],
    )
    assert "Coverage Ledger" in rendered
    assert "90.9%" in rendered
    assert "Asset Graph" in rendered
    assert "Source-to-Live Correlations" in rendered
    assert "PY-SQL-FSTRING" in rendered
