"""Unit tests for SPA source map fetching and StaticAnalyzer integration."""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from agenticscanner.scanners.js_analysis import JSAnalysisScanner


def test_source_map_content_analysis_redacts_secrets_and_extracts_routes():
    raw_secret = "AKIA1234567890ABCDEF"
    payload = json.dumps({
        "version": 3,
        "sources": ["src/api/client.ts"],
        "sourcesContent": [
            f"""
            const aws = "{raw_secret}";
            el.innerHTML = userInput;
            fetch("/api/v2/admin/users");
            """
        ],
    })
    scanner = JSAnalysisScanner(client=None)
    findings = scanner.analyze_source_map_content("https://example.test/app.js.map", payload)

    cats = {f.category for f in findings}
    assert "secrets" in cats
    assert "xss" in cats
    assert "endpoint_discovery" in cats
    for f in findings:
        assert raw_secret not in f.evidence
        assert raw_secret not in f.code_snippet


def test_fetch_source_maps_enforces_same_origin_and_skips_data_urls():
    requested = []
    source_map = json.dumps({
        "version": 3,
        "sources": ["src/view.js"],
        "sourcesContent": ["eval(cmd);"],
    })

    class _FakeClient:
        async def send(self, method="GET", url="", **kwargs):
            requested.append(url)
            if url.endswith("app.js.map"):
                return SimpleNamespace(status=200, text=source_map)
            return SimpleNamespace(status=404, text="")

    js = (
        "//# sourceMappingURL=app.js.map\n"
        "//# sourceMappingURL=https://evil.example/other.js.map\n"
        "//# sourceMappingURL=data:application/json;base64,e30=\n"
    )
    scanner = JSAnalysisScanner(_FakeClient())
    findings = asyncio.run(scanner.fetch_and_analyze_source_maps("https://example.test/static/app.js", js))

    assert requested == ["https://example.test/static/app.js.map"]
    assert any(f.category == "code_injection" for f in findings)
