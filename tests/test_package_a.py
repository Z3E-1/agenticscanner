"""Unit tests for Paket A: JS chunk/endpoint feedback, SSH recon tool handlers, and AssetGraph merger."""
from __future__ import annotations

import asyncio
import json
from types import SimpleNamespace

from agenticscanner.agents._agp_common import AVAILABLE_TOOLS
from agenticscanner.agents._tool_executor import ToolExecutor
from agenticscanner.infra.asset_graph import build_asset_graph_from_discovery
from agenticscanner.scanners.js_analysis import JSAnalysisScanner, scan_js_analysis


def test_a1_a2_js_chunk_manifest_and_discovered_out():
    class _FakeClient:
        async def send(self, method="GET", url="", **kwargs):
            if url == "https://example.test/":
                return SimpleNamespace(
                    status=200,
                    text='<link rel="modulepreload" href="/assets/main.js">',
                )
            if url.endswith("/assets/main.js"):
                return SimpleNamespace(
                    status=200,
                    text='import("./lazy-admin.js"); fetch("/api/v1/health");',
                )
            if url.endswith("/assets/lazy-admin.js"):
                return SimpleNamespace(
                    status=200,
                    text='fetch("/api/v2/admin/users"); const s = "https://admin.example.test/panel";',
                )
            return SimpleNamespace(status=404, text="")

    discovered = {"endpoints": set(), "hosts": set()}
    findings = asyncio.run(scan_js_analysis(_FakeClient(), ["https://example.test/"], discovered_out=discovered))
    assert isinstance(findings, list)
    assert "/api/v1/health" in discovered["endpoints"]
    assert "/api/v2/admin/users" in discovered["endpoints"]
    assert "admin.example.test" in discovered["hosts"]

    scanner = JSAnalysisScanner(_FakeClient())
    chunks = scanner._extract_chunk_urls('const c = "/_next/static/chunks/dashboard.js";', "https://example.test/")
    assert "https://example.test/_next/static/chunks/dashboard.js" in chunks


def test_a3_recon_tools_in_available_tools_and_executor_ssh():
    for name in ("katana", "arjun", "ffuf", "xsstrike"):
        assert name in AVAILABLE_TOOLS

    ex = ToolExecutor.__new__(ToolExecutor)
    calls = []

    def fake_ssh(cmd, timeout=180):
        calls.append(cmd)
        if cmd.startswith("katana "):
            return '{"request":{"endpoint":"https://example.test/api"}}\n', "", 0
        if cmd.startswith("arjun "):
            return "Parameters found: debug, role\n", "", 0
        if cmd.startswith("ffuf "):
            return '{"url":"https://example.test/admin","status":200,"length":50}\n', "", 0
        return "Payload: <svg> reflected\n", "", 0

    ex._ssh = fake_ssh
    ex._get_target = lambda: "https://example.test"

    ok1, out1 = ex._tool_katana({"target": "https://example.test", "depth": 2})
    ok2, out2 = ex._tool_arjun({"target": "https://example.test/search", "method": "GET"})
    ok3, out3 = ex._tool_ffuf({"target": "https://example.test"})
    ok4, out4 = ex._tool_xsstrike({"target": "https://example.test/?q=1"})

    assert ok1 and "/api" in out1
    assert ok2 and "debug" in out2
    assert ok3 and "/admin" in out3
    assert ok4 and "reflected" in out4
    assert len(calls) == 4


def test_a4_build_asset_graph_from_multi_source_discovery():
    crtsh = json.dumps([{"name_value": "api.example.test\n*.dev.example.test\nevil.other.org"}])
    graph = build_asset_graph_from_discovery(
        "example.test",
        subfinder_out="api.example.test\nstaging.example.test\n",
        amass_out="portal.example.test\n",
        crtsh_json=crtsh,
        js_hosts=["cdn.example.test", "bad.other.net"],
        endpoints=["https://api.example.test/v1/users", "https://example.test/login"],
    )
    summary = graph.summary()
    assert summary["by_type"]["root_domain"] == 1
    assert summary["by_type"]["subdomain"] == 5  # api, dev, staging, portal, cdn
    assert summary["by_type"]["endpoint"] == 2
    api_node = graph.find_by_dedup_key("subdomain:api.example.test")
    assert api_node is not None
    assert set(api_node.sources) == {"subfinder", "crtsh", "discovery"}
