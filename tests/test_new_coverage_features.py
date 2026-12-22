"""Unit tests for recon tool wrappers, API pagination/filter checks, and web_audit coverage_ledger."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest

from agenticscanner.tools.recon_wrappers import (
    ArjunTool,
    FfufTool,
    KatanaTool,
    XSStrikeTool,
    format_ssh_command,
)


def test_recon_wrappers_build_and_parse():
    k = KatanaTool()
    cmd = k.build_command("https://example.test", depth=2, js_crawl=True)
    assert cmd[:3] == ["katana", "-u", "https://example.test"]
    assert "-jc" in cmd
    parsed = k.parse_output('{"request": {"endpoint": "https://example.test/api/v1"}}\n')
    assert parsed["urls"] == ["https://example.test/api/v1"]

    a = ArjunTool()
    assert a.build_command("https://example.test/search", method="POST")[:4] == [
        "arjun", "-u", "https://example.test/search", "-m"
    ]
    assert a.parse_output("Parameters found: debug, filter\n")["parameters"] == ["debug", "filter"]

    f = FfufTool()
    fcmd = f.build_command("https://example.test")
    assert "https://example.test/FUZZ" in fcmd
    fparsed = f.parse_output('{"url": "https://example.test/admin", "status": 200, "length": 120}\n')
    assert fparsed["count"] == 1

    x = XSStrikeTool()
    xcmd = x.build_command("https://example.test/?q=1", crawl=True)
    assert "--crawl" in xcmd
    assert x.parse_output("Payload: <svg> reflected\n")["count"] == 1

    ssh_str = format_ssh_command(k, "https://example.test", depth=2)
    assert ssh_str.startswith("katana ")


def test_recon_wrappers_reject_unsafe_urls():
    k = KatanaTool()
    with pytest.raises(ValueError):
        k.build_command("https://example.test;id")
    with pytest.raises(ValueError):
        k.build_command("ftp://example.test")


def test_api_security_pagination_and_filter_checks():
    from agenticscanner.scanners.api_security import APISecurityScanner

    class _FakeClient:
        async def send(self, method="GET", url="", params=None, **kwargs):
            if params and "limit" in params:
                return SimpleNamespace(status=200, text="x" * 6000, headers={}, url=url, error="")
            if params and "sort" in params:
                return SimpleNamespace(status=500, text="SQL syntax error near invalid_col_test", headers={}, url=url, error="")
            return SimpleNamespace(status=200, text="[]", headers={}, url=url, error="")

    scanner = APISecurityScanner(_FakeClient())
    findings = asyncio.run(scanner.scan_pagination_and_filtering("https://example.test", ["https://example.test/api/users"]))
    cats = {f.category for f in findings}
    assert "api_pagination_abuse" in cats
    assert "api_filter_sort_injection" in cats
