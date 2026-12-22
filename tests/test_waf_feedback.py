"""Unit tests for centralized origin-level WAF/429 adaptive feedback tracker."""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

from agenticscanner.scanners.web_audit import Request, _AuditObservedClient


def test_waf_feedback_escalates_evasion_and_backoff():
    class _FakeInner:
        def __init__(self):
            self.seq = [200, 403, 429, 403, 403, 429, 403]
            self.idx = 0

        async def send(self, req, **kwargs):
            code = self.seq[min(self.idx, len(self.seq) - 1)]
            self.idx += 1
            return SimpleNamespace(status=code, text="Access Denied" if code == 403 else "ok", error="")

    client = _AuditObservedClient(_FakeInner())
    req = Request(method="GET", url="https://waf.example.test/search?q=1", headers={})

    asyncio.run(client.send(req))
    assert client.preferred_evasion(req.url) == ["none"]
    assert client.recommended_delay(req.url) == 0.0

    # Two blocks -> evasion level 1
    asyncio.run(client.send(req))
    asyncio.run(client.send(req))
    assert client.preferred_evasion(req.url)[0] == "url_encode"
    assert client.recommended_delay(req.url) > 0.0

    # More blocks/429s -> evasion level 2 and capped delay
    for _ in range(4):
        asyncio.run(client.send(req))
    assert client.preferred_evasion(req.url)[0] == "double_url_encode"
    assert client.recommended_delay(req.url) == 3.0

    summary = client.waf_summary()
    assert "waf.example.test" in summary
    assert summary["waf.example.test"]["evasion_level"] == 2
