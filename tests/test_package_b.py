"""Unit tests for Paket B: WAF-feedback evasive retry (B1), business logic & 403 bypass probes (B2/B3),
and deepened cache deception header/delimiter handling (B4).
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

from agenticscanner.scanners.business_logic_probes import (
    probe_access_control_bypass,
    probe_business_logic,
)
from agenticscanner.scanners.cache_deception import CacheDeceptionScanner
from agenticscanner.scanners.web_audit import (
    ActiveAuditor,
    Request,
    enumerate_insertion_points,
)


def test_b1_send_evasive_uses_live_waf_feedback():
    seen_urls = []

    class _FakeWafClient:
        def __init__(self):
            self.calls = 0

        def preferred_evasion(self, url):
            return ["double_url_encode", "case_variation"]

        def recommended_delay(self, url):
            return 0.0

        async def send(self, req, **kwargs):
            seen_urls.append(req.url)
            self.calls += 1
            if self.calls == 1:
                return SimpleNamespace(status=403, text="Access Denied", error="", headers={})
            return SimpleNamespace(status=200, text="ok", error="", headers={})

    auditor = ActiveAuditor(_FakeWafClient())
    req = Request(method="GET", url="https://example.test/search?q=hi", headers={})
    ip = [p for p in enumerate_insertion_points(req) if p.name == "q"][0]
    resp = asyncio.run(auditor._send_evasive(ip, "' OR 1=1--"))
    assert resp.status == 200
    assert len(seen_urls) == 2
    # double_url_encode should be tried first (double-encoded quote = %2527)
    assert "%2527" in seen_urls[1]


def test_b2_business_logic_negative_price_and_role_tampering():
    class _FakeClient:
        async def send(self, req, **kwargs):
            body = req.body or ""
            if "price=-1" in body:
                return SimpleNamespace(status=200, text="Order placed for -1 USD", error="", headers={})
            if "role=admin" in body:
                return SimpleNamespace(status=200, text="Updated role: admin", error="", headers={})
            return SimpleNamespace(status=200, text="Order placed for 10 USD role: user", error="", headers={})

    req = Request(
        method="POST",
        url="https://example.test/checkout",
        headers={},
        body="price=10&role=user",
        content_type="application/x-www-form-urlencoded",
    )
    points = [p for p in enumerate_insertion_points(req) if p.kind == "body"]
    findings = asyncio.run(probe_business_logic(_FakeClient(), points))
    techs = {f.technique for f in findings}
    assert "business_logic_negative_value" in techs
    assert "business_logic_privilege_tampering" in techs


def test_b3_access_control_bypass_headers_and_path_norm():
    class _FakeHeaderClient:
        async def send(self, req, **kwargs):
            if req.headers.get("X-Original-URL") == "/admin":
                return SimpleNamespace(status=200, text="Admin dashboard secret panel data here", error="", headers={})
            return SimpleNamespace(status=403, text="Forbidden", error="", headers={})

    f1 = asyncio.run(probe_access_control_bypass(_FakeHeaderClient(), ["https://example.test/admin"]))
    assert len(f1) == 1
    assert f1[0].technique == "header_override_403_bypass"
    assert f1[0].verified is True

    class _FakePathClient:
        async def send(self, req, **kwargs):
            if "/..;/admin" in req.url:
                return SimpleNamespace(status=200, text="Admin OK", error="", headers={})
            return SimpleNamespace(status=403, text="Forbidden", error="", headers={})

    f2 = asyncio.run(probe_access_control_bypass(_FakePathClient(), ["https://example.test/admin"]))
    assert len(f2) == 1
    assert f2[0].technique == "path_norm_semicolon_traversal_bypass"


def test_b4_cache_deception_lowercase_headers_and_no_store_respect():
    scanner = CacheDeceptionScanner(client=None)
    # Lowercase headers with HIT must be detected
    resp_hit = SimpleNamespace(headers={"x-cache": "HIT", "cache-control": "public, max-age=300"})
    assert scanner._get_cache_headers(resp_hit)["cached"] is True

    # private / no-store must NOT be treated as cached even if max-age is present
    resp_priv = SimpleNamespace(headers={"cache-control": "private, no-store, max-age=0"})
    assert scanner._get_cache_headers(resp_priv)["cached"] is False

    # Semicolon delimiter confusion pattern must be present
    assert any(";" in p for p in scanner.confusion_patterns)
