"""Smoke & contract regression tests for the 10 advanced scanner modules that
previously had zero unit tests in tests/.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace


def _make_response(status: int = 200, text: str = "<html><body>ok</body></html>", headers: dict | None = None):
    return SimpleNamespace(
        status=status,
        first_status=status,
        text=text,
        headers=headers or {"content-type": "text/html"},
        url="http://example.test/",
        error="",
        elapsed=0.01,
    )


class _FakeClient:
    """Minimal httpx-like async client matching web_audit's adapter."""

    def __init__(self, responder=None):
        self.calls: list[dict] = []
        self._responder = responder

    async def send(self, request=None, **kwargs):
        if request is not None:
            record = {
                "method": getattr(request, "method", "GET"),
                "url": getattr(request, "url", ""),
                "headers": getattr(request, "headers", {}),
                "body": getattr(request, "body", ""),
            }
        else:
            record = dict(kwargs)
        self.calls.append(record)
        if self._responder is not None:
            return self._responder(record)
        return _make_response()


def test_deserialization_handles_grouped_and_string_params():
    from agenticscanner.scanners.deserialization import scan_deserialization

    client = _FakeClient()
    res_grouped = asyncio.run(scan_deserialization(client, [("http://example.test/item", ["payload_data"])]))
    assert isinstance(res_grouped, list)
    # Must NOT iterate over single characters of "payload_data"
    assert not any(len(str(c.get("params") or "")) == 1 for c in client.calls)

    client2 = _FakeClient()
    res_str = asyncio.run(scan_deserialization(client2, [("http://example.test/item", "payload_data")]))
    assert isinstance(res_str, list)


def test_prototype_pollution_handles_grouped_and_string_params():
    from agenticscanner.scanners.prototype_pollution import scan_prototype_pollution

    client = _FakeClient()
    res_grouped = asyncio.run(scan_prototype_pollution(client, [("http://example.test/api", ["filter_name"])]))
    assert isinstance(res_grouped, list)

    client2 = _FakeClient()
    res_str = asyncio.run(scan_prototype_pollution(client2, [("http://example.test/api", "filter_name")]))
    assert isinstance(res_str, list)


def test_auth_flaws_smoke():
    from agenticscanner.scanners.auth_flaws import scan_auth_flaws

    client = _FakeClient()
    findings = asyncio.run(scan_auth_flaws(client, ["http://example.test/login"]))
    assert isinstance(findings, list)


def test_cache_deception_smoke():
    from agenticscanner.scanners.cache_deception import scan_cache_deception

    client = _FakeClient()
    findings = asyncio.run(scan_cache_deception(client, ["http://example.test/profile"]))
    assert isinstance(findings, list)


def test_dom_clobbering_smoke():
    from agenticscanner.scanners.dom_clobbering import scan_dom_clobbering

    client = _FakeClient()
    findings = asyncio.run(scan_dom_clobbering(client, ["http://example.test/"]))
    assert isinstance(findings, list)


def test_graphql_scanner_smoke():
    from agenticscanner.scanners.graphql_scanner import scan_graphql

    client = _FakeClient()
    findings = asyncio.run(scan_graphql(client, "http://example.test/"))
    assert isinstance(findings, list)


def test_http_smuggling_smoke():
    from agenticscanner.scanners.http_smuggling import scan_http_smuggling

    client = _FakeClient()
    findings = asyncio.run(scan_http_smuggling(client, ["http://example.test/"]))
    assert isinstance(findings, list)


def test_race_conditions_smoke():
    from agenticscanner.scanners.race_conditions import scan_race_conditions

    client = _FakeClient()
    findings = asyncio.run(scan_race_conditions(client, [{"url": "http://example.test/coupon"}]))
    assert isinstance(findings, list)


def test_websocket_scanner_smoke():
    from agenticscanner.scanners.websocket_scanner import scan_websocket

    findings = asyncio.run(scan_websocket("http://127.0.0.1:1/"))
    assert isinstance(findings, list)


def test_transport_tls_exports_importable():
    from agenticscanner.scanners.transport_tls import (
        TLSFingerprintedClient,
        TLSRequest,
        TLSResponse,
        create_tls_client,
    )

    assert callable(create_tls_client)
    assert TLSFingerprintedClient is not None
    req = TLSRequest(method="GET", url="http://example.test/", headers={})
    assert req.method == "GET"
    resp = TLSResponse(status=200, headers={}, text="ok", url="http://example.test/", elapsed_ms=0.0)
    assert resp.status == 200
