"""Offline evidence tests for API security misconfiguration findings."""
import asyncio
from types import SimpleNamespace

from agenticscanner.scanners.api_security import APISecurityScanner


class FakeClient:
    async def send(self, method="GET", url="", **kwargs):
        status = 404 if url.endswith("/internal") else 200
        return SimpleNamespace(
            status=status,
            text="debug console" if url.endswith("/debug") and status == 200 else "ordinary page",
            headers={"X-Content-Type-Options": "nosniff"},
        )


def test_debug_endpoint_requires_path_evidence_and_successful_response():
    scanner = APISecurityScanner(FakeClient())
    endpoints = [
        "http://testasp.fixture.invalid/",
        "http://testasp.fixture.invalid/contest/latest",
        "http://testasp.fixture.invalid/internal",
        "http://testasp.fixture.invalid/debug",
    ]

    findings = asyncio.run(scanner.scan_security_misconfig("http://testasp.fixture.invalid", endpoints))
    debug = [finding for finding in findings if finding.technique == "debug_endpoint_exposure"]

    assert [finding.url for finding in debug] == ["http://testasp.fixture.invalid/debug"]
    assert debug[0].verified is True
