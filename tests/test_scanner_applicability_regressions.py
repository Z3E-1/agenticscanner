"""Applicability regressions for optional web_audit scanner modules."""
import asyncio
from types import SimpleNamespace

from agenticscanner.scanners.api_security import APISecurityScanner
from agenticscanner.scanners.postmessage import PostMessageScanner


class StaticHTMLClient:
    def __init__(self):
        self.requests = []

    async def send(self, method="GET", url="", **kwargs):
        self.requests.append((method, url))
        return SimpleNamespace(
            status=200,
            text="<!DOCTYPE html><html><body><form><input type='password'></form></body></html>",
            headers={"content-type": "text/html; charset=utf-8"},
        )


def test_html_root_is_not_scanned_as_an_api():
    client = StaticHTMLClient()
    scanner = APISecurityScanner(client)
    findings = asyncio.run(scanner.scan_target("http://target.test/", ["http://target.test/"]))
    assert findings == []


def test_resource_consumption_requires_a_json_api_response():
    client = StaticHTMLClient()
    scanner = APISecurityScanner(client)
    findings = asyncio.run(scanner.scan_resource_consumption(
        "http://target.test", ["http://target.test/api/data"],
    ))
    assert findings == []
    # One applicability probe, not twenty rate-limit requests plus JSON DoS probes.
    assert len(client.requests) == 1


def test_missing_noopener_is_reverse_tabnabbing_not_postmessage():
    class LinksClient:
        async def send(self, method="GET", url="", **kwargs):
            return SimpleNamespace(
                status=200,
                text='<a href="https://example.invalid" target="_blank">external</a>',
                headers={"content-type": "text/html"},
            )

    findings = asyncio.run(PostMessageScanner(LinksClient()).scan_window_opener(
        "http://target.test/",
    ))
    assert len(findings) == 1
    assert findings[0].category == "reverse_tabnabbing"
    assert findings[0].technique == "missing_noopener"
