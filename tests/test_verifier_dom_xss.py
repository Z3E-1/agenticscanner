"""Unit tests for optional Playwright DOM XSS verification in FindingVerifier."""
from __future__ import annotations

from agenticscanner.scanners.verifier import FindingVerifier


class _FakeBrowser:
    def __init__(self, should_fire: bool):
        self.should_fire = should_fire
        self.seen: list[tuple[str, str]] = []

    async def check_dom_xss_canary(self, url: str, canary: str) -> bool:
        self.seen.append((url, canary))
        return self.should_fire


def test_verify_xss_uses_browser_dom_fallback_when_reflection_fails():
    browser = _FakeBrowser(should_fire=True)
    verifier = FindingVerifier(browser_scanner=browser)
    # Force SSH curl reflection miss
    verifier._ssh_exec = lambda cmd, timeout=15: ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>clean</html>", "", 0)

    res = verifier._verify_xss("https://example.test/search", "q", "", {})
    assert res.verified is True
    assert res.confidence == 0.95
    assert "DOM XSS canary" in res.reason
    assert len(browser.seen) == 1


def test_verify_xss_returns_unverified_when_dom_canary_does_not_fire():
    browser = _FakeBrowser(should_fire=False)
    verifier = FindingVerifier(browser_scanner=browser)
    verifier._ssh_exec = lambda cmd, timeout=15: ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>clean</html>", "", 0)

    res = verifier._verify_xss("https://example.test/search", "q", "", {})
    assert res.verified is False
    assert len(browser.seen) == 1
