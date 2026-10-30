"""CRAWL-1: the render-crawl browser must carry the captured session so it crawls the
AUTHENTICATED surface. Pure unit test of the cookie-record conversion (no browser launch).

ModernWebScanner imports only stdlib at module load (Playwright is imported lazily inside
_ensure_browser), so no stubbing is needed — importing the class is safe offline.
"""
from agenticscanner.tools.browser_automation import ModernWebScanner


def test_cookies_stored_and_converted_to_playwright_records():
    sc = ModernWebScanner(cookies={"PHPSESSID": "abc", "security": "low"},
                          extra_headers={"X-Test": "1"})
    recs = sc._playwright_cookies("http://t:8080/")
    assert {"name": "PHPSESSID", "value": "abc", "url": "http://t:8080/"} in recs
    assert {"name": "security", "value": "low", "url": "http://t:8080/"} in recs
    assert sc._extra_headers == {"X-Test": "1"}


def test_no_cookies_yields_empty_records():
    sc = ModernWebScanner()
    assert sc._playwright_cookies("http://t/") == []
    assert sc._auth_cookies == {}
