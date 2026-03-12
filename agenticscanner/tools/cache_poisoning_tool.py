"""
Cache Poisoning Tool — Web cache poisoning, cache deception, unkeyed header abuse.
"""
import hashlib
import logging
import random
import string
from dataclasses import dataclass, field
from typing import Optional

import aiohttp

logger = logging.getLogger(__name__)

# Headers commonly unkeyed by CDNs/caches
UNKEYED_HEADERS = [
    "X-Forwarded-Host",
    "X-Forwarded-Scheme",
    "X-Forwarded-Proto",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Host",
    "X-Forwarded-Server",
    "X-HTTP-Method-Override",
    "X-Amz-Website-Redirect-Location",
    "Fastly-SSL",
    "CF-Connecting-IP",
    "True-Client-IP",
    "X-Custom-IP-Authorization",
    "X-Originating-IP",
    "Transfer-Encoding",
    "X-Forwarded-Port",
    "X-Forwarded-For",
    "X-Real-IP",
    "X-Wap-Profile",
    "Pragma",
]

# Cache deception path suffixes
DECEPTION_SUFFIXES = [
    "/nonexistent.css",
    "/anything.js",
    "/style.css",
    "/img.png",
    "/data.json",
    "/.css",
    "/..%2f..%2fetc/passwd",
    "%0d%0aX-Injected: header",
    "/;/admin",
]


@dataclass
class CachePoisonResult:
    url: str
    vulnerable: bool
    technique: str
    unkeyed_header: str = ""
    cache_header: str = ""
    evidence: str = ""
    severity: str = "high"
    confidence: int = 0


class CachePoisoningTool:
    """Detect web cache poisoning and cache deception vulnerabilities."""

    name = "cache_poisoning_tester"
    description = "Test for web cache poisoning and cache deception vulnerabilities"

    def __init__(self, proxy: Optional[str] = None):
        self.proxy = proxy
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if not self._session or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=20),
                connector=aiohttp.TCPConnector(ssl=False),
            )
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    def _cache_buster(self, length: int = 8) -> str:
        return "".join(random.choices(string.ascii_lowercase + string.digits, k=length))

    async def _fetch(self, url: str, headers: Optional[dict] = None) -> tuple:
        """Fetch URL and return (status, headers_dict, body_text)."""
        session = await self._get_session()
        try:
            async with session.get(url, headers=headers, proxy=self.proxy, ssl=False, allow_redirects=False) as resp:
                body = await resp.text(errors="replace")
                return resp.status, dict(resp.headers), body
        except Exception as e:
            logger.debug(f"Fetch error for {url}: {e}")
            return None, {}, ""

    def _is_cached(self, headers: dict) -> bool:
        """Check if the response was served from cache."""
        cache_indicators = {
            "x-cache": ["hit", "mem"],
            "cf-cache-status": ["hit", "dynamic"],
            "x-varnish": None,  # presence = cached
            "age": None,
            "x-cache-hits": None,
            "x-served-by": None,
            "x-fastly-request-id": None,
        }
        for header, values in cache_indicators.items():
            val = headers.get(header, "").lower()
            if val:
                if values is None:
                    return True
                if any(v in val for v in values):
                    return True
        cache_control = headers.get("cache-control", "").lower()
        if "public" in cache_control or ("max-age" in cache_control and "no-cache" not in cache_control):
            return True
        return False

    async def test_unkeyed_headers(self, url: str) -> list[CachePoisonResult]:
        """Test each unkeyed header to see if its value is reflected in cached response."""
        results = []
        canary_base = self._cache_buster(6)

        for header_name in UNKEYED_HEADERS:
            canary = f"{canary_base}-{header_name[:4]}"
            cb = self._cache_buster()
            test_url = f"{url}{'&' if '?' in url else '?'}cb={cb}"

            # 1) Poison: send request with canary in unkeyed header
            poison_headers = {header_name: canary}
            status1, hdrs1, body1 = await self._fetch(test_url, headers=poison_headers)
            if status1 is None:
                continue

            # 2) Verify: fetch same URL without the header, check if canary persists
            status2, hdrs2, body2 = await self._fetch(test_url)
            if status2 is None:
                continue

            reflected = canary in body2
            cached = self._is_cached(hdrs2)

            if reflected and cached:
                results.append(CachePoisonResult(
                    url=test_url,
                    vulnerable=True,
                    technique="unkeyed_header_poisoning",
                    unkeyed_header=header_name,
                    cache_header=str({k: v for k, v in hdrs2.items() if "cache" in k.lower() or k.lower() == "age"}),
                    evidence=(
                        f"Header '{header_name}: {canary}' was reflected in cached response body "
                        f"without the header present. Response status: {status2}."
                    ),
                    confidence=85,
                ))

            elif reflected and not cached:
                results.append(CachePoisonResult(
                    url=test_url,
                    vulnerable=True,
                    technique="unkeyed_header_reflection",
                    unkeyed_header=header_name,
                    evidence=(
                        f"Header '{header_name}' value was reflected in response but cache status "
                        f"could not be confirmed. May be poisonable with repeated requests."
                    ),
                    severity="medium",
                    confidence=50,
                ))

        return results

    async def test_cache_deception(self, url: str, auth_cookies: Optional[dict] = None) -> list[CachePoisonResult]:
        """Test for web cache deception (accessing cached authenticated content)."""
        results = []
        session = await self._get_session()

        for suffix in DECEPTION_SUFFIXES:
            test_url = url.rstrip("/") + suffix
            cb = self._cache_buster()
            test_url_cb = f"{test_url}{'&' if '?' in test_url else '?'}cb={cb}"

            # 1) Request with auth cookies (victim)
            try:
                async with session.get(
                    test_url_cb, cookies=auth_cookies, proxy=self.proxy, ssl=False, allow_redirects=False,
                ) as resp:
                    auth_body = await resp.text(errors="replace")
                    auth_status = resp.status
                    auth_headers = dict(resp.headers)
            except Exception:
                continue

            if auth_status >= 400:
                continue

            # 2) Request without auth (attacker)
            try:
                async with session.get(
                    test_url_cb, proxy=self.proxy, ssl=False, allow_redirects=False,
                ) as resp:
                    noauth_body = await resp.text(errors="replace")
                    noauth_status = resp.status
                    noauth_headers = dict(resp.headers)
            except Exception:
                continue

            # If unauthenticated response contains authenticated content markers
            cached = self._is_cached(noauth_headers)
            bodies_match = noauth_body.strip() == auth_body.strip() and len(noauth_body) > 100

            if bodies_match and cached:
                results.append(CachePoisonResult(
                    url=test_url_cb,
                    vulnerable=True,
                    technique="cache_deception",
                    cache_header=str({k: v for k, v in noauth_headers.items() if "cache" in k.lower()}),
                    evidence=(
                        f"Cache deception via '{suffix}': authenticated response was cached and "
                        f"served to unauthenticated request. Body length: {len(noauth_body)} chars."
                    ),
                    severity="critical",
                    confidence=90,
                ))

        return results

    async def test_parameter_cloaking(self, url: str) -> list[CachePoisonResult]:
        """Test parameter cloaking (fat GET, parameter pollution) for cache poisoning."""
        results = []
        canary = self._cache_buster(10)
        
        # Test 1: Fat GET — send body with GET request
        cb = self._cache_buster()
        test_url = f"{url}{'&' if '?' in url else '?'}cb={cb}"
        session = await self._get_session()
        
        try:
            async with session.request(
                "GET", test_url, data=f"callback={canary}",
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                proxy=self.proxy, ssl=False,
            ) as resp:
                body1 = await resp.text(errors="replace")
                status1 = resp.status
        except Exception:
            body1 = ""
            status1 = None

        if status1 and canary in body1:
            # Verify cached
            _, hdrs2, body2 = await self._fetch(test_url)
            if canary in body2 and self._is_cached(hdrs2):
                results.append(CachePoisonResult(
                    url=test_url,
                    vulnerable=True,
                    technique="fat_get_poisoning",
                    evidence=f"Fat GET: body parameter reflected in cached GET response. Canary: {canary}",
                    confidence=80,
                ))

        # Test 2: Parameter pollution with semicolons and duplicate params
        for sep in [";", "&"]:
            cb = self._cache_buster()
            poll_url = f"{url}{'&' if '?' in url else '?'}cb={cb}{sep}utm_content={canary}"
            status3, hdrs3, body3 = await self._fetch(poll_url)
            if status3 and canary in body3:
                # Check if cache key ignores the separator
                _, hdrs4, body4 = await self._fetch(f"{url}{'&' if '?' in url else '?'}cb={cb}")
                if canary in body4:
                    results.append(CachePoisonResult(
                        url=poll_url,
                        vulnerable=True,
                        technique="parameter_cloaking",
                        evidence=f"Parameter cloaking via '{sep}' separator. Cache key ignores extra parameters.",
                        confidence=70,
                    ))

        return results

    def format_findings(self, results: list[CachePoisonResult]) -> list[dict]:
        findings = []
        for r in results:
            if r.vulnerable:
                findings.append({
                    "category": "cache_poisoning",
                    "type": r.technique,
                    "title": f"Cache Poisoning — {r.technique.replace('_', ' ').title()}",
                    "severity": r.severity,
                    "url": r.url,
                    "evidence": r.evidence,
                    "confidence": r.confidence,
                    "details": {
                        "unkeyed_header": r.unkeyed_header,
                        "cache_header_info": r.cache_header,
                    },
                })
        return findings
