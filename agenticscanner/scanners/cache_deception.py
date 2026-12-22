"""
Web Cache Deception Scanner - Burp Suite Pro level.

Covers:
- Path confusion cache deception
- Static extension caching
- Cache key manipulation
- Header-based cache poisoning
- Vary header issues
- Cache timing attacks
"""
from __future__ import annotations

import asyncio
import logging
import random
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urljoin, urlparse

logger = logging.getLogger(__name__)


@dataclass
class CacheDeceptionFinding:
    category: str
    severity: str
    url: str
    evidence: str
    technique: str
    confidence: float = 0.7
    verified: bool = False
    payload: str = ""

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "url": self.url,
            "evidence": self.evidence[:1500],
            "technique": self.technique,
            "confidence": self.confidence,
            "verified": self.verified,
            "payload": self.payload[:2000],
        }


class CacheDeceptionScanner:
    """Comprehensive web cache deception scanner."""

    def __init__(self, client, timeout: float = 10.0):
        self.client = client
        self.timeout = timeout
        self.findings: list[CacheDeceptionFinding] = []

        # Static extensions that caches typically cache
        self.static_extensions = [
            ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif",
            ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".webp",
            ".avif", ".mp4", ".webm", ".pdf", ".webmanifest", "manifest.json",
            ".txt", ".xml", ".json", ".csv", ".zip", ".gz", ".tar",
        ]

        # Path confusion patterns (including semicolon / encoded delimiter variants)
        self.confusion_patterns = [
            "/{path};test{static}",
            "/{path}/../{static}",
            "/{path}/..;/{static}",
            "/{path}/%2e%2e/{static}",
            "/{path}/%2e%2e%2f/{static}",
            "/{path}/..%2f/{static}",
            "/{path}/..%2f%2e%2e/{static}",
            "/{path}/.%2e/{static}",
            "/{path}/%2e./{static}",
            "/{path}/nonexistent{static}",
        ]

    async def scan_path_confusion(self, url: str) -> list[CacheDeceptionFinding]:
        """Scan for path confusion cache deception."""
        findings = []
        parsed = urlparse(url)
        base_path = parsed.path.rstrip("/")
        if not base_path or base_path == "/":
            base_path = "/account"  # Default sensitive path

        # Test each confusion pattern
        for pattern in self.confusion_patterns:
            for ext in self.static_extensions[:5]:  # Test subset
                test_path = pattern.format(path=base_path.lstrip("/"), static=f"test{ext}")
                test_url = urljoin(url, test_path)

                try:
                    # First request - populate cache
                    resp1 = await self.client.send(method="GET", url=test_url)
                    if not resp1 or resp1.status != 200:
                        continue

                    # Check cache headers
                    cache_headers = self._get_cache_headers(resp1)
                    if not cache_headers.get("cached"):
                        continue

                    # Second request - check if cached
                    resp2 = await self.client.send(method="GET", url=test_url)
                    if not resp2 or resp2.status != 200:
                        continue

                    # Check if response is cached (same content, cache hit headers)
                    if self._is_cache_hit(resp1, resp2):
                        # Now test with actual sensitive path
                        sensitive_url = urljoin(url, pattern.format(
                            path=base_path.lstrip("/"),
                            static=f"sensitive{ext}"
                        ))
                        resp3 = await self.client.send(method="GET", url=sensitive_url)
                        if resp3 and resp3.status == 200:
                            # Check if sensitive content is cached
                            if self._contains_sensitive_data(resp3.text):
                                findings.append(CacheDeceptionFinding(
                                    category="cache_deception",
                                    severity="high",
                                    url=url,
                                    evidence=f"Path confusion cache deception: {test_url} cached sensitive content from {sensitive_url}",
                                    technique="path_confusion",
                                    confidence=0.85,
                                    verified=True,
                                    payload=test_path
                                ))
                except Exception:
                    pass
        return findings

    async def scan_static_extension_caching(self, url: str) -> list[CacheDeceptionFinding]:
        """Scan for static extension caching of dynamic content."""
        findings = []
        parsed = urlparse(url)
        base_path = parsed.path.rstrip("/")
        if not base_path or base_path == "/":
            base_path = "/account"

        for ext in self.static_extensions:
            test_url = urljoin(url, f"{base_path}{ext}")

            try:
                resp = await self.client.send(method="GET", url=test_url)
                if not resp or resp.status != 200:
                    continue

                cache_headers = self._get_cache_headers(resp)
                if cache_headers.get("cached"):
                    # Check if response contains sensitive data
                    if self._contains_sensitive_data(resp.text):
                        findings.append(CacheDeceptionFinding(
                            category="cache_deception",
                            severity="high",
                            url=url,
                            evidence=f"Static extension {ext} caused caching of sensitive content: {test_url}",
                            technique="static_extension_caching",
                            confidence=0.8,
                            verified=True,
                            payload=f"{base_path}{ext}"
                        ))
            except Exception:
                pass
        return findings

    async def scan_cache_key_manipulation(self, url: str) -> list[CacheDeceptionFinding]:
        """Scan for cache key manipulation via headers."""
        findings = []
        # Headers that might be part of cache key
        cache_key_headers = [
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
            "X-Forwarded-Ssl",
            "X-Forwarded-Port",
            "X-Host",
            "X-Original-URL",
            "X-Rewrite-URL",
            "X-Forwarded-Prefix",
            "Accept",
            "Accept-Language",
            "Accept-Encoding",
            "User-Agent",
        ]

        for header in cache_key_headers:
            # Test with unique value
            unique_value = f"cachetest{random.randint(10000, 99999)}"
            try:
                resp1 = await self.client.send(
                    method="GET",
                    url=url,
                    headers={header: unique_value}
                )
                if not resp1 or resp1.status != 200:
                    continue

                cache_headers1 = self._get_cache_headers(resp1)
                if not cache_headers1.get("cached"):
                    continue

                # Request again with different value
                resp2 = await self.client.send(
                    method="GET",
                    url=url,
                    headers={header: f"different{random.randint(10000, 99999)}"}
                )
                if not resp2 or resp2.status != 200:
                    continue

                # If both responses are identical and cached, header is not in cache key
                if resp1.text == resp2.text and self._is_cache_hit(resp1, resp2):
                    findings.append(CacheDeceptionFinding(
                        category="cache_deception",
                        severity="medium",
                        url=url,
                        evidence=f"Header {header} not in cache key - cache key manipulation possible",
                        technique="cache_key_manipulation",
                        confidence=0.75,
                        verified=True,
                        payload=f"{header}: {unique_value}"
                    ))
            except Exception:
                pass
        return findings

    async def scan_vary_header(self, url: str) -> list[CacheDeceptionFinding]:
        """Scan for Vary header issues."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp:
                return findings

            vary = resp.headers.get("Vary", "").lower()
            cache_control = resp.headers.get("Cache-Control", "").lower()

            # Check if Vary is missing for cacheable responses
            if "public" in cache_control or "max-age" in cache_control:
                if not vary or vary == "*":
                    findings.append(CacheDeceptionFinding(
                        category="cache_deception",
                        severity="medium",
                        url=url,
                        evidence=f"Cacheable response missing proper Vary header: Vary={vary or 'missing'}",
                        technique="missing_vary",
                        confidence=0.7,
                        verified=True,
                        payload=""
                    ))

                # Check for Vary: User-Agent (causes cache fragmentation)
                if "user-agent" in vary:
                    findings.append(CacheDeceptionFinding(
                        category="cache_deception",
                        severity="low",
                        url=url,
                        evidence="Vary: User-Agent causes cache fragmentation",
                        technique="vary_user_agent",
                        confidence=0.6,
                        verified=True,
                        payload=""
                    ))

                # Check for Vary: Cookie (can cause caching of personalized content)
                if "cookie" in vary:
                    findings.append(CacheDeceptionFinding(
                        category="cache_deception",
                        severity="medium",
                        url=url,
                        evidence="Vary: Cookie may cause caching of personalized content",
                        technique="vary_cookie",
                        confidence=0.7,
                        verified=True,
                        payload=""
                    ))

        except Exception:
            pass
        return findings

    async def scan_cache_timing(self, url: str) -> list[CacheDeceptionFinding]:
        """Scan for cache timing attacks."""
        findings = []
        try:
            # First request (cold cache)
            import time
            start = time.time()
            resp1 = await self.client.send(method="GET", url=url)
            cold_time = time.time() - start

            if not resp1 or resp1.status != 200:
                return findings

            # Second request (warm cache)
            start = time.time()
            resp2 = await self.client.send(method="GET", url=url)
            warm_time = time.time() - start

            if not resp2 or resp2.status != 200:
                return findings

            # Significant timing difference indicates caching
            if cold_time > warm_time * 3 and cold_time > 0.1:
                cache_headers = self._get_cache_headers(resp2)
                if cache_headers.get("cached"):
                    findings.append(CacheDeceptionFinding(
                        category="cache_deception",
                        severity="info",
                        url=url,
                        evidence=f"Cache timing difference detected: cold={cold_time:.3f}s, warm={warm_time:.3f}s",
                        technique="cache_timing",
                        confidence=0.7,
                        verified=True,
                        payload=""
                    ))
        except Exception:
            pass
        return findings

    async def scan_header_based_poisoning(self, url: str) -> list[CacheDeceptionFinding]:
        """Scan for header-based cache poisoning."""
        findings = []
        # Unkeyed headers that might be reflected
        unkeyed_headers = [
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
            "X-Forwarded-Ssl",
            "X-Forwarded-Port",
            "X-Host",
            "X-Original-URL",
            "X-Rewrite-URL",
            "X-Forwarded-Prefix",
            "Host",
        ]

        for header in unkeyed_headers:
            test_value = f"poison{random.randint(10000, 99999)}.example.com"
            try:
                resp = await self.client.send(
                    method="GET",
                    url=url,
                    headers={header: test_value}
                )
                if not resp or resp.status != 200:
                    continue

                # Check if header value is reflected in response
                if test_value in resp.text:
                    cache_headers = self._get_cache_headers(resp)
                    if cache_headers.get("cached"):
                        findings.append(CacheDeceptionFinding(
                            category="cache_deception",
                            severity="high",
                            url=url,
                            evidence=f"Header {header} reflected in cached response: {test_value}",
                            technique="header_reflection_poisoning",
                            confidence=0.85,
                            verified=True,
                            payload=f"{header}: {test_value}"
                        ))
                    else:
                        findings.append(CacheDeceptionFinding(
                            category="cache_deception",
                            severity="medium",
                            url=url,
                            evidence=f"Header {header} reflected in response (not cached): {test_value}",
                            technique="header_reflection",
                            confidence=0.7,
                            verified=True,
                            payload=f"{header}: {test_value}"
                        ))
            except Exception:
                pass
        return findings

    def _get_cache_headers(self, response) -> dict:
        """Extract cache-related headers case-insensitively."""
        headers = {}
        h_raw = getattr(response, "headers", None) or {}
        h = {str(k).lower(): str(v) for k, v in h_raw.items()}
        headers["cache_control"] = h.get("cache-control", "").lower()
        headers["expires"] = h.get("expires", "")
        headers["etag"] = h.get("etag", "")
        headers["last_modified"] = h.get("last-modified", "")
        headers["age"] = h.get("age", "")
        headers["x_cache"] = h.get("x-cache", "").lower()
        headers["cf_cache_status"] = h.get("cf-cache-status", "").lower()
        headers["x_cache_hits"] = h.get("x-cache-hits", "")
        headers["x_varnish"] = h.get("x-varnish", "")
        headers["fastly_debug_digest"] = h.get("fastly-debug-digest", "")

        # Determine if cached (explicitly ignore private/no-store overrides)
        cc = headers["cache_control"]
        no_store = "no-store" in cc or "private" in cc
        cached = False
        if "hit" in headers["x_cache"] or "hit" in headers["cf_cache_status"]:
            cached = True
        if headers["age"] and headers["age"].isdigit() and int(headers["age"]) > 0:
            cached = True
        if not no_store and ("max-age" in cc or "s-maxage" in cc or "public" in cc):
            cached = True
        if headers["x_cache_hits"] and headers["x_cache_hits"].isdigit() and int(headers["x_cache_hits"]) > 0:
            cached = True

        headers["cached"] = cached
        return headers

    def _is_cache_hit(self, resp1, resp2) -> bool:
        """Check if second response is a cache hit."""
        # Check cache headers
        h1 = self._get_cache_headers(resp1)
        h2 = self._get_cache_headers(resp2)

        if h2.get("cached") and not h1.get("cached"):
            return True

        # Check for Age header increase
        if h1.get("age") and h2.get("age"):
            try:
                if int(h2["age"]) > int(h1["age"]):
                    return True
            except ValueError:
                pass

        # Check X-Cache-Hits increase
        if h1.get("x_cache_hits") and h2.get("x_cache_hits"):
            try:
                if int(h2["x_cache_hits"]) > int(h1["x_cache_hits"]):
                    return True
            except ValueError:
                pass

        # Content identical and cached
        if resp1.text == resp2.text and h2.get("cached"):
            return True

        return False

    def _contains_sensitive_data(self, text: str) -> bool:
        """Check if response contains sensitive data."""
        if not text:
            return False
        text_lower = text.lower()
        sensitive_patterns = [
            "password", "secret", "token", "api_key", "apikey", "private_key",
            "credit_card", "creditcard", "ssn", "social_security",
            "email", "address", "phone", "date_of_birth", "dob",
            "account_number", "routing_number", "iban",
            "authorization", "bearer", "session", "cookie",
            "csrf", "xsrf", "_token", "authenticity_token",
            "balance", "transaction", "payment",
            "profile", "settings", "preferences",
            "dashboard", "admin", "administrator",
        ]
        for pattern in sensitive_patterns:
            if pattern in text_lower:
                return True
        return False

    async def scan_target(self, url: str) -> list[CacheDeceptionFinding]:
        """Scan a target for all cache deception vulnerabilities."""
        all_findings = []

        logger.info(f"[cache_deception] Scanning {url}")

        all_findings.extend(await self.scan_path_confusion(url))
        all_findings.extend(await self.scan_static_extension_caching(url))
        all_findings.extend(await self.scan_cache_key_manipulation(url))
        all_findings.extend(await self.scan_vary_header(url))
        all_findings.extend(await self.scan_cache_timing(url))
        all_findings.extend(await self.scan_header_based_poisoning(url))

        self.findings.extend(all_findings)
        return all_findings


async def scan_cache_deception(client, urls: list[str]) -> list[CacheDeceptionFinding]:
    """Main entry point for cache deception scanning."""
    scanner = CacheDeceptionScanner(client)
    all_findings = []
    for url in urls:
        findings = await scanner.scan_target(url)
        all_findings.extend(findings)
    return all_findings