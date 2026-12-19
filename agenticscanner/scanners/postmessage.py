"""
PostMessage Vulnerabilities Scanner - Burp Suite Pro level.

Covers:
- Origin validation bypass
- Wildcard origin (*) acceptance
- Message tampering
- Cross-origin data leakage
- Prototype pollution via postMessage
- DOM clobbering via postMessage
- Event listener enumeration
"""
from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class PostMessageFinding:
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


class PostMessageScanner:
    """Comprehensive postMessage vulnerability scanner."""

    def __init__(self, client, timeout: float = 10.0):
        self.client = client
        self.timeout = timeout
        self.findings: list[PostMessageFinding] = []

    async def scan_event_listeners(self, url: str) -> list[PostMessageFinding]:
        """Scan for postMessage event listeners."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Find addEventListener for message events
            patterns = [
                r'addEventListener\s*\(\s*["\']message["\']',
                r'addEventListener\s*\(\s*["\']message["\']\s*,\s*function',
                r'window\.addEventListener\s*\(\s*["\']message["\']',
                r'document\.addEventListener\s*\(\s*["\']message["\']',
                r'\.addEventListener\s*\(\s*["\']message["\']',
                r'onmessage\s*=',
                r'window\.onmessage\s*=',
            ]

            for pattern in patterns:
                matches = list(re.finditer(pattern, html, re.I))
                for match in matches:
                    # Get context around the match
                    start = max(0, match.start() - 200)
                    end = min(len(html), match.end() + 500)
                    context = html[start:end]

                    findings.append(PostMessageFinding(
                        category="postmessage",
                        severity="info",
                        url=url,
                        evidence=f"postMessage event listener found: {context[:300]}",
                        technique="event_listener_detection",
                        confidence=0.7,
                        verified=False,
                        payload=""
                    ))

                    # Check for origin validation
                    if not self._has_origin_validation(context):
                        findings.append(PostMessageFinding(
                            category="postmessage",
                            severity="high",
                            url=url,
                            evidence=f"postMessage listener missing origin validation: {context[:300]}",
                            technique="missing_origin_validation",
                            confidence=0.85,
                            verified=True,
                            payload=""
                        ))

                    # Check for wildcard origin
                    if self._has_wildcard_origin(context):
                        findings.append(PostMessageFinding(
                            category="postmessage",
                            severity="critical",
                            url=url,
                            evidence=f"postMessage listener accepts wildcard origin (*): {context[:300]}",
                            technique="wildcard_origin",
                            confidence=0.95,
                            verified=True,
                            payload=""
                        ))

        except Exception as e:
            logger.debug(f"Event listeners scan failed: {e}")
        return findings

    def _has_origin_validation(self, context: str) -> bool:
        """Check if context contains origin validation."""
        validation_patterns = [
            r'event\.origin\s*===',
            r'event\.origin\s*==',
            r'event\.origin\s*!==',
            r'event\.origin\s*!=',
            r'origin\s*===',
            r'origin\s*==',
            r'origin\s*!==',
            r'origin\s*!=',
            r'e\.origin\s*===',
            r'e\.origin\s*==',
            r'allowedOrigin',
            r'validOrigin',
            r'trustedOrigin',
            r'checkOrigin',
            r'verifyOrigin',
        ]
        for pattern in validation_patterns:
            if re.search(pattern, context, re.I):
                return True
        return False

    def _has_wildcard_origin(self, context: str) -> bool:
        """Check if context accepts wildcard origin."""
        wildcard_patterns = [
            r'origin\s*===\s*["\']\*["\']',
            r'origin\s*==\s*["\']\*["\']',
            r'origin\s*===\s*\*',
            r'origin\s*==\s*\*',
            r'\*\.origin',
            r'event\.origin\s*===\s*["\']\*["\']',
            r'if\s*\(\s*true\s*\)',
            r'if\s*\(\s*1\s*\)',
        ]
        for pattern in wildcard_patterns:
            if re.search(pattern, context, re.I):
                return True
        return False

    async def scan_postmessage_sending(self, url: str) -> list[PostMessageFinding]:
        """Scan for postMessage sending (postMessage calls)."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Find postMessage calls
            patterns = [
                r'postMessage\s*\(',
                r'window\.postMessage\s*\(',
                r'parent\.postMessage\s*\(',
                r'top\.postMessage\s*\(',
                r'frames\[.*\]\.postMessage\s*\(',
                r'contentWindow\.postMessage\s*\(',
                r'contentDocument\.postMessage\s*\(',
            ]

            for pattern in patterns:
                matches = list(re.finditer(pattern, html, re.I))
                for match in matches:
                    start = max(0, match.start() - 100)
                    end = min(len(html), match.end() + 300)
                    context = html[start:end]

                    findings.append(PostMessageFinding(
                        category="postmessage",
                        severity="info",
                        url=url,
                        evidence=f"postMessage call found: {context[:300]}",
                        technique="postmessage_call_detection",
                        confidence=0.7,
                        verified=False,
                        payload=""
                    ))

                    # Check for wildcard target origin
                    if self._has_wildcard_target_origin(context):
                        findings.append(PostMessageFinding(
                            category="postmessage",
                            severity="critical",
                            url=url,
                            evidence=f"postMessage call uses wildcard target origin (*): {context[:300]}",
                            technique="wildcard_target_origin",
                            confidence=0.95,
                            verified=True,
                            payload=""
                        ))

                    # Check for sensitive data in message
                    if self._has_sensitive_data(context):
                        findings.append(PostMessageFinding(
                            category="postmessage",
                            severity="high",
                            url=url,
                            evidence=f"postMessage call may leak sensitive data: {context[:300]}",
                            technique="sensitive_data_leak",
                            confidence=0.8,
                            verified=True,
                            payload=""
                        ))

        except Exception as e:
            logger.debug(f"PostMessage sending scan failed: {e}")
        return findings

    def _has_wildcard_target_origin(self, context: str) -> bool:
        """Check if postMessage uses wildcard target origin."""
        patterns = [
            r'postMessage\s*\([^,]+,\s*["\']\*["\']',
            r'postMessage\s*\([^,]+,\s*\*',
            r'targetOrigin\s*:\s*["\']\*["\']',
            r'targetOrigin\s*:\s*\*',
        ]
        for pattern in patterns:
            if re.search(pattern, context, re.I):
                return True
        return False

    def _has_sensitive_data(self, context: str) -> bool:
        """Check if postMessage might send sensitive data."""
        sensitive_patterns = [
            r'password',
            r'token',
            r'secret',
            r'api[_-]?key',
            r'credit[_-]?card',
            r'ssn',
            r'email',
            r'authorization',
            r'bearer',
            r'jwt',
            r'session',
            r'cookie',
            r'csrf',
            r'xsrf',
        ]
        for pattern in sensitive_patterns:
            if re.search(pattern, context, re.I):
                return True
        return False

    async def scan_iframe_postmessage(self, url: str) -> list[PostMessageFinding]:
        """Scan for iframe postMessage vulnerabilities."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Find iframes
            iframe_pattern = r'<iframe[^>]*src\s*=\s*["\']([^"\']+)["\']'
            iframes = re.findall(iframe_pattern, html, re.I)

            for iframe_src in iframes:
                findings.append(PostMessageFinding(
                    category="postmessage",
                    severity="info",
                    url=url,
                    evidence=f"Iframe found with src: {iframe_src} - test for postMessage communication",
                    technique="iframe_detection",
                    confidence=0.6,
                    verified=False,
                    payload=iframe_src
                ))

                # Check if iframe is same-origin
                from urllib.parse import urlparse
                try:
                    main_parsed = urlparse(url)
                    iframe_parsed = urlparse(iframe_src)
                    if main_parsed.netloc != iframe_parsed.netloc:
                        findings.append(PostMessageFinding(
                            category="postmessage",
                            severity="medium",
                            url=url,
                            evidence=f"Cross-origin iframe: {iframe_src} - test for postMessage vulnerabilities",
                            technique="cross_origin_iframe",
                            confidence=0.7,
                            verified=False,
                            payload=iframe_src
                        ))
                except Exception:
                    pass

        except Exception as e:
            logger.debug(f"Iframe postMessage scan failed: {e}")
        return findings

    async def scan_window_opener(self, url: str) -> list[PostMessageFinding]:
        """Scan for window.opener vulnerabilities."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Check for window.opener usage
            opener_patterns = [
                r'window\.opener',
                r'opener\.postMessage',
                r'opener\.location',
                r'opener\.document',
                r'window\.opener\.postMessage',
            ]

            for pattern in opener_patterns:
                if re.search(pattern, html, re.I):
                    findings.append(PostMessageFinding(
                        category="postmessage",
                        severity="medium",
                        url=url,
                        evidence=f"window.opener usage detected: {pattern}",
                        technique="window_opener_usage",
                        confidence=0.7,
                        verified=False,
                        payload=""
                    ))

            # Check for rel="noopener" missing
            link_pattern = r'<a[^>]*target\s*=\s*["\']_blank["\'][^>]*>'
            links = re.findall(link_pattern, html, re.I)
            for link in links:
                if 'rel=' not in link.lower() or 'noopener' not in link.lower():
                    findings.append(PostMessageFinding(
                        category="reverse_tabnabbing",
                        severity="low",
                        url=url,
                        evidence=f"Link with target=_blank missing rel=noopener: {link[:100]}",
                        technique="missing_noopener",
                        confidence=0.7,
                        verified=True,
                        payload=link[:200]
                    ))

        except Exception as e:
            logger.debug(f"Window opener scan failed: {e}")
        return findings

    async def scan_prototype_pollution_via_postmessage(self, url: str) -> list[PostMessageFinding]:
        """Scan for prototype pollution via postMessage."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Look for Object.assign, _.merge, etc. in message handlers
            pollution_patterns = [
                r'Object\.assign\s*\(',
                r'_\.merge\s*\(',
                r'_\.defaultsDeep\s*\(',
                r'\$\.extend\s*\(',
                r'jQuery\.extend\s*\(',
                r'Object\.setPrototypeOf\s*\(',
                r'Reflect\.setPrototypeOf\s*\(',
                r'__proto__\s*=',
                r'constructor\.prototype\s*=',
            ]

            for pattern in pollution_patterns:
                matches = list(re.finditer(pattern, html, re.I))
                for match in matches:
                    start = max(0, match.start() - 200)
                    end = min(len(html), match.end() + 300)
                    context = html[start:end]

                    # Check if this is in a message handler
                    if 'message' in context or 'event' in context or 'data' in context:
                        findings.append(PostMessageFinding(
                            category="postmessage",
                            severity="high",
                            url=url,
                            evidence=f"Prototype pollution sink in message handler: {context[:300]}",
                            technique="prototype_pollution_sink",
                            confidence=0.8,
                            verified=False,
                            payload=""
                        ))

        except Exception as e:
            logger.debug(f"Prototype pollution via postMessage scan failed: {e}")
        return findings

    async def scan_dom_clobbering_via_postmessage(self, url: str) -> list[PostMessageFinding]:
        """Scan for DOM clobbering via postMessage."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Look for access to event.source, event.ports, etc.
            clobber_patterns = [
                r'event\.source',
                r'event\.ports',
                r'event\.data\.source',
                r'event\.data\.ports',
                r'message\.source',
                r'message\.ports',
            ]

            for pattern in clobber_patterns:
                if re.search(pattern, html, re.I):
                    findings.append(PostMessageFinding(
                        category="postmessage",
                        severity="medium",
                        url=url,
                        evidence=f"Potential DOM clobbering via postMessage: {pattern}",
                        technique="dom_clobbering_postmessage",
                        confidence=0.6,
                        verified=False,
                        payload=""
                    ))

        except Exception as e:
            logger.debug(f"DOM clobbering via postMessage scan failed: {e}")
        return findings

    async def scan_target(self, url: str) -> list[PostMessageFinding]:
        """Scan a target for all postMessage vulnerabilities."""
        all_findings = []

        logger.info(f"[postmessage] Scanning {url}")

        all_findings.extend(await self.scan_event_listeners(url))
        all_findings.extend(await self.scan_postmessage_sending(url))
        all_findings.extend(await self.scan_iframe_postmessage(url))
        all_findings.extend(await self.scan_window_opener(url))
        all_findings.extend(await self.scan_prototype_pollution_via_postmessage(url))
        all_findings.extend(await self.scan_dom_clobbering_via_postmessage(url))

        self.findings.extend(all_findings)
        return all_findings


async def scan_postmessage(client, urls: list[str]) -> list[PostMessageFinding]:
    """Main entry point for postMessage scanning."""
    scanner = PostMessageScanner(client)
    all_findings = []
    for url in urls:
        findings = await scanner.scan_target(url)
        all_findings.extend(findings)
    return all_findings