"""
WebSocket Security Scanner - Burp Suite Pro level.

Covers:
- WebSocket connection hijacking (CSWSH)
- Message injection and manipulation
- Origin validation bypass
- Authentication/authorization issues
- DoS via message flooding
- Sensitive data exposure
- Cross-site WebSocket hijacking
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import random
import re
import secrets
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

import websockets

logger = logging.getLogger(__name__)


@dataclass
class WebSocketFinding:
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


class WebSocketScanner:
    """Comprehensive WebSocket security scanner."""

    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout
        self.findings: list[WebSocketFinding] = []

    def _generate_websocket_key(self) -> str:
        """Generate a valid Sec-WebSocket-Key."""
        return base64.b64encode(secrets.token_bytes(16)).decode()

    def _compute_accept_key(self, key: str) -> str:
        """Compute Sec-WebSocket-Accept from key."""
        guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        sha1 = hashlib.sha1((key + guid).encode()).digest()
        return base64.b64encode(sha1).decode()

    async def discover_websocket_endpoints(self, base_url: str) -> list[str]:
        """Discover WebSocket endpoints."""
        endpoints = []
        common_paths = [
            "/ws", "/websocket", "/ws/", "/websocket/",
            "/socket.io", "/socket.io/", "/socket.io/websocket",
            "/sockjs", "/sockjs/", "/sockjs/websocket",
            "/ws/v1", "/ws/v2", "/api/ws", "/api/websocket",
            "/ws/chat", "/ws/notifications", "/ws/updates",
            "/ws/live", "/ws/stream", "/ws/realtime",
        ]

        parsed = urlparse(base_url)
        scheme = "wss" if parsed.scheme == "https" else "ws"
        host = parsed.netloc

        for path in common_paths:
            ws_url = f"{scheme}://{host}{path}"
            try:
                # Try to connect
                async with websockets.connect(
                    ws_url,
                    open_timeout=5,
                    close_timeout=5
                ) as ws:
                    endpoints.append(ws_url)
            except Exception:
                pass

        return endpoints

    async def test_origin_validation(self, ws_url: str) -> list[WebSocketFinding]:
        """Test WebSocket origin validation (CSWSH)."""
        findings = []
        try:
            # Test with malicious origin
            malicious_origins = [
                "https://evil.com",
                "http://evil.com",
                "https://sub.evil.com",
                "null",
                "file://",
                "",
            ]

            for origin in malicious_origins:
                try:
                    headers = {"Origin": origin} if origin else {}
                    async with websockets.connect(
                        ws_url,
                        extra_headers=headers,
                        open_timeout=5,
                        close_timeout=5
                    ) as ws:
                        # Connection accepted with malicious origin
                        findings.append(WebSocketFinding(
                            category="websocket",
                            severity="high",
                            url=ws_url,
                            evidence=f"WebSocket accepted connection from malicious origin: {origin}",
                            technique="origin_validation_bypass",
                            confidence=0.9,
                            verified=True,
                            payload=f"Origin: {origin}"
                        ))
                        break
                except websockets.exceptions.InvalidHandshake:
                    # Origin rejected - good
                    pass
                except Exception:
                    pass
        except Exception as e:
            logger.debug(f"Origin validation test failed: {e}")
        return findings

    async def test_authentication(self, ws_url: str) -> list[WebSocketFinding]:
        """Test WebSocket authentication."""
        findings = []
        try:
            # Test without authentication
            async with websockets.connect(
                ws_url,
                open_timeout=5,
                close_timeout=5
            ) as ws:
                # Try to send a message
                await ws.send(json.dumps({"type": "test", "data": "unauthenticated"}))
                try:
                    response = await asyncio.wait_for(ws.recv(), timeout=3)
                    findings.append(WebSocketFinding(
                        category="websocket",
                        severity="medium",
                        url=ws_url,
                        evidence="WebSocket accepted unauthenticated connection and responded to messages",
                        technique="missing_authentication",
                        confidence=0.8,
                        verified=True,
                        payload='{"type": "test", "data": "unauthenticated"}'
                    ))
                except asyncio.TimeoutError:
                    pass
        except websockets.exceptions.InvalidHandshake:
            # Authentication required - good
            pass
        except Exception as e:
            logger.debug(f"Authentication test failed: {e}")
        return findings

    async def test_message_injection(self, ws_url: str) -> list[WebSocketFinding]:
        """Test message injection and manipulation."""
        findings = []
        try:
            async with websockets.connect(
                ws_url,
                open_timeout=5,
                close_timeout=5
            ) as ws:
                # Test various malicious messages
                test_messages = [
                    # JSON injection
                    '{"type": "admin", "action": "delete", "target": "all"}',
                    '{"type": "eval", "code": "process.exit()"}',
                    '{"type": "command", "cmd": "rm -rf /"}',
                    # XSS payloads
                    '{"message": "<script>alert(1)</script>"}',
                    '{"data": "<img src=x onerror=alert(1)>"}',
                    # SQL injection
                    '{"query": "SELECT * FROM users; DROP TABLE users;"}',
                    # Path traversal
                    '{"file": "../../../etc/passwd"}',
                    # Large message (DoS)
                    '{"data": "' + "A" * 100000 + '"}',
                    # Binary data
                    base64.b64encode(b"\x00" * 1000).decode(),
                ]

                for msg in test_messages:
                    try:
                        await ws.send(msg)
                        response = await asyncio.wait_for(ws.recv(), timeout=3)
                        # Check if malicious payload was processed
                        if any(indicator in response.lower() for indicator in ["error", "exception", "stack trace", "syntax error", "unexpected token"]):
                            findings.append(WebSocketFinding(
                                category="websocket",
                                severity="medium",
                                url=ws_url,
                                evidence=f"Message injection caused error: {msg[:100]} -> {response[:200]}",
                                technique="message_injection",
                                confidence=0.7,
                                verified=True,
                                payload=msg[:200]
                            ))
                    except asyncio.TimeoutError:
                        pass
                    except Exception:
                        pass
        except Exception as e:
            logger.debug(f"Message injection test failed: {e}")
        return findings

    async def test_authorization(self, ws_url: str) -> list[WebSocketFinding]:
        """Test WebSocket authorization (access control)."""
        findings = []
        try:
            # Connect as user A
            async with websockets.connect(ws_url, open_timeout=5, close_timeout=5) as ws_a:
                # Try to access user B's data
                await ws_a.send(json.dumps({"type": "get_user_data", "user_id": "user_b"}))
                try:
                    response = await asyncio.wait_for(ws_a.recv(), timeout=3)
                    if "user_b" in response or "email" in response.lower() or "password" in response.lower():
                        findings.append(WebSocketFinding(
                            category="websocket",
                            severity="high",
                            url=ws_url,
                            evidence="WebSocket allowed access to another user's data (IDOR)",
                            technique="authorization_bypass",
                            confidence=0.85,
                            verified=True,
                            payload='{"type": "get_user_data", "user_id": "user_b"}'
                        ))
                except asyncio.TimeoutError:
                    pass
        except Exception as e:
            logger.debug(f"Authorization test failed: {e}")
        return findings

    async def test_dos(self, ws_url: str) -> list[WebSocketFinding]:
        """Test WebSocket DoS via message flooding."""
        findings = []
        try:
            async with websockets.connect(ws_url, open_timeout=5, close_timeout=5) as ws:
                # Send many messages rapidly
                for i in range(100):
                    await ws.send(json.dumps({"type": "ping", "seq": i}))
                # Check if connection is still alive
                try:
                    await ws.send(json.dumps({"type": "ping", "seq": 999}))
                    response = await asyncio.wait_for(ws.recv(), timeout=2)
                    findings.append(WebSocketFinding(
                        category="websocket",
                        severity="low",
                        url=ws_url,
                        evidence="WebSocket handled 100 rapid messages without rate limiting",
                        technique="message_flooding",
                        confidence=0.6,
                        verified=True,
                        payload="100 rapid messages"
                    ))
                except asyncio.TimeoutError:
                    findings.append(WebSocketFinding(
                        category="websocket",
                        severity="medium",
                        url=ws_url,
                        evidence="WebSocket connection dropped after message flood - potential DoS",
                        technique="message_flooding_dos",
                        confidence=0.7,
                        verified=True,
                        payload="100 rapid messages"
                    ))
        except Exception as e:
            logger.debug(f"DoS test failed: {e}")
        return findings

    async def test_sensitive_data(self, ws_url: str) -> list[WebSocketFinding]:
        """Test for sensitive data exposure."""
        findings = []
        try:
            async with websockets.connect(ws_url, open_timeout=5, close_timeout=5) as ws:
                # Listen for messages
                for _ in range(10):
                    try:
                        msg = await asyncio.wait_for(ws.recv(), timeout=2)
                        # Check for sensitive data
                        sensitive_patterns = [
                            r"password",
                            r"token",
                            r"secret",
                            r"api[_-]?key",
                            r"credit[_-]?card",
                            r"ssn",
                            r"email",
                            r"address",
                            r"phone",
                            r"authorization",
                            r"bearer",
                            r"jwt",
                            r"session",
                            r"cookie",
                        ]
                        for pattern in sensitive_patterns:
                            if re.search(pattern, msg, re.I):
                                findings.append(WebSocketFinding(
                                    category="websocket",
                                    severity="medium",
                                    url=ws_url,
                                    evidence=f"Sensitive data exposed in WebSocket message: {pattern}",
                                    technique="sensitive_data_exposure",
                                    confidence=0.7,
                                    verified=True,
                                    payload=msg[:200]
                                ))
                                break
                    except asyncio.TimeoutError:
                        break
        except Exception as e:
            logger.debug(f"Sensitive data test failed: {e}")
        return findings

    async def test_protocol_smuggling(self, ws_url: str) -> list[WebSocketFinding]:
        """Test WebSocket protocol smuggling (HTTP upgrade confusion)."""
        findings = []
        # This would require raw socket manipulation
        # For now, just check if the endpoint accepts non-WebSocket requests
        try:
            parsed = urlparse(ws_url)
            http_url = ws_url.replace("ws://", "http://").replace("wss://", "https://")
            import httpx
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.get(http_url)
                if resp.status_code == 200 and "websocket" not in resp.headers.get("Upgrade", "").lower():
                    findings.append(WebSocketFinding(
                        category="websocket",
                        severity="low",
                        url=ws_url,
                        evidence=f"WebSocket endpoint also responds to HTTP GET: {http_url}",
                        technique="http_endpoint_overlap",
                        confidence=0.5,
                        verified=True,
                        payload=""
                    ))
        except Exception:
            pass
        return findings

    async def scan_target(self, ws_url: str) -> list[WebSocketFinding]:
        """Scan a WebSocket endpoint for all vulnerabilities."""
        all_findings = []

        logger.info(f"[websocket] Scanning {ws_url}")

        all_findings.extend(await self.test_origin_validation(ws_url))
        all_findings.extend(await self.test_authentication(ws_url))
        all_findings.extend(await self.test_message_injection(ws_url))
        all_findings.extend(await self.test_authorization(ws_url))
        all_findings.extend(await self.test_dos(ws_url))
        all_findings.extend(await self.test_sensitive_data(ws_url))
        all_findings.extend(await self.test_protocol_smuggling(ws_url))

        self.findings.extend(all_findings)
        return all_findings


async def scan_websocket(base_url: str) -> list[WebSocketFinding]:
    """Main entry point for WebSocket scanning."""
    scanner = WebSocketScanner()
    endpoints = await scanner.discover_websocket_endpoints(base_url)
    all_findings = []
    for endpoint in endpoints:
        findings = await scanner.scan_target(endpoint)
        all_findings.extend(findings)
    return all_findings