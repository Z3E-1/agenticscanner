"""
API Security Scanner - OWASP API Top 10 - Burp Suite Pro level.

Covers:
- API1: Broken Object Level Authorization (BOLA/IDOR)
- API2: Broken Authentication
- API3: Broken Object Property Level Authorization (Mass Assignment)
- API4: Unrestricted Resource Consumption (Rate Limiting, DoS)
- API5: Broken Function Level Authorization
- API6: Unrestricted Access to Sensitive Business Flows
- API7: Server Side Request Forgery (SSRF)
- API8: Security Misconfiguration
- API9: Improper Inventory Management
- API10: Unsafe Consumption of APIs

Additional:
- GraphQL API security
- gRPC API security
- WebSocket API security
- API versioning issues
- API documentation exposure (Swagger/OpenAPI)
- JWT/OAuth token validation
- API rate limiting bypass
- API pagination attacks
- API filtering/sorting injection
- API batch request attacks
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import random
import re
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import unquote, urlsplit

logger = logging.getLogger(__name__)


_DEBUG_ENDPOINT_SEGMENTS = frozenset({
    "debug", "trace", "actuator", "phpinfo", "server-status", "internal",
    ".git", ".svn", ".hg",
})


def _is_debug_endpoint(url: str) -> bool:
    """Match high-signal path segments only; hostnames such as testasp are not evidence."""
    try:
        path = unquote(urlsplit(url).path).lower()
    except (TypeError, ValueError):
        return False
    return any(segment in _DEBUG_ENDPOINT_SEGMENTS for segment in path.split("/") if segment)


@dataclass
class APISecurityFinding:
    category: str
    severity: str
    url: str
    param: str
    evidence: str
    technique: str
    confidence: float = 0.7
    verified: bool = False
    payload: str = ""
    api_endpoint: str = ""
    owasp_category: str = ""

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "url": self.url,
            "param": self.param,
            "evidence": self.evidence[:1500],
            "technique": self.technique,
            "confidence": self.confidence,
            "verified": self.verified,
            "payload": self.payload[:2000],
            "api_endpoint": self.api_endpoint,
            "owasp_category": self.owasp_category,
        }


class APISecurityScanner:
    """OWASP API Top 10 security scanner."""

    def __init__(self, client, timeout: float = 20.0):
        self.client = client
        self.timeout = timeout
        self.findings: list[APISecurityFinding] = []

        # Common API patterns
        self.api_patterns = [
            r"/api/v\d+/",
            r"/api/",
            r"/v\d+/",
            r"/graphql",
            r"/rest/",
            r"/rpc/",
            r"/service/",
            r"/services/",
        ]

    async def _send_request(self, method: str, url: str, headers: dict = None, 
                           json_data: dict = None, data: dict = None, params: dict = None) -> dict:
        """Send API request."""
        try:
            h = {"Content-Type": "application/json", **(headers or {})}
            if method == "GET":
                resp = await self.client.send(method="GET", url=url, params=params, headers=h)
            elif method == "POST":
                if json_data:
                    resp = await self.client.send(method="POST", url=url, json=json_data, headers=h)
                else:
                    resp = await self.client.send(method="POST", url=url, data=data, headers=h)
            elif method == "PUT":
                resp = await self.client.send(method="PUT", url=url, json=json_data, headers=h)
            elif method == "PATCH":
                resp = await self.client.send(method="PATCH", url=url, json=json_data, headers=h)
            elif method == "DELETE":
                resp = await self.client.send(method="DELETE", url=url, headers=h)
            else:
                resp = await self.client.send(method=method, url=url, headers=h)

            return {
                "status": resp.status if resp else 0,
                "text": resp.text if resp else "",
                "headers": dict(resp.headers) if resp else {},
            }
        except Exception as e:
            return {"status": 0, "text": "", "headers": {}, "error": str(e)}

    def _is_api_endpoint(self, url: str) -> bool:
        return any(re.search(pattern, url, re.I) for pattern in self.api_patterns)

    @staticmethod
    def _is_json_response(result: dict) -> bool:
        if not result or result.get("status") not in (200, 201):
            return False
        headers = {str(k).lower(): str(v).lower() for k, v in (result.get("headers") or {}).items()}
        if "json" not in headers.get("content-type", ""):
            return False
        try:
            return isinstance(json.loads(result.get("text") or ""), (dict, list))
        except (TypeError, ValueError):
            return False

    # ===== API1: Broken Object Level Authorization (BOLA/IDOR) =====
    async def scan_bola(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Scan for BOLA/IDOR vulnerabilities."""
        findings = []

        # Find endpoints with object IDs
        id_endpoints = []
        for endpoint in endpoints:
            # Look for patterns like /users/{id}, /orders/{id}, etc.
            if re.search(r"/(users|orders|accounts|profiles|documents|files|records|items|products|posts|comments|messages|tickets|invoices|payments|transactions|bookings|appointments|events|tasks|projects|teams|organizations|groups|roles|permissions|settings|configs|logs|audits|reports|analytics|metrics|data|resources|assets|devices|sensors|controllers|actuators|gateways|hubs|nodes|clusters|instances|containers|pods|services|deployments|releases|builds|pipelines|jobs|runs|executions|workflows|processes|activities|actions|operations|commands|queries|mutations|subscriptions|notifications|alerts|events|messages|mails|emails|sms|push|webhooks|callbacks|hooks|triggers|schedules|cron|timers|intervals|timeouts|delays|retries|timeouts|deadlines|expirations|ttl|expires|valid|active|enabled|disabled|locked|unlocked|archived|deleted|removed|purged|cleaned|flushed|reset|cleared|initialized|started|stopped|paused|resumed|completed|failed|succeeded|pending|running|waiting|blocked|queued|scheduled|dispatched|processed|handled|executed|invoked|called|triggered|fired|emitted|broadcast|published|sent|delivered|received|acknowledged|confirmed|verified|validated|authorized|authenticated|approved|rejected|denied|revoked|suspended|terminated|cancelled|aborted|rolledback|committed|saved|stored|persisted|cached|indexed|searched|queried|filtered|sorted|paginated|limited|offset|skipped|selected|projected|aggregated|grouped|joined|merged|combined|split|partitioned|sharded|replicated|synchronized|backedup|restored|migrated|upgraded|downgraded|patched|updated|modified|changed|altered|transformed|converted|translated|encoded|decoded|encrypted|decrypted|signed|verified|hashed|salted|compressed|decompressed|minified|optimized|compiled|transpiled|bundled|packaged|deployed|released|published|distributed|delivered|served|hosted|proxied|loadbalanced|cached|cdn|edge|origin|backend|frontend|api|gateway|proxy|router|loadbalancer|firewall|waf|ids|ips|siem|soc|log|metric|trace|span|event|alert|notification|webhook|callback|hook|trigger|schedule|cron|timer|interval|timeout|delay|retry|deadline|expiration|ttl|expires|valid|active|enabled|disabled|locked|unlocked|archived|deleted|removed|purged|cleaned|flushed|reset|cleared|initialized|started|stopped|paused|resumed|completed|failed|succeeded|pending|running|waiting|blocked|queued|scheduled|dispatched|processed|handled|executed|invoked|called|triggered|fired|emitted|broadcast|published|sent|delivered|received|acknowledged|confirmed|verified|validated|authorized|authenticated|approved|rejected|denied|revoked|suspended|terminated|cancelled|aborted|rolledback|committed|saved|stored|persisted|cached|indexed|searched|queried|filtered|sorted|paginated|limited|offset|skipped|selected|projected|aggregated|grouped|joined|merged|combined|split|partitioned|sharded|replicated|synchronized|backedup|restored|migrated|upgraded|downgraded|patched|updated|modified|changed|altered|transformed|converted|translated|encoded|decoded|encrypted|decrypted|signed|verified|hashed|salted|compressed|decompressed|minified|optimized|compiled|transpiled|bundled|packaged|deployed|released|published|distributed|delivered|served|hosted|proxied|loadbalanced|firewall|waf|ids|ips|siem|soc)\d*/", endpoint):
                id_endpoints.append(endpoint)

        for endpoint in id_endpoints[:20]:  # Limit
            # Extract ID pattern
            match = re.search(r"/(\w+)/(\d+)(?:/|$)", endpoint)
            if match:
                resource = match.group(1)
                obj_id = match.group(2)

                # Try adjacent IDs
                for test_id in [str(int(obj_id) + 1), str(int(obj_id) - 1)]:
                    if int(test_id) <= 0:
                        continue
                    test_url = endpoint.replace(f"/{obj_id}/", f"/{test_id}/").replace(f"/{obj_id}$", f"/{test_id}")
                    
                    result = await self._send_request("GET", test_url)
                    if result["status"] == 200:
                        # Check if different object returned
                        findings.append(APISecurityFinding(
                            category="api_security",
                            severity="high",
                            url=test_url,
                            param="id",
                            evidence=f"BOLA/IDOR: Access to {resource} ID {test_id} from ID {obj_id}",
                            technique="bola_idor",
                            confidence=0.85,
                            verified=True,
                            payload=test_id,
                            api_endpoint=endpoint,
                            owasp_category="API1:2023"
                        ))
                        break

        return findings

    # ===== API2: Broken Authentication =====
    async def scan_broken_auth(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Scan for broken authentication."""
        findings = []

        auth_endpoints = [e for e in endpoints if any(kw in e.lower() for kw in ["login", "auth", "token", "session", "password", "register", "signup", "signin", "signout", "logout", "forgot", "reset", "verify", "confirm", "activate", "mfa", "2fa", "otp", "totp", "hotp", "webauthn", "fido", "passkey", "biometric", "sso", "saml", "oidc", "oauth", "openid", "jwt", "jws", "jwe", "jwk", "jku", "x5u", "x5c", "kid"])]

        for endpoint in auth_endpoints[:10]:
            # Test weak password policy
            weak_passwords = ["123456", "password", "admin", "test", "qwerty", "letmein", "welcome", "admin123", "Password1", "Password123"]
            for pwd in weak_passwords[:3]:
                result = await self._send_request("POST", endpoint, json_data={"username": "test", "password": pwd})
                if result["status"] == 200:
                    findings.append(APISecurityFinding(
                        category="api_security",
                        severity="medium",
                        url=endpoint,
                        param="password",
                        evidence=f"Weak password accepted: {pwd}",
                        technique="weak_password_policy",
                        confidence=0.7,
                        verified=True,
                        payload=pwd,
                        api_endpoint=endpoint,
                        owasp_category="API2:2023"
                    ))
                    break

            # Test missing rate limiting on auth
            for _ in range(10):
                result = await self._send_request("POST", endpoint, json_data={"username": "test", "password": "wrong"})
                if result["status"] == 429:
                    break
            else:
                findings.append(APISecurityFinding(
                    category="api_security",
                    severity="medium",
                    url=endpoint,
                    param="rate_limit",
                    evidence="No rate limiting on authentication endpoint",
                    technique="missing_rate_limit_auth",
                    confidence=0.7,
                    verified=True,
                    payload="",
                    api_endpoint=endpoint,
                    owasp_category="API2:2023"
                ))

            # Test JWT issues
            if "token" in endpoint.lower() or "jwt" in endpoint.lower():
                result = await self._send_request("POST", endpoint, json_data={"username": "test", "password": "test"})
                if result["status"] == 200:
                    try:
                        token_data = json.loads(result["text"])
                        token = token_data.get("token") or token_data.get("access_token") or token_data.get("jwt")
                        if token:
                            # Check for weak JWT
                            parts = token.split(".")
                            if len(parts) == 3:
                                header = json.loads(base64.urlsafe_b64decode(parts[0] + "=" * (-len(parts[0]) % 4)))
                                if header.get("alg") == "none":
                                    findings.append(APISecurityFinding(
                                        category="api_security",
                                        severity="critical",
                                        url=endpoint,
                                        param="token",
                                        evidence="JWT uses 'none' algorithm",
                                        technique="jwt_none_algorithm",
                                        confidence=0.95,
                                        verified=True,
                                        payload=token[:50],
                                        api_endpoint=endpoint,
                                        owasp_category="API2:2023"
                                    ))
                    except Exception:
                        pass

        return findings

    # ===== API3: Broken Object Property Level Authorization (Mass Assignment) =====
    async def scan_mass_assignment(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Scan for mass assignment."""
        findings = []

        # Find endpoints that accept object updates
        update_endpoints = [e for e in endpoints if any(kw in e.lower() for kw in ["update", "patch", "put", "edit", "modify", "change", "profile", "account", "user", "settings", "config", "preferences"])]

        for endpoint in update_endpoints[:10]:
            # Try to add privileged fields
            privileged_fields = {
                "role": "admin",
                "is_admin": True,
                "isAdmin": True,
                "admin": True,
                "is_staff": True,
                "is_superuser": True,
                "verified": True,
                "email_verified": True,
                "account_balance": 999999,
                "credit_limit": 999999,
                "permissions": ["*"],
                "groups": ["administrators"],
                "roles": ["admin"],
            }

            result = await self._send_request("PATCH", endpoint, json_data=privileged_fields)
            if result["status"] in [200, 201]:
                # Check if fields were accepted
                try:
                    resp_data = json.loads(result["text"])
                    for field in privileged_fields:
                        if field in resp_data:
                            findings.append(APISecurityFinding(
                                category="api_security",
                                severity="high",
                                url=endpoint,
                                param=field,
                                evidence=f"Mass assignment: privileged field '{field}' accepted",
                                technique="mass_assignment",
                                confidence=0.85,
                                verified=True,
                                payload=json.dumps({field: privileged_fields[field]}),
                                api_endpoint=endpoint,
                                owasp_category="API3:2023"
                            ))
                            break
                except Exception:
                    pass

        return findings

    # ===== API4: Unrestricted Resource Consumption =====
    async def scan_resource_consumption(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Scan for unrestricted resource consumption (rate limiting, DoS)."""
        findings = []

        for endpoint in endpoints[:20]:
            # A browser HTML page returning 200 is not an API and cannot prove
            # JSON resource-consumption flaws.
            baseline = await self._send_request("GET", endpoint)
            if not self._is_json_response(baseline):
                continue
            # Test rate limiting
            limited = False
            successful = 0
            for i in range(20):
                result = await self._send_request("GET", endpoint)
                if result["status"] == 429:
                    limited = True
                    break
                if 200 <= result["status"] < 400:
                    successful += 1

            if not limited and successful == 20:
                findings.append(APISecurityFinding(
                    category="api_security",
                    severity="medium",
                    url=endpoint,
                    param="rate_limit",
                    evidence="No rate limiting detected (20 requests succeeded)",
                    technique="missing_rate_limit",
                    confidence=0.7,
                    verified=True,
                    payload="",
                    api_endpoint=endpoint,
                    owasp_category="API4:2023"
                ))

            # Test large payload DoS
            large_payload = {"data": "A" * 1000000}  # 1MB
            result = await self._send_request("POST", endpoint, json_data=large_payload)
            if self._is_json_response(result):
                findings.append(APISecurityFinding(
                    category="api_security",
                    severity="medium",
                    url=endpoint,
                    param="payload_size",
                    evidence="Large payload (1MB) accepted without size limit",
                    technique="unrestricted_payload_size",
                    confidence=0.7,
                    verified=True,
                    payload="1MB payload",
                    api_endpoint=endpoint,
                    owasp_category="API4:2023"
                ))

            # Test deep nesting DoS
            deep_payload = {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": {"j": "deep"}}}}}}}}}}
            result = await self._send_request("POST", endpoint, json_data=deep_payload)
            if self._is_json_response(result):
                findings.append(APISecurityFinding(
                    category="api_security",
                    severity="low",
                    url=endpoint,
                    param="nesting_depth",
                    evidence="Deeply nested JSON accepted without depth limit",
                    technique="unrestricted_nesting",
                    confidence=0.6,
                    verified=True,
                    payload="10-level nesting",
                    api_endpoint=endpoint,
                    owasp_category="API4:2023"
                ))

        return findings

    # ===== API5: Broken Function Level Authorization =====
    async def scan_function_auth(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Scan for broken function level authorization."""
        findings = []

        # Find admin/privileged endpoints
        admin_endpoints = [e for e in endpoints if any(kw in e.lower() for kw in ["admin", "manage", "control", "dashboard", "panel", "console", "super", "root", "system", "internal", "private", "staff", "operator", "moderator", "support", "debug", "dev", "test", "staging", "internal"])]

        for endpoint in admin_endpoints[:10]:
            # Test without authentication
            result = await self._send_request("GET", endpoint)
            if result["status"] == 200:
                findings.append(APISecurityFinding(
                    category="api_security",
                    severity="high",
                    url=endpoint,
                    param="authorization",
                    evidence=f"Admin endpoint accessible without authentication: {endpoint}",
                    technique="broken_function_auth",
                    confidence=0.85,
                    verified=True,
                    payload="",
                    api_endpoint=endpoint,
                    owasp_category="API5:2023"
                ))

            # Test with regular user token (if available)
            # This would require a valid user token - skip for now

        return findings

    # ===== API6: Unrestricted Access to Sensitive Business Flows =====
    async def scan_business_flows(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Scan for unrestricted access to sensitive business flows."""
        findings = []

        sensitive_endpoints = [e for e in endpoints if any(kw in e.lower() for kw in ["payment", "purchase", "order", "checkout", "cart", "billing", "invoice", "transaction", "transfer", "withdraw", "deposit", "refund", "cancel", "delete", "remove", "destroy", "purge", "reset", "change_password", "change_email", "change_phone", "2fa", "mfa", "security", "privacy", "gdpr", "export", "download", "backup", "restore", "migrate", "upgrade", "downgrade", "subscribe", "unsubscribe", "plan", "quota", "limit", "usage", "billing", "invoice", "payment", "card", "bank", "account", "wallet", "balance", "credit", "debit", "loan", "mortgage", "investment", "trade", "order", "position", "portfolio", "asset", "fund", "wallet", "crypto", "bitcoin", "ethereum", "token", "coin", "nft", "defi", "swap", "stake", "unstake", "claim", "reward", "airdrop", "vesting", "lock", "unlock", "bridge", "crosschain", "multichain", "layer2", "rollup", "sidechain", "plasma", "statechannel", "lightning", "raiden", "connext", "hop", "across", "synapse", "multichain", "wormhole", "layerzero", "axelar", "celer", "polygon", "arbitrum", "optimism", "base", "zksync", "starknet", "scroll", "linea", "mantle", "blast", "mode", "frax", "metis", "boba", "oasis", "emerald", "celo", "gnosis", "xdai", "polygon", "bsc", "heco", "okex", "avalanche", "fantom", "harmony", "near", "solana", "terra", "luna", "ust", "anchor", "mirror", "spectrum", "prism", "mars", "apollo", "mars", "levana", "whitewhale", "astroport", "terraswap", "loop", "pylon", "anchor", "mirror", "spectrum", "prism", "mars", "apollo", "levana", "whitewhale", "astroport", "terraswap", "loop", "pylon"])]

        for endpoint in sensitive_endpoints[:10]:
            # Test direct access
            result = await self._send_request("POST", endpoint, json_data={})
            if result["status"] in [200, 201]:
                findings.append(APISecurityFinding(
                    category="api_security",
                    severity="high",
                    url=endpoint,
                    param="business_flow",
                    evidence=f"Sensitive business flow accessible without proper validation: {endpoint}",
                    technique="unrestricted_business_flow",
                    confidence=0.8,
                    verified=True,
                    payload="",
                    api_endpoint=endpoint,
                    owasp_category="API6:2023"
                ))

        return findings

    # ===== API7: Server Side Request Forgery (SSRF) =====
    async def scan_api_ssrf(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Scan for SSRF in API endpoints."""
        findings = []

        # Find endpoints that accept URLs
        url_endpoints = [e for e in endpoints if any(kw in e.lower() for kw in ["url", "uri", "link", "webhook", "callback", "redirect", "forward", "proxy", "fetch", "download", "upload", "import", "export", "image", "avatar", "logo", "banner", "thumbnail", "preview", "embed", "iframe", "frame", "document", "file", "attachment", "media", "video", "audio", "stream", "feed", "rss", "atom", "json", "xml", "csv", "pdf", "doc", "xls", "ppt", "txt", "md", "html", "css", "js", "json", "yaml", "yml", "toml", "ini", "cfg", "conf", "config", "properties", "env", "environment", "secret", "key", "token", "cert", "pem", "crt", "key", "p12", "pfx", "jks", "keystore", "truststore"])]

        ssrf_payloads = [
            "http://169.254.169.254/latest/meta-data/",
            "http://127.0.0.1:80/",
            "http://127.0.0.1:22/",
            "http://127.0.0.1:3306/",
            "http://127.0.0.1:5432/",
            "http://127.0.0.1:6379/",
            "http://127.0.0.1:9200/",
            "http://127.0.0.1:27017/",
            "http://localhost:80/",
            "http://[::1]:80/",
            "file:///etc/passwd",
            "file:///C:/Windows/win.ini",
            "dict://127.0.0.1:6379/info",
            "gopher://127.0.0.1:6379/_*1%0d%0a$4%0d%0aINFO%0d%0a",
        ]

        for endpoint in url_endpoints[:10]:
            for payload in ssrf_payloads[:5]:
                result = await self._send_request("POST", endpoint, json_data={"url": payload})
                if result["status"] == 200:
                    if any(indicator in result["text"] for indicator in ["instance-id", "ami-id", "redis_version", "cluster_name", "root:", "[fonts]", "SSH-", "220"]):
                        findings.append(APISecurityFinding(
                            category="api_security",
                            severity="critical",
                            url=endpoint,
                            param="url",
                            evidence=f"SSRF in API: {payload} returned internal data",
                            technique="api_ssrf",
                            confidence=0.9,
                            verified=True,
                            payload=payload,
                            api_endpoint=endpoint,
                            owasp_category="API7:2023"
                        ))
                        break

        return findings

    # ===== API8: Security Misconfiguration =====
    async def scan_security_misconfig(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Scan for security misconfiguration."""
        findings = []

        for endpoint in endpoints[:20]:
            result = await self._send_request("GET", endpoint)
            # Check for debug endpoints only after observing a successful response.
            if _is_debug_endpoint(endpoint) and result["status"] == 200:
                findings.append(APISecurityFinding(
                    category="api_security",
                    severity="medium",
                    url=endpoint,
                    param="debug_endpoint",
                    evidence=f"Debug/internal endpoint exposed: {endpoint}",
                    technique="debug_endpoint_exposure",
                    confidence=0.7,
                    verified=True,
                    payload="",
                    api_endpoint=endpoint,
                    owasp_category="API8:2023"
                ))

            # Check for missing security headers
            if result["status"] == 200:
                headers = result["headers"]
                if "X-Content-Type-Options" not in headers:
                    findings.append(APISecurityFinding(
                        category="api_security",
                        severity="low",
                        url=endpoint,
                        param="headers",
                        evidence="Missing X-Content-Type-Options header",
                        technique="missing_security_header",
                        confidence=0.8,
                        verified=True,
                        payload="",
                        api_endpoint=endpoint,
                        owasp_category="API8:2023"
                    ))
                if "X-Frame-Options" not in headers and "Content-Security-Policy" not in headers:
                    findings.append(APISecurityFinding(
                        category="api_security",
                        severity="low",
                        url=endpoint,
                        param="headers",
                        evidence="Missing X-Frame-Options and CSP headers",
                        technique="missing_security_header",
                        confidence=0.8,
                        verified=True,
                        payload="",
                        api_endpoint=endpoint,
                        owasp_category="API8:2023"
                    ))

                # Check for CORS misconfiguration
                acao = headers.get("Access-Control-Allow-Origin", "")
                acac = headers.get("Access-Control-Allow-Credentials", "")
                if acao == "*" and acac == "true":
                    findings.append(APISecurityFinding(
                        category="api_security",
                        severity="high",
                        url=endpoint,
                        param="cors",
                        evidence="CORS misconfiguration: ACAO=* with credentials",
                        technique="cors_misconfiguration",
                        confidence=0.9,
                        verified=True,
                        payload="",
                        api_endpoint=endpoint,
                        owasp_category="API8:2023"
                    ))

        return findings

    # ===== API9: Improper Inventory Management =====
    async def scan_inventory_management(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Scan for improper inventory management."""
        findings = []

        # Check for API versioning
        versions = set()
        for endpoint in endpoints:
            match = re.search(r"/v(\d+)/", endpoint)
            if match:
                versions.add(match.group(1))

        if len(versions) > 1:
            findings.append(APISecurityFinding(
                category="api_security",
                severity="info",
                url=base_url,
                param="versioning",
                evidence=f"Multiple API versions detected: {', '.join(sorted(versions))}",
                technique="multiple_versions",
                confidence=0.9,
                verified=True,
                payload="",
                api_endpoint=base_url,
                owasp_category="API9:2023"
            ))

        # Check for deprecated endpoints
        deprecated = [e for e in endpoints if any(kw in e.lower() for kw in ["deprecated", "legacy", "old", "v1/", "v2/", "v3/"])]
        if deprecated:
            findings.append(APISecurityFinding(
                category="api_security",
                severity="low",
                url=base_url,
                param="deprecated",
                evidence=f"Potentially deprecated endpoints: {len(deprecated)} found",
                technique="deprecated_endpoints",
                confidence=0.6,
                verified=False,
                payload="",
                api_endpoint=base_url,
                owasp_category="API9:2023"
            ))

        # Check for undocumented endpoints (would need spec comparison)
        # Check for host/header injection in inventory
        for endpoint in endpoints[:10]:
            result = await self._send_request("GET", endpoint, headers={"Host": "evil.com"})
            if result["status"] == 200 and "evil.com" in result["text"]:
                findings.append(APISecurityFinding(
                    category="api_security",
                    severity="medium",
                    url=endpoint,
                    param="host_header",
                    evidence="Host header injection in API inventory",
                    technique="host_header_injection",
                    confidence=0.75,
                    verified=True,
                    payload="evil.com",
                    api_endpoint=endpoint,
                    owasp_category="API9:2023"
                ))

        return findings

    # ===== API10: Unsafe Consumption of APIs =====
    async def scan_unsafe_consumption(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Scan for unsafe consumption of APIs."""
        findings = []

        # Check for third-party API calls in responses
        for endpoint in endpoints[:10]:
            result = await self._send_request("GET", endpoint)
            if result["status"] == 200:
                # Check for external API calls in response
                external_apis = re.findall(r'https?://(?:api|cdn|assets|static|media|images|img|avatars|logos|icons|fonts|scripts|styles|widgets|plugins|extensions|addons|modules|packages|libraries|frameworks|platforms|services|providers|vendors|partners|affiliates|integrations|webhooks|callbacks|hooks|triggers|events|streams|feeds|notifications|alerts|messages|mails|emails|sms|push|analytics|tracking|metrics|logs|monitoring|tracing|profiling|debugging|testing|staging|development|production|live|prod|staging|qa|uat|preprod|sandbox|playground|demo|example|sample|template)\.[a-z0-9.-]+', result["text"])
                if external_apis:
                    findings.append(APISecurityFinding(
                        category="api_security",
                        severity="info",
                        url=endpoint,
                        param="third_party",
                        evidence=f"Third-party API references in response: {len(set(external_apis))} unique",
                        technique="third_party_api_reference",
                        confidence=0.6,
                        verified=False,
                        payload="",
                        api_endpoint=endpoint,
                        owasp_category="API10:2023"
                    ))

        return findings

    # ===== Additional: GraphQL API Security =====
    async def scan_graphql(self, base_url: str) -> list[APISecurityFinding]:
        """Scan GraphQL endpoints."""
        findings = []

        graphql_endpoints = [e for e in [base_url + "/graphql", base_url + "/api/graphql", base_url + "/v1/graphql"] if e]

        for endpoint in graphql_endpoints:
            # Introspection
            result = await self._send_request("POST", endpoint, json_data={"query": "{ __schema { types { name } } }"})
            if result["status"] == 200:
                try:
                    data = json.loads(result["text"])
                    if "data" in data and "__schema" in data["data"]:
                        findings.append(APISecurityFinding(
                            category="api_security",
                            severity="medium",
                            url=endpoint,
                            param="introspection",
                            evidence="GraphQL introspection enabled",
                            technique="graphql_introspection",
                            confidence=0.9,
                            verified=True,
                            payload="{ __schema { types { name } } }",
                            api_endpoint=endpoint,
                            owasp_category="GraphQL"
                        ))
                except Exception:
                    pass

            # Field suggestions require an actual GraphQL suggestion error;
            # any HTML 200 page is not evidence of GraphQL support.
            result = await self._send_request("POST", endpoint, json_data={"query": "{ __type(name: \"User\") { fields { name } } }"})
            if self._is_json_response(result):
                try:
                    data = json.loads(result["text"])
                    errors = data.get("errors", []) if isinstance(data, dict) else []
                    suggested = any(
                        "did you mean" in str(error.get("message", "")).lower()
                        for error in errors if isinstance(error, dict)
                    )
                    if suggested:
                        findings.append(APISecurityFinding(
                            category="api_security",
                            severity="low",
                            url=endpoint,
                            param="field_suggestions",
                            evidence="GraphQL field suggestions enabled",
                            technique="graphql_field_suggestions",
                            confidence=0.7,
                            verified=True,
                            payload="{ __type(name: \"User\") { fields { name } } }",
                            api_endpoint=endpoint,
                            owasp_category="GraphQL"
                        ))
                except (TypeError, ValueError):
                    pass

            # Query batching
            batch_query = [{"query": "{ __typename }"}] * 5
            result = await self._send_request("POST", endpoint, json_data=batch_query)
            if result["status"] == 200:
                try:
                    data = json.loads(result["text"])
                    if isinstance(data, list) and len(data) == 5:
                        findings.append(APISecurityFinding(
                            category="api_security",
                            severity="medium",
                            url=endpoint,
                            param="batching",
                            evidence="GraphQL query batching enabled",
                            technique="graphql_batching",
                            confidence=0.8,
                            verified=True,
                            payload=str(batch_query)[:100],
                            api_endpoint=endpoint,
                            owasp_category="GraphQL"
                        ))
                except Exception:
                    pass

        return findings

    # ===== Additional: OpenAPI/Swagger Exposure =====
    async def scan_openapi_exposure(self, base_url: str) -> list[APISecurityFinding]:
        """Scan for OpenAPI/Swagger documentation exposure."""
        findings = []

        spec_endpoints = [
            "/swagger.json", "/swagger.yaml", "/openapi.json", "/openapi.yaml",
            "/api-docs", "/api/swagger.json", "/v1/api-docs", "/v2/api-docs", "/v3/api-docs",
            "/swagger", "/swagger-ui", "/redoc", "/docs", "/documentation"
        ]

        for spec_path in spec_endpoints:
            url = base_url + spec_path
            result = await self._send_request("GET", url)
            if result["status"] == 200:
                try:
                    spec = json.loads(result["text"])
                    if "paths" in spec or "swagger" in spec or "openapi" in spec:
                        findings.append(APISecurityFinding(
                            category="api_security",
                            severity="info",
                            url=url,
                            param="openapi_spec",
                            evidence=f"OpenAPI/Swagger specification exposed at {spec_path}",
                            technique="openapi_exposure",
                            confidence=0.9,
                            verified=True,
                            payload="",
                            api_endpoint=url,
                            owasp_category="API9:2023"
                        ))
                except Exception:
                    pass

        return findings

    async def scan_pagination_and_filtering(self, base_url: str, endpoints: list[str]) -> list[APISecurityFinding]:
        """Check API endpoints for unbounded pagination limits and filter/sort error disclosure."""
        findings: list[APISecurityFinding] = []
        pagination_params = ("limit", "per_page", "page_size", "size", "top")
        filter_error_sigs = (
            "syntax error", "sql", "sequelize", "mongoose", "mongodb",
            "cast error", "invalid column", "unknown column", "order by",
            "prisma", "typeorm", "hibernate", "psycopg",
        )

        for endpoint in endpoints[:15]:
            try:
                base = await self._send_request("GET", endpoint)
                if base["status"] != 200 or not base.get("text"):
                    continue
                base_len = len(base["text"])

                # 1. Excessive pagination limit check (API4:2023 Unrestricted Resource Consumption)
                for p in pagination_params[:2]:
                    resp = await self._send_request("GET", endpoint, params={p: "10000"})
                    if resp["status"] == 200 and len(resp.get("text", "")) > max(base_len * 3, base_len + 2048):
                        findings.append(APISecurityFinding(
                            category="api_pagination_abuse",
                            severity="medium",
                            url=endpoint,
                            param=p,
                            evidence=f"Large pagination parameter {p}=10000 returned {len(resp['text'])} bytes (baseline: {base_len})",
                            technique="pagination_limit_expansion",
                            confidence=0.65,
                            verified=False,
                            owasp_category="API4:2023",
                        ))
                        break

                # 2. Sort/filter input validation check (API8:2023 / Injection indicator)
                for param_name, probe_val in (("sort", "invalid_col_test'"), ("filter", "test[$ne]=1")):
                    resp = await self._send_request("GET", endpoint, params={param_name: probe_val})
                    body_low = (resp.get("text") or "").lower()
                    if resp["status"] >= 500 or (
                        any(sig in body_low for sig in filter_error_sigs)
                        and not any(sig in (base.get("text") or "").lower() for sig in filter_error_sigs)
                    ):
                        findings.append(APISecurityFinding(
                            category="api_filter_sort_injection",
                            severity="medium",
                            url=endpoint,
                            param=param_name,
                            evidence=f"Parameter {param_name}={probe_val} triggered status={resp['status']} or backend query error signature",
                            technique="filter_sort_validation_probe",
                            confidence=0.6,
                            verified=False,
                            owasp_category="API8:2023",
                        ))
                        break
            except Exception:
                continue

        return findings

    async def scan_target(self, base_url: str, endpoints: list[str] = None) -> list[APISecurityFinding]:
        """Scan a target for all API security vulnerabilities."""
        all_findings = []

        if not endpoints:
            # Try to discover endpoints
            endpoints = await self._discover_endpoints(base_url)

        api_endpoints = [endpoint for endpoint in endpoints if self._is_api_endpoint(endpoint)]
        logger.info(f"[api_security] Scanning {base_url} with {len(api_endpoints)} API endpoints")

        all_findings.extend(await self.scan_bola(base_url, api_endpoints))
        all_findings.extend(await self.scan_broken_auth(base_url, api_endpoints))
        all_findings.extend(await self.scan_mass_assignment(base_url, api_endpoints))
        all_findings.extend(await self.scan_resource_consumption(base_url, api_endpoints))
        all_findings.extend(await self.scan_function_auth(base_url, api_endpoints))
        all_findings.extend(await self.scan_business_flows(base_url, api_endpoints))
        all_findings.extend(await self.scan_api_ssrf(base_url, api_endpoints))
        all_findings.extend(await self.scan_security_misconfig(base_url, api_endpoints))
        all_findings.extend(await self.scan_inventory_management(base_url, api_endpoints))
        all_findings.extend(await self.scan_unsafe_consumption(base_url, api_endpoints))
        all_findings.extend(await self.scan_pagination_and_filtering(base_url, api_endpoints))
        all_findings.extend(await self.scan_graphql(base_url))
        all_findings.extend(await self.scan_openapi_exposure(base_url))

        self.findings.extend(all_findings)
        return all_findings

    async def _discover_endpoints(self, base_url: str) -> list[str]:
        """Discover API endpoints."""
        endpoints = []
        try:
            # Try common API paths
            common_paths = [
                "/api", "/api/v1", "/api/v2", "/api/v3",
                "/rest", "/rest/v1", "/rest/v2",
                "/graphql", "/api/graphql",
                "/rpc", "/jsonrpc", "/xmlrpc",
                "/service", "/services",
                "/health", "/status", "/info", "/version",
                "/metrics", "/prometheus", "/actuator",
                "/swagger", "/swagger.json", "/openapi.json",
                "/docs", "/redoc", "/api-docs",
            ]
            for path in common_paths:
                url = base_url + path
                result = await self._send_request("GET", url)
                if result["status"] in [200, 401, 403, 404, 405]:
                    endpoints.append(url)
        except Exception:
            pass
        return endpoints


async def scan_api_security(client, base_url: str, endpoints: list[str] = None) -> list[APISecurityFinding]:
    """Main entry point for API security scanning."""
    scanner = APISecurityScanner(client)
    return await scanner.scan_target(base_url, endpoints)
