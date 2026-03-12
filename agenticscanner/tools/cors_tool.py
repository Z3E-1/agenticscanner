"""
Advanced CORS Misconfiguration Tool — Null origin, regex bypass, subdomain abuse.
"""
import logging
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

import aiohttp

logger = logging.getLogger(__name__)


@dataclass
class CORSResult:
    url: str
    technique: str
    vulnerable: bool
    origin_sent: str = ""
    acao_header: str = ""
    acac_header: str = ""
    evidence: str = ""
    severity: str = "high"
    confidence: int = 0


# Origin bypass payloads (generated per-target)
def _generate_origins(target: str) -> list[tuple[str, str]]:
    """Generate CORS bypass origin payloads for a given target domain."""
    parsed = urlparse(target)
    domain = parsed.hostname or ""
    scheme = parsed.scheme or "https"
    base = f"{scheme}://{domain}"

    origins = [
        ("null", "null_origin"),
        (f"{scheme}://{domain}.evil.com", "subdomain_prefix"),
        (f"{scheme}://evil.{domain}", "subdomain_suffix"),
        (f"{scheme}://evil{domain}", "concatenation"),
        (f"{scheme}://{domain}evil.com", "domain_suffix"),
        (f"{scheme}://{domain}.com.evil.com", "tld_suffix"),
        (f"{scheme}://subdomain.{domain}", "valid_subdomain"),
        (f"http://{domain}", "scheme_downgrade"),
        (f"{scheme}://{domain}%60.evil.com", "backtick_bypass"),
        (f"{scheme}://{domain}%0d%0a.evil.com", "crlf_origin"),
        (f"{scheme}://evil.com", "arbitrary_origin"),
        (f"{scheme}://localhost", "localhost_origin"),
        (f"{scheme}://127.0.0.1", "loopback_origin"),
        (f"{scheme}://{domain}_.evil.com", "underscore_bypass"),
    ]

    # Add regex bypass variants
    parts = domain.split(".")
    if len(parts) >= 2:
        base_name = parts[-2]
        tld = parts[-1]
        # Regex anchoring bypass
        origins.append((f"{scheme}://not{base_name}.{tld}", "regex_partial_match"))
        origins.append((f"{scheme}://{base_name}.{tld}.evil.com", "regex_no_end_anchor"))

    return origins


class CORSTool:
    """Test for CORS misconfiguration vulnerabilities."""

    name = "cors_tester"
    description = "Test for CORS misconfigurations including null origin, regex bypass, and wildcard issues"

    def __init__(self, proxy: Optional[str] = None):
        self.proxy = proxy
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if not self._session or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=15),
                connector=aiohttp.TCPConnector(ssl=False),
            )
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    async def test_cors(
        self,
        url: str,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
    ) -> list[CORSResult]:
        """Run all CORS misconfiguration tests against the target."""
        results = []
        origins = _generate_origins(url)
        session = await self._get_session()

        for origin, technique in origins:
            req_headers = dict(headers) if headers else {}
            req_headers["Origin"] = origin

            try:
                async with session.get(
                    url, headers=req_headers, cookies=cookies,
                    proxy=self.proxy, ssl=False, allow_redirects=False,
                ) as resp:
                    resp_headers = dict(resp.headers)
            except Exception as e:
                logger.debug(f"CORS test failed for origin {origin}: {e}")
                continue

            acao = resp_headers.get("Access-Control-Allow-Origin", "")
            acac = resp_headers.get("Access-Control-Allow-Credentials", "")

            vulnerable = False
            severity = "medium"
            confidence = 0

            if acao == origin or (origin == "null" and acao == "null"):
                vulnerable = True
                confidence = 85

                if acac.lower() == "true":
                    severity = "critical"
                    confidence = 95
                elif acao == "null":
                    severity = "high"
                    confidence = 80

            elif acao == "*":
                vulnerable = True
                severity = "medium"
                confidence = 60
                if acac.lower() == "true":
                    # * with credentials is invalid per spec but some servers do it
                    severity = "critical"
                    confidence = 95

            if vulnerable:
                cred_note = " WITH credentials" if acac.lower() == "true" else ""
                results.append(CORSResult(
                    url=url,
                    technique=technique,
                    vulnerable=True,
                    origin_sent=origin,
                    acao_header=acao,
                    acac_header=acac,
                    evidence=(
                        f"CORS misconfiguration ({technique}): Origin '{origin}' reflected "
                        f"in ACAO header{cred_note}. "
                        f"ACAO: '{acao}', ACAC: '{acac}'"
                    ),
                    severity=severity,
                    confidence=confidence,
                ))

        return results

    async def test_preflight_bypass(
        self,
        url: str,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
    ) -> list[CORSResult]:
        """Test if preflight (OPTIONS) can be bypassed or misconfigured."""
        results = []
        session = await self._get_session()
        parsed = urlparse(url)
        origin = f"{parsed.scheme}://evil.com"

        # Test 1: OPTIONS request with dangerous method/headers
        preflight_headers = {
            "Origin": origin,
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "X-Custom-Header, Authorization",
        }
        if headers:
            preflight_headers.update(headers)

        try:
            async with session.options(
                url, headers=preflight_headers, proxy=self.proxy, ssl=False,
            ) as resp:
                resp_headers = dict(resp.headers)
                acam = resp_headers.get("Access-Control-Allow-Methods", "")
                acah = resp_headers.get("Access-Control-Allow-Headers", "")
                acao = resp_headers.get("Access-Control-Allow-Origin", "")

                # Check for overly permissive preflight
                dangerous_methods = {"PUT", "DELETE", "PATCH"}
                allowed_methods = {m.strip().upper() for m in acam.split(",")}
                allowed_dangerous = dangerous_methods & allowed_methods

                if acao and allowed_dangerous:
                    results.append(CORSResult(
                        url=url,
                        technique="permissive_preflight",
                        vulnerable=True,
                        origin_sent=origin,
                        acao_header=acao,
                        evidence=(
                            f"Preflight allows dangerous methods: {allowed_dangerous}. "
                            f"ACAM: '{acam}', ACAH: '{acah}', ACAO: '{acao}'"
                        ),
                        severity="high",
                        confidence=70,
                    ))

                if "*" in acah or "authorization" in acah.lower():
                    results.append(CORSResult(
                        url=url,
                        technique="permissive_headers",
                        vulnerable=True,
                        origin_sent=origin,
                        acao_header=acao,
                        evidence=(
                            f"Preflight allows sensitive headers: ACAH='{acah}'. "
                            f"This exposes Authorization and custom headers to cross-origin requests."
                        ),
                        severity="high",
                        confidence=75,
                    ))
        except Exception as e:
            logger.debug(f"Preflight test error: {e}")

        # Test 2: Simple request with non-standard content type (bypasses preflight)
        for ct in ["text/plain", "application/x-www-form-urlencoded", "multipart/form-data"]:
            req_headers = {"Origin": origin, "Content-Type": ct}
            try:
                async with session.post(
                    url, headers=req_headers, data="test=1",
                    proxy=self.proxy, ssl=False,
                ) as resp:
                    acao = resp.headers.get("Access-Control-Allow-Origin", "")
                    acac = resp.headers.get("Access-Control-Allow-Credentials", "")

                    if acao == origin and acac.lower() == "true":
                        results.append(CORSResult(
                            url=url,
                            technique="simple_request_bypass",
                            vulnerable=True,
                            origin_sent=origin,
                            acao_header=acao,
                            acac_header=acac,
                            evidence=(
                                f"Simple POST request with Content-Type '{ct}' reflects origin "
                                f"with credentials. No preflight required, enabling CSRF-like attacks."
                            ),
                            severity="critical",
                            confidence=90,
                        ))
                        break
            except Exception:
                continue

        return results

    async def test_vary_header(self, url: str) -> list[CORSResult]:
        """Check if Vary: Origin is set (cache poisoning via CORS)."""
        results = []
        session = await self._get_session()

        try:
            async with session.get(
                url,
                headers={"Origin": "https://evil.com"},
                proxy=self.proxy, ssl=False,
            ) as resp:
                resp_headers = dict(resp.headers)
                acao = resp_headers.get("Access-Control-Allow-Origin", "")
                vary = resp_headers.get("Vary", "")

                if acao and acao != "*" and "origin" not in vary.lower():
                    results.append(CORSResult(
                        url=url,
                        technique="missing_vary_origin",
                        vulnerable=True,
                        origin_sent="https://evil.com",
                        acao_header=acao,
                        evidence=(
                            f"CORS response reflects origin but 'Vary: Origin' is missing. "
                            f"This enables cache poisoning: a cached CORS response for one origin "
                            f"may be served to another. ACAO='{acao}', Vary='{vary}'"
                        ),
                        severity="medium",
                        confidence=70,
                    ))
        except Exception as e:
            logger.debug(f"Vary header check error: {e}")

        return results

    async def test_all(
        self,
        url: str,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
    ) -> list[CORSResult]:
        """Run all CORS tests."""
        results = []
        for test_fn in [
            lambda: self.test_cors(url, headers, cookies),
            lambda: self.test_preflight_bypass(url, headers, cookies),
            lambda: self.test_vary_header(url),
        ]:
            try:
                r = await test_fn()
                results.extend(r)
            except Exception as e:
                logger.warning(f"CORS test failed: {e}")
        return results

    def format_findings(self, results: list[CORSResult]) -> list[dict]:
        findings = []
        seen = set()
        for r in results:
            if r.vulnerable:
                key = (r.url, r.technique)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({
                    "category": "cors",
                    "type": r.technique,
                    "title": f"CORS Misconfiguration — {r.technique.replace('_', ' ').title()}",
                    "severity": r.severity,
                    "url": r.url,
                    "evidence": r.evidence,
                    "confidence": r.confidence,
                    "details": {
                        "origin_sent": r.origin_sent,
                        "acao_header": r.acao_header,
                        "acac_header": r.acac_header,
                    },
                })
        return findings
