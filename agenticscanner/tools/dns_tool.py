"""
DNS Security Tool — Zone transfer, rebinding, dangling CNAME, subdomain takeover.
"""
import asyncio
import logging
import re
import socket
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)

try:
    import dns.resolver
    import dns.zone
    import dns.query
    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False

import aiohttp


# Known services vulnerable to subdomain takeover
TAKEOVER_FINGERPRINTS = {
    "github.io": {"cname_match": "github.io", "body_match": "There isn't a GitHub Pages site here"},
    "herokuapp.com": {"cname_match": "herokuapp.com", "body_match": "no such app"},
    "s3.amazonaws.com": {"cname_match": "s3.amazonaws.com", "body_match": "NoSuchBucket"},
    "cloudfront.net": {"cname_match": "cloudfront.net", "body_match": "Bad request"},
    "azurewebsites.net": {"cname_match": "azurewebsites.net", "body_match": "not found"},
    "trafficmanager.net": {"cname_match": "trafficmanager.net", "body_match": "not found"},
    "blob.core.windows.net": {"cname_match": "blob.core.windows.net", "body_match": "BlobNotFound"},
    "cloudapp.net": {"cname_match": "cloudapp.net", "body_match": "not found"},
    "unbouncepages.com": {"cname_match": "unbouncepages.com", "body_match": "The requested URL was not found"},
    "ghost.io": {"cname_match": "ghost.io", "body_match": "Domain is not configured"},
    "pantheon.io": {"cname_match": "pantheonsite.io", "body_match": "404 Unknown Site"},
    "zendesk.com": {"cname_match": "zendesk.com", "body_match": "Help Center Closed"},
    "shopify.com": {"cname_match": "myshopify.com", "body_match": "Sorry, this shop is currently unavailable"},
    "tumblr.com": {"cname_match": "tumblr.com", "body_match": "not found"},
    "wordpress.com": {"cname_match": "wordpress.com", "body_match": "Do you want to register"},
    "surge.sh": {"cname_match": "surge.sh", "body_match": "project not found"},
    "bitbucket.io": {"cname_match": "bitbucket.io", "body_match": "Repository not found"},
    "uservoice.com": {"cname_match": "uservoice.com", "body_match": "This UserVoice subdomain is currently available"},
    "helpjuice.com": {"cname_match": "helpjuice.com", "body_match": "We could not find what you're looking for"},
    "helpscout.net": {"cname_match": "helpscout.net", "body_match": "No settings were found"},
    "feedpress.me": {"cname_match": "feedpress.me", "body_match": "The feed has not been found"},
    "freshdesk.com": {"cname_match": "freshdesk.com", "body_match": "company not found"},
    "readme.io": {"cname_match": "readme.io", "body_match": "Project doesnt exist"},
}


@dataclass
class DNSResult:
    domain: str
    technique: str
    vulnerable: bool
    evidence: str = ""
    severity: str = "high"
    confidence: int = 0
    records: list = None

    def __post_init__(self):
        if self.records is None:
            self.records = []


class DNSTool:
    """Test DNS security: zone transfers, subdomain takeover, dangling records."""

    name = "dns_security_tester"
    description = "Test for DNS misconfigurations, zone transfers, subdomain takeover, and dangling CNAMEs"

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

    async def test_zone_transfer(self, domain: str) -> DNSResult:
        """Test for DNS zone transfer (AXFR) vulnerability."""
        if not HAS_DNSPYTHON:
            return DNSResult(domain=domain, technique="zone_transfer", vulnerable=False,
                             evidence="dnspython not installed, skipping zone transfer test")

        records_found = []

        def _try_axfr():
            try:
                ns_records = dns.resolver.resolve(domain, "NS")
                for ns in ns_records:
                    ns_host = str(ns.target).rstrip(".")
                    try:
                        zone = dns.zone.from_xfr(dns.query.xfr(ns_host, domain, timeout=10))
                        for name, node in zone.nodes.items():
                            records_found.append(str(name))
                        return ns_host
                    except Exception:
                        continue
            except Exception:
                pass
            return None

        vulnerable_ns = await asyncio.to_thread(_try_axfr)

        if vulnerable_ns and records_found:
            return DNSResult(
                domain=domain,
                technique="zone_transfer",
                vulnerable=True,
                evidence=(
                    f"Zone transfer (AXFR) succeeded against nameserver {vulnerable_ns}. "
                    f"Retrieved {len(records_found)} records. "
                    f"Sample records: {records_found[:10]}"
                ),
                severity="critical",
                confidence=99,
                records=records_found[:50],
            )

        return DNSResult(domain=domain, technique="zone_transfer", vulnerable=False,
                         evidence="Zone transfer not permitted on any nameserver")

    async def test_subdomain_takeover(self, subdomains: list[str]) -> list[DNSResult]:
        """Test subdomains for potential takeover via dangling CNAME."""
        results = []

        for subdomain in subdomains:
            # Step 1: Resolve CNAME
            cname = await self._resolve_cname(subdomain)
            if not cname:
                continue

            # Step 2: Check if CNAME target matches known vulnerable services
            for service, fingerprint in TAKEOVER_FINGERPRINTS.items():
                if fingerprint["cname_match"] in cname:
                    # Step 3: Verify the service is unclaimed
                    body_match = fingerprint["body_match"]
                    is_dangling = await self._check_dangling(subdomain, body_match)

                    if is_dangling:
                        results.append(DNSResult(
                            domain=subdomain,
                            technique="subdomain_takeover",
                            vulnerable=True,
                            evidence=(
                                f"Subdomain '{subdomain}' has CNAME → '{cname}' pointing to "
                                f"{service} but the resource is unclaimed. "
                                f"Fingerprint matched: '{body_match}'"
                            ),
                            severity="critical",
                            confidence=90,
                            records=[cname],
                        ))
                    break

            # Check for NXDomain on CNAME target (dangling regardless of service)
            if not any(r.domain == subdomain for r in results):
                is_nxdomain = await self._check_nxdomain(cname)
                if is_nxdomain:
                    results.append(DNSResult(
                        domain=subdomain,
                        technique="dangling_cname",
                        vulnerable=True,
                        evidence=(
                            f"Subdomain '{subdomain}' has CNAME → '{cname}' but the target "
                            f"domain returns NXDOMAIN. Potential subdomain takeover."
                        ),
                        severity="high",
                        confidence=75,
                        records=[cname],
                    ))

        return results

    async def _resolve_cname(self, domain: str) -> str:
        """Resolve CNAME record for a domain."""
        if HAS_DNSPYTHON:
            def _resolve():
                try:
                    answers = dns.resolver.resolve(domain, "CNAME")
                    for ans in answers:
                        return str(ans.target).rstrip(".")
                except Exception:
                    return ""
            return await asyncio.to_thread(_resolve)
        else:
            # Fallback: use socket
            try:
                result = await asyncio.to_thread(socket.getfqdn, domain)
                return result if result != domain else ""
            except Exception:
                return ""

    async def _check_dangling(self, subdomain: str, body_match: str) -> bool:
        """Check if a subdomain's service is unclaimed by matching response body."""
        session = await self._get_session()
        for scheme in ["https", "http"]:
            try:
                async with session.get(
                    f"{scheme}://{subdomain}", proxy=self.proxy, ssl=False,
                    allow_redirects=True,
                ) as resp:
                    body = await resp.text(errors="replace")
                    if body_match.lower() in body.lower():
                        return True
            except Exception:
                continue
        return False

    async def _check_nxdomain(self, domain: str) -> bool:
        """Check if a domain returns NXDOMAIN."""
        if HAS_DNSPYTHON:
            def _check():
                try:
                    dns.resolver.resolve(domain, "A")
                    return False
                except dns.resolver.NXDOMAIN:
                    return True
                except Exception:
                    return False
            return await asyncio.to_thread(_check)
        else:
            try:
                await asyncio.to_thread(socket.gethostbyname, domain)
                return False
            except socket.gaierror:
                return True
            except Exception:
                return False

    async def test_dns_rebinding(self, domain: str, target_ip: str = "127.0.0.1") -> DNSResult:
        """Check if a domain is vulnerable to DNS rebinding attacks.
        
        This checks if the domain's DNS responses have low TTL values (potential for rebinding)
        and if the server doesn't validate the Host header properly.
        """
        ttl_value = None

        if HAS_DNSPYTHON:
            def _check_ttl():
                try:
                    answers = dns.resolver.resolve(domain, "A")
                    return answers.rrset.ttl
                except Exception:
                    return None
            ttl_value = await asyncio.to_thread(_check_ttl)

        # Check Host header validation
        session = await self._get_session()
        rebinding_possible = False
        evidence_parts = []

        if ttl_value is not None and ttl_value <= 60:
            evidence_parts.append(f"Low TTL ({ttl_value}s) enables rapid DNS rebinding")

        # Test if the server accepts requests with wrong Host header
        try:
            async with session.get(
                f"http://{domain}",
                headers={"Host": target_ip},
                proxy=self.proxy, ssl=False,
            ) as resp:
                if resp.status < 400:
                    rebinding_possible = True
                    evidence_parts.append(
                        f"Server accepts Host: {target_ip} (HTTP {resp.status})"
                    )
        except Exception:
            pass

        vulnerable = rebinding_possible or (ttl_value is not None and ttl_value <= 10)

        return DNSResult(
            domain=domain,
            technique="dns_rebinding",
            vulnerable=vulnerable,
            evidence="; ".join(evidence_parts) if evidence_parts else "No rebinding indicators found",
            severity="high" if vulnerable else "info",
            confidence=60 if vulnerable else 0,
        )

    async def test_dnssec(self, domain: str) -> DNSResult:
        """Check if DNSSEC is properly configured."""
        if not HAS_DNSPYTHON:
            return DNSResult(domain=domain, technique="dnssec", vulnerable=False,
                             evidence="dnspython not installed")

        def _check_dnssec():
            try:
                answers = dns.resolver.resolve(domain, "DNSKEY")
                return True, len(answers)
            except dns.resolver.NoAnswer:
                return False, 0
            except Exception:
                return False, 0

        has_dnssec, key_count = await asyncio.to_thread(_check_dnssec)

        if not has_dnssec:
            return DNSResult(
                domain=domain,
                technique="missing_dnssec",
                vulnerable=True,
                evidence=f"Domain '{domain}' does not have DNSSEC configured. Vulnerable to DNS spoofing.",
                severity="medium",
                confidence=90,
            )

        return DNSResult(
            domain=domain, technique="dnssec", vulnerable=False,
            evidence=f"DNSSEC configured with {key_count} DNSKEY records",
        )

    async def test_all(self, domain: str, subdomains: Optional[list[str]] = None) -> list[DNSResult]:
        """Run all DNS security tests."""
        results = []

        tests = [
            self.test_zone_transfer(domain),
            self.test_dns_rebinding(domain),
            self.test_dnssec(domain),
        ]

        for coro in tests:
            try:
                result = await coro
                if isinstance(result, list):
                    results.extend(result)
                else:
                    results.append(result)
            except Exception as e:
                logger.warning(f"DNS test failed: {e}")

        if subdomains:
            try:
                takeover_results = await self.test_subdomain_takeover(subdomains)
                results.extend(takeover_results)
            except Exception as e:
                logger.warning(f"Subdomain takeover test failed: {e}")

        return results

    def format_findings(self, results: list[DNSResult]) -> list[dict]:
        findings = []
        for r in results:
            if r.vulnerable:
                findings.append({
                    "category": "dns",
                    "type": r.technique,
                    "title": f"DNS Security — {r.technique.replace('_', ' ').title()}",
                    "severity": r.severity,
                    "url": r.domain,
                    "evidence": r.evidence,
                    "confidence": r.confidence,
                    "details": {
                        "records": r.records[:20] if r.records else [],
                    },
                })
        return findings
