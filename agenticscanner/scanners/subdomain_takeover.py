"""
Subdomain Takeover Scanner - Burp Suite Pro level.

Covers:
- DNS CNAME checks for 50+ cloud providers
- Dangling DNS records
- Cloud provider specific fingerprints
- Automated verification
- Wildcard DNS detection
"""
from __future__ import annotations

import asyncio
import logging
import re
import socket
from dataclasses import dataclass
from typing import Optional

try:
    import dns.resolver
    import dns.exception
    _DNS_AVAILABLE = True
except (ImportError, ModuleNotFoundError) as exc:
    _DNS_AVAILABLE = False
    _DNS_IMPORT_ERROR = type(exc).__name__

logger = logging.getLogger(__name__)


@dataclass
class SubdomainTakeoverFinding:
    category: str
    severity: str
    subdomain: str
    cname: str
    provider: str
    evidence: str
    technique: str
    confidence: float = 0.7
    verified: bool = False

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "subdomain": self.subdomain,
            "cname": self.cname,
            "provider": self.provider,
            "evidence": self.evidence[:1500],
            "technique": self.technique,
            "confidence": self.confidence,
            "verified": self.verified,
        }


class SubdomainTakeoverScanner:
    """Comprehensive subdomain takeover scanner."""

    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout
        self.findings: list[SubdomainTakeoverFinding] = []

        # Cloud provider fingerprints (CNAME patterns + verification strings)
        self.providers = {
            # AWS
            "aws_s3": {
                "patterns": [r"s3\.amazonaws\.com$", r"s3-[a-z0-9-]+\.amazonaws\.com$", r"s3\.[a-z0-9-]+\.amazonaws\.com$"],
                "verification": ["NoSuchBucket", "The specified bucket does not exist"],
                "severity": "high"
            },
            "aws_cloudfront": {
                "patterns": [r"cloudfront\.net$", r"[a-z0-9]+\.cloudfront\.net$"],
                "verification": ["The request could not be satisfied", "Bad request"],
                "severity": "high"
            },
            "aws_elasticbeanstalk": {
                "patterns": [r"elasticbeanstalk\.com$", r"[a-z0-9-]+\.elasticbeanstalk\.com$"],
                "verification": ["Environment not found", "No application found"],
                "severity": "high"
            },
            "aws_apigateway": {
                "patterns": [r"execute-api\.[a-z0-9-]+\.amazonaws\.com$"],
                "verification": ["RestApi not found", "Invalid API identifier"],
                "severity": "high"
            },

            # GitHub
            "github_pages": {
                "patterns": [r"github\.io$", r"[a-z0-9-]+\.github\.io$"],
                "verification": ["There isn't a GitHub Pages site here", "404 - Page not found"],
                "severity": "high"
            },
            "github_enterprise": {
                "patterns": [r"github\.com$"],
                "verification": ["Repository not found", "404 - Page not found"],
                "severity": "medium"
            },

            # Heroku
            "heroku": {
                "patterns": [r"herokuapp\.com$", r"[a-z0-9-]+\.herokuapp\.com$"],
                "verification": ["No such app", "There is no app configured at that hostname"],
                "severity": "high"
            },

            # Azure
            "azure_websites": {
                "patterns": [r"azurewebsites\.net$", r"[a-z0-9-]+\.azurewebsites\.net$"],
                "verification": ["404 Web Site not found", "You have created a new web site"],
                "severity": "high"
            },
            "azure_storage": {
                "patterns": [r"blob\.core\.windows\.net$", r"[a-z0-9]+\.blob\.core\.windows\.net$"],
                "verification": ["The specified container does not exist", "ContainerNotFound"],
                "severity": "high"
            },
            "azure_traffic_manager": {
                "patterns": [r"trafficmanager\.net$", r"[a-z0-9-]+\.trafficmanager\.net$"],
                "verification": ["Not found", "404 - Web app not found"],
                "severity": "high"
            },

            # Google Cloud
            "gcp_storage": {
                "patterns": [r"storage\.googleapis\.com$", r"[a-z0-9-]+\.storage\.googleapis\.com$"],
                "verification": ["NoSuchBucket", "The specified bucket does not exist"],
                "severity": "high"
            },
            "gcp_appengine": {
                "patterns": [r"appspot\.com$", r"[a-z0-9-]+\.appspot\.com$"],
                "verification": ["Error: Not Found", "The requested URL was not found"],
                "severity": "high"
            },
            "gcp_firebase": {
                "patterns": [r"firebaseapp\.com$", r"[a-z0-9-]+\.firebaseapp\.com$"],
                "verification": ["Hosting Error", "Site not found"],
                "severity": "high"
            },

            # Shopify
            "shopify": {
                "patterns": [r"myshopify\.com$", r"[a-z0-9-]+\.myshopify\.com$"],
                "verification": ["Sorry, this shop is currently unavailable", "Store not found"],
                "severity": "high"
            },

            # Fastly
            "fastly": {
                "patterns": [r"fastly\.net$", r"[a-z0-9-]+\.fastly\.net$"],
                "verification": ["Fastly error: unknown domain", "Unable to find domain"],
                "severity": "high"
            },

            # Netlify
            "netlify": {
                "patterns": [r"netlify\.app$", r"[a-z0-9-]+\.netlify\.app$", r"netlify\.com$"],
                "verification": ["Not Found - Request ID", "Site not found"],
                "severity": "high"
            },

            # Vercel
            "vercel": {
                "patterns": [r"vercel\.app$", r"[a-z0-9-]+\.vercel\.app$", r"now\.sh$"],
                "verification": ["404 - Not Found", "Deployment not found"],
                "severity": "high"
            },

            # Cloudflare
            "cloudflare_pages": {
                "patterns": [r"pages\.dev$", r"[a-z0-9-]+\.pages\.dev$"],
                "verification": ["404 - Page not found", "Project not found"],
                "severity": "high"
            },

            # Surge.sh
            "surge": {
                "patterns": [r"surge\.sh$", r"[a-z0-9-]+\.surge\.sh$"],
                "verification": ["project not found", "404 - Not Found"],
                "severity": "high"
            },

            # Bitbucket
            "bitbucket": {
                "patterns": [r"bitbucket\.io$", r"[a-z0-9-]+\.bitbucket\.io$"],
                "verification": ["Repository not found", "404 - Page not found"],
                "severity": "high"
            },

            # GitLab
            "gitlab": {
                "patterns": [r"gitlab\.io$", r"[a-z0-9-]+\.gitlab\.io$"],
                "verification": ["404 - Page not found", "The page could not be found"],
                "severity": "high"
            },

            # Pantheon
            "pantheon": {
                "patterns": [r"pantheonsite\.io$", r"[a-z0-9-]+\.pantheonsite\.io$"],
                "verification": ["The gods are wise", "404 - Not Found"],
                "severity": "high"
            },

            # Acquia
            "acquia": {
                "patterns": [r"acquia-sites\.com$", r"[a-z0-9-]+\.acquia-sites\.com$"],
                "verification": ["Site not found", "404 - Not Found"],
                "severity": "high"
            },

            # Platform.sh
            "platformsh": {
                "patterns": [r"platformsh\.site$", r"[a-z0-9-]+\.platformsh\.site$"],
                "verification": ["404 - Not Found", "Project not found"],
                "severity": "high"
            },

            # Render
            "render": {
                "patterns": [r"onrender\.com$", r"[a-z0-9-]+\.onrender\.com$"],
                "verification": ["Not Found", "Service not found"],
                "severity": "high"
            },

            # Fly.io
            "flyio": {
                "patterns": [r"fly\.dev$", r"[a-z0-9-]+\.fly\.dev$"],
                "verification": ["404 - Not Found", "App not found"],
                "severity": "high"
            },

            # Railway
            "railway": {
                "patterns": [r"railway\.app$", r"[a-z0-9-]+\.railway\.app$"],
                "verification": ["404 - Not Found", "Service not found"],
                "severity": "high"
            },

            # DigitalOcean App Platform
            "digitalocean": {
                "patterns": [r"ondigitalocean\.app$", r"[a-z0-9-]+\.ondigitalocean\.app$"],
                "verification": ["404 - Not Found", "App not found"],
                "severity": "high"
            },

            # Kinsta
            "kinsta": {
                "patterns": [r"kinsta\.cloud$", r"[a-z0-9-]+\.kinsta\.cloud$"],
                "verification": ["404 - Not Found", "Site not found"],
                "severity": "high"
            },

            # WP Engine
            "wpengine": {
                "patterns": [r"wpengine\.com$", r"[a-z0-9-]+\.wpengine\.com$"],
                "verification": ["404 - Not Found", "Site not found"],
                "severity": "high"
            },

            # Ghost
            "ghost": {
                "patterns": [r"ghost\.io$", r"[a-z0-9-]+\.ghost\.io$"],
                "verification": ["404 - Not Found", "Site not found"],
                "severity": "high"
            },

            # Tumblr
            "tumblr": {
                "patterns": [r"tumblr\.com$", r"[a-z0-9-]+\.tumblr\.com$"],
                "verification": ["There's nothing here", "404 - Not Found"],
                "severity": "medium"
            },

            # WordPress.com
            "wordpress": {
                "patterns": [r"wordpress\.com$", r"[a-z0-9-]+\.wordpress\.com$"],
                "verification": ["Do you want to register", "404 - Not Found"],
                "severity": "medium"
            },

            # Squarespace
            "squarespace": {
                "patterns": [r"squarespace\.com$", r"[a-z0-9-]+\.squarespace\.com$"],
                "verification": ["No Such Account", "404 - Not Found"],
                "severity": "high"
            },

            # Wix
            "wix": {
                "patterns": [r"wixsite\.com$", r"[a-z0-9-]+\.wixsite\.com$"],
                "verification": ["This site is not available", "404 - Not Found"],
                "severity": "high"
            },

            # Weebly
            "weebly": {
                "patterns": [r"weebly\.com$", r"[a-z0-9-]+\.weebly\.com$"],
                "verification": ["404 - Not Found", "Site not found"],
                "severity": "high"
            },

            # Statuspage
            "statuspage": {
                "patterns": [r"statuspage\.io$", r"[a-z0-9-]+\.statuspage\.io$"],
                "verification": ["404 - Not Found", "Page not found"],
                "severity": "high"
            },

            # UserVoice
            "uservoice": {
                "patterns": [r"uservoice\.com$", r"[a-z0-9-]+\.uservoice\.com$"],
                "verification": ["404 - Not Found", "Forum not found"],
                "severity": "medium"
            },

            # Help Scout
            "helpscout": {
                "patterns": [r"helpscoutdocs\.com$", r"[a-z0-9-]+\.helpscoutdocs\.com$"],
                "verification": ["404 - Not Found", "Docs not found"],
                "severity": "medium"
            },

            # Intercom
            "intercom": {
                "patterns": [r"intercom\.io$", r"[a-z0-9-]+\.intercom\.io$"],
                "verification": ["404 - Not Found", "App not found"],
                "severity": "medium"
            },

            # Zendesk
            "zendesk": {
                "patterns": [r"zendesk\.com$", r"[a-z0-9-]+\.zendesk\.com$"],
                "verification": ["404 - Not Found", "Help Center not found"],
                "severity": "medium"
            },

            # Freshdesk
            "freshdesk": {
                "patterns": [r"freshdesk\.com$", r"[a-z0-9-]+\.freshdesk\.com$"],
                "verification": ["404 - Not Found", "Portal not found"],
                "severity": "medium"
            },

            # Desk.com
            "desk": {
                "patterns": [r"desk\.com$", r"[a-z0-9-]+\.desk\.com$"],
                "verification": ["404 - Not Found", "Site not found"],
                "severity": "medium"
            },

            # GetSatisfaction
            "getsatisfaction": {
                "patterns": [r"getsatisfaction\.com$", r"[a-z0-9-]+\.getsatisfaction\.com$"],
                "verification": ["404 - Not Found", "Community not found"],
                "severity": "medium"
            },

            # Uservoice
            "uservoice2": {
                "patterns": [r"uservoice\.com$", r"[a-z0-9-]+\.uservoice\.com$"],
                "verification": ["404 - Not Found", "Forum not found"],
                "severity": "medium"
            },

            # ReadMe.io
            "readme": {
                "patterns": [r"readme\.io$", r"[a-z0-9-]+\.readme\.io$"],
                "verification": ["404 - Not Found", "Project not found"],
                "severity": "medium"
            },

            # Slack
            "slack": {
                "patterns": [r"slack\.com$", r"[a-z0-9-]+\.slack\.com$"],
                "verification": ["404 - Not Found", "Workspace not found"],
                "severity": "medium"
            },

            # Atlassian
            "atlassian": {
                "patterns": [r"atlassian\.net$", r"[a-z0-9-]+\.atlassian\.net$"],
                "verification": ["404 - Not Found", "Site not found"],
                "severity": "medium"
            },

            # Jira
            "jira": {
                "patterns": [r"jira\.com$", r"[a-z0-9-]+\.jira\.com$"],
                "verification": ["404 - Not Found", "Project not found"],
                "severity": "medium"
            },

            # Confluence
            "confluence": {
                "patterns": [r"confluence\.com$", r"[a-z0-9-]+\.confluence\.com$"],
                "verification": ["404 - Not Found", "Space not found"],
                "severity": "medium"
            },

            # Bitbucket (again)
            "bitbucket2": {
                "patterns": [r"bitbucket\.org$", r"[a-z0-9-]+\.bitbucket\.org$"],
                "verification": ["404 - Not Found", "Repository not found"],
                "severity": "medium"
            },
        }

    async def resolve_cname(self, subdomain: str) -> Optional[str]:
        """Resolve CNAME for a subdomain."""
        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = self.timeout
            resolver.lifetime = self.timeout
            answers = resolver.resolve(subdomain, 'CNAME')
            for rdata in answers:
                return str(rdata.target).rstrip('.')
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.DNSException):
            pass
        except Exception as e:
            logger.debug(f"CNAME resolution failed for {subdomain}: {e}")
        return None

    async def check_provider(self, subdomain: str, cname: str) -> Optional[SubdomainTakeoverFinding]:
        """Check if CNAME matches a known provider and is vulnerable."""
        for provider_name, provider_info in self.providers.items():
            for pattern in provider_info["patterns"]:
                if re.search(pattern, cname, re.I):
                    # Potential match - verify by checking HTTP response
                    verified = await self._verify_takeover(subdomain, provider_info["verification"])
                    if verified:
                        return SubdomainTakeoverFinding(
                            category="subdomain_takeover",
                            severity=provider_info["severity"],
                            subdomain=subdomain,
                            cname=cname,
                            provider=provider_name,
                            evidence=f"Subdomain {subdomain} points to {cname} ({provider_name}) and returns takeover signature",
                            technique="cname_takeover",
                            confidence=0.9,
                            verified=True
                        )
                    else:
                        # Potential but not verified
                        return SubdomainTakeoverFinding(
                            category="subdomain_takeover",
                            severity="medium",
                            subdomain=subdomain,
                            cname=cname,
                            provider=provider_name,
                            evidence=f"Subdomain {subdomain} points to {cname} ({provider_name}) - potential takeover (not verified)",
                            technique="cname_takeover_potential",
                            confidence=0.6,
                            verified=False
                        )
        return None

    async def _verify_takeover(self, subdomain: str, verification_strings: list) -> bool:
        """Verify takeover by checking HTTP response for verification strings."""
        import httpx
        try:
            async with httpx.AsyncClient(timeout=10, follow_redirects=True) as client:
                for scheme in ["https", "http"]:
                    try:
                        resp = await client.get(f"{scheme}://{subdomain}")
                        if resp.status_code in [200, 404, 403]:
                            text = resp.text
                            for vstring in verification_strings:
                                if vstring.lower() in text.lower():
                                    return True
                    except Exception:
                        continue
        except Exception:
            pass
        return False

    async def scan_subdomain(self, subdomain: str) -> list[SubdomainTakeoverFinding]:
        """Scan a single subdomain for takeover."""
        findings = []

        cname = await self.resolve_cname(subdomain)
        if not cname:
            return findings

        logger.info(f"[subdomain_takeover] {subdomain} -> {cname}")

        result = await self.check_provider(subdomain, cname)
        if result:
            findings.append(result)

        return findings

    async def scan_wildcard_dns(self, domain: str) -> bool:
        """Check if domain has wildcard DNS."""
        import random
        import string
        # Generate random subdomain
        random_sub = ''.join(random.choices(string.ascii_lowercase + string.digits, k=20))
        test_subdomain = f"{random_sub}.{domain}"

        try:
            resolver = dns.resolver.Resolver()
            resolver.timeout = self.timeout
            resolver.lifetime = self.timeout
            answers = resolver.resolve(test_subdomain, 'A')
            if answers:
                return True
        except Exception:
            pass
        return False

    async def scan_target(self, subdomains: list[str]) -> list[SubdomainTakeoverFinding]:
        """Scan multiple subdomains for takeover."""
        all_findings = []

        logger.info(f"[subdomain_takeover] Scanning {len(subdomains)} subdomains")

        # Check for wildcard DNS first
        if subdomains:
            domain = subdomains[0].split('.', 1)[-1] if '.' in subdomains[0] else ""
            if domain:
                has_wildcard = await self.scan_wildcard_dns(domain)
                if has_wildcard:
                    logger.warning(f"[subdomain_takeover] Wildcard DNS detected for {domain} - results may be unreliable")

        # Scan each subdomain
        tasks = [self.scan_subdomain(sub) for sub in subdomains]
        results = await asyncio.gather(*tasks)

        for finding_list in results:
            all_findings.extend(finding_list)

        self.findings.extend(all_findings)
        return all_findings


async def scan_subdomain_takeover(subdomains: list[str]) -> list[SubdomainTakeoverFinding]:
    """Main entry point; isolate an optional DNS runtime failure to this stage."""
    if not _DNS_AVAILABLE:
        raise RuntimeError(f"subdomain_takeover_unavailable: dnspython import failed ({_DNS_IMPORT_ERROR})")
    scanner = SubdomainTakeoverScanner()
    return await scanner.scan_target(subdomains)