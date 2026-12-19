"""
Technology Fingerprinting & CVE Mapping Scanner - Burp Suite Pro level.

Covers:
- Wappalyzer-style technology detection
- Version enumeration
- CVE mapping for detected versions
- Server header analysis
- Cookie analysis
- JavaScript library detection
- CMS detection
- Framework detection
- CDN/WAF detection
"""
from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass, field
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class TechFingerprint:
    name: str
    version: str = ""
    confidence: float = 0.7
    categories: list = field(default_factory=list)
    cves: list = field(default_factory=list)
    evidence: str = ""


@dataclass
class FingerprintFinding:
    category: str
    severity: str
    url: str
    technology: str
    version: str
    evidence: str
    technique: str
    confidence: float = 0.7
    verified: bool = False
    cves: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "url": self.url,
            "technology": self.technology,
            "version": self.version,
            "evidence": self.evidence[:1500],
            "technique": self.technique,
            "confidence": self.confidence,
            "verified": self.verified,
            "cves": self.cves,
        }


class TechFingerprintingScanner:
    """Comprehensive technology fingerprinting and CVE mapping."""

    def __init__(self, client, timeout: float = 10.0):
        self.client = client
        self.timeout = timeout
        self.findings: list[FingerprintFinding] = []

        # Technology signatures (Wappalyzer-style)
        self.signatures = self._load_signatures()

        # CVE database (simplified - in production use NVD API)
        self.cve_db = self._load_cve_db()

    def _load_signatures(self) -> dict:
        """Load technology signatures."""
        return {
            # Web Servers
            "Apache": {
                "headers": {"Server": r"Apache(?:/([\d.]+))?"},
                "categories": ["Web Server"]
            },
            "Nginx": {
                "headers": {"Server": r"nginx(?:/([\d.]+))?"},
                "categories": ["Web Server"]
            },
            "IIS": {
                "headers": {"Server": r"Microsoft-IIS(?:/([\d.]+))?"},
                "categories": ["Web Server"]
            },
            "LiteSpeed": {
                "headers": {"Server": r"LiteSpeed(?:/([\d.]+))?"},
                "categories": ["Web Server"]
            },
            "OpenResty": {
                "headers": {"Server": r"openresty(?:/([\d.]+))?"},
                "categories": ["Web Server"]
            },
            "Caddy": {
                "headers": {"Server": r"Caddy(?:/([\d.]+))?"},
                "categories": ["Web Server"]
            },

            # Programming Languages
            "PHP": {
                "headers": {"X-Powered-By": r"PHP(?:/([\d.]+))?"},
                "cookies": {"PHPSESSID": ""},
                "categories": ["Programming Language"]
            },
            "Python": {
                "headers": {"Server": r"Python(?:/([\d.]+))?"},
                "categories": ["Programming Language"]
            },
            "Node.js": {
                "headers": {"X-Powered-By": r"Express(?:/([\d.]+))?"},
                "categories": ["Programming Language"]
            },
            "Ruby": {
                "headers": {"X-Powered-By": r"Ruby(?:/([\d.]+))?"},
                "categories": ["Programming Language"]
            },
            "Java": {
                "headers": {"Server": r"Jetty(?:/([\d.]+))?|Tomcat(?:/([\d.]+))?|WildFly(?:/([\d.]+))?|GlassFish(?:/([\d.]+))?"},
                "categories": ["Programming Language"]
            },
            "Go": {
                "headers": {"Server": r"Go(?:/([\d.]+))?"},
                "categories": ["Programming Language"]
            },

            # Frameworks
            "Express": {
                "headers": {"X-Powered-By": r"Express(?:/([\d.]+))?"},
                "categories": ["Framework"]
            },
            "Django": {
                "headers": {"X-Frame-Options": r"DENY|SAMEORIGIN"},
                "cookies": {"csrftoken": "", "sessionid": ""},
                "categories": ["Framework"]
            },
            "Rails": {
                "headers": {"X-Powered-By": r"Rails(?:/([\d.]+))?"},
                "cookies": {"_session_id": ""},
                "categories": ["Framework"]
            },
            "Laravel": {
                "headers": {"X-Powered-By": r"Laravel(?:/([\d.]+))?"},
                "cookies": {"laravel_session": "", "XSRF-TOKEN": ""},
                "categories": ["Framework"]
            },
            "Spring": {
                "headers": {"X-Powered-By": r"Spring(?:/([\d.]+))?"},
                "categories": ["Framework"]
            },
            "ASP.NET": {
                "headers": {"X-AspNet-Version": r"([\d.]+)", "X-Powered-By": r"ASP\.NET(?:/([\d.]+))?"},
                "categories": ["Framework"]
            },
            "Next.js": {
                "headers": {"X-Powered-By": r"Next\.js(?:/([\d.]+))?"},
                "categories": ["Framework"]
            },
            "Nuxt.js": {
                "headers": {"X-Powered-By": r"Nuxt(?:/([\d.]+))?"},
                "categories": ["Framework"]
            },
            "Gatsby": {
                "headers": {"X-Powered-By": r"Gatsby(?:/([\d.]+))?"},
                "categories": ["Framework"]
            },

            # CMS
            "WordPress": {
                "headers": {"X-Powered-By": r"WordPress(?:/([\d.]+))?"},
                "html": [r"wp-content", r"wp-includes", r"wordpress"],
                "categories": ["CMS"]
            },
            "Drupal": {
                "headers": {"X-Generator": r"Drupal(?:/([\d.]+))?"},
                "html": [r"drupal", r"sites/default/files"],
                "categories": ["CMS"]
            },
            "Joomla": {
                "headers": {"X-Generator": r"Joomla(?:/([\d.]+))?"},
                "html": [r"joomla", r"components/com_"],
                "categories": ["CMS"]
            },
            "Magento": {
                "headers": {"X-Magento": r"([\d.]+)"},
                "html": [r"magento", r"skin/frontend"],
                "categories": ["CMS"]
            },
            "Shopify": {
                "headers": {"X-Shopify-Stage": r".+"},
                "html": [r"shopify", r"cdn\.shopify\.com"],
                "categories": ["CMS"]
            },
            "Ghost": {
                "headers": {"X-Powered-By": r"Ghost(?:/([\d.]+))?"},
                "html": [r"ghost", r"ghost\.org"],
                "categories": ["CMS"]
            },

            # JavaScript Libraries
            "jQuery": {
                "html": [r"jquery[.-]([\d.]+)", r"jQuery v([\d.]+)"],
                "categories": ["JavaScript Library"]
            },
            "React": {
                "html": [r"react[.-]([\d.]+)", r"React\.version\s*=\s*['\"]([\d.]+)"],
                "categories": ["JavaScript Library"]
            },
            "Vue.js": {
                "html": [r"vue[.-]([\d.]+)", r"Vue\.version\s*=\s*['\"]([\d.]+)"],
                "categories": ["JavaScript Library"]
            },
            "Angular": {
                "html": [r"angular[.-]([\d.]+)", r"ng-version\s*=\s*['\"]([\d.]+)"],
                "categories": ["JavaScript Library"]
            },
            "AngularJS": {
                "html": [r"angularjs[.-]([\d.]+)", r"angular\.version\s*=\s*['\"]([\d.]+)"],
                "categories": ["JavaScript Library"]
            },
            "Bootstrap": {
                "html": [r"bootstrap[.-]([\d.]+)", r"Bootstrap v([\d.]+)"],
                "categories": ["JavaScript Library"]
            },
            "Lodash": {
                "html": [r"lodash[.-]([\d.]+)", r"_.VERSION\s*=\s*['\"]([\d.]+)"],
                "categories": ["JavaScript Library"]
            },
            "Moment.js": {
                "html": [r"moment[.-]([\d.]+)", r"moment\.version\s*=\s*['\"]([\d.]+)"],
                "categories": ["JavaScript Library"]
            },

            # CDN/WAF
            "Cloudflare": {
                "headers": {"Server": r"cloudflare", "CF-Ray": r".+"},
                "categories": ["CDN/WAF"]
            },
            "Akamai": {
                "headers": {"Server": r"Akamai", "X-Akamai": r".+"},
                "categories": ["CDN/WAF"]
            },
            "Fastly": {
                "headers": {"Fastly-Debug-Digest": r".+", "X-Served-By": r".+"},
                "categories": ["CDN/WAF"]
            },
            "CloudFront": {
                "headers": {"X-Amz-Cf-Id": r".+", "X-Cache": r".+"},
                "categories": ["CDN/WAF"]
            },
            "Incapsula": {
                "headers": {"X-CDN": r"Incapsula", "X-Iinfo": r".+"},
                "categories": ["CDN/WAF"]
            },
            "Sucuri": {
                "headers": {"X-Sucuri": r".+", "Server": r"Sucuri"},
                "categories": ["CDN/WAF"]
            },

            # Security
            "ModSecurity": {
                "headers": {"Server": r"ModSecurity"},
                "categories": ["WAF"]
            },
            "F5 BIG-IP": {
                "headers": {"Server": r"BIG-IP"},
                "categories": ["Load Balancer/WAF"]
            },
        }

    def _load_cve_db(self) -> dict:
        """Load CVE database for known vulnerable versions."""
        # Simplified CVE database - in production use NVD API
        return {
            "Apache": {
                "2.4.49": ["CVE-2021-41773", "CVE-2021-42013"],
                "2.4.50": ["CVE-2021-42013"],
                "2.4.51": [],
                "2.4.52": [],
                "2.4.53": [],
                "2.4.54": [],
            },
            "Nginx": {
                "1.18.0": ["CVE-2021-23017"],
                "1.19.0": [],
                "1.20.0": [],
            },
            "PHP": {
                "7.4.0": ["CVE-2021-21703", "CVE-2021-21704"],
                "8.0.0": ["CVE-2021-21708"],
                "8.1.0": [],
                "8.2.0": [],
            },
            "jQuery": {
                "1.12.4": ["CVE-2020-11022", "CVE-2020-11023"],
                "2.2.4": ["CVE-2020-11022", "CVE-2020-11023"],
                "3.4.0": ["CVE-2020-11022", "CVE-2020-11023"],
                "3.5.0": [],
            },
            "Bootstrap": {
                "3.3.7": ["CVE-2019-8331"],
                "4.3.1": ["CVE-2019-8331"],
                "4.5.0": [],
            },
            "Lodash": {
                "4.17.15": ["CVE-2021-23337"],
                "4.17.20": [],
            },
            "WordPress": {
                "5.7.0": ["CVE-2021-29447"],
                "5.8.0": [],
            },
            "Drupal": {
                "8.9.0": ["CVE-2020-13663"],
                "9.0.0": [],
            },
        }

    async def scan_target(self, url: str) -> list[FingerprintFinding]:
        """Scan a target for technology fingerprints and CVEs."""
        all_findings = []

        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp:
                return all_findings

            headers = {k.lower(): v for k, v in (resp.headers or {}).items()}
            html = resp.text or ""
            cookies = headers.get("set-cookie", "").lower()

            # Match signatures
            for tech_name, sig in self.signatures.items():
                version = ""
                confidence = 0.5
                evidence_parts = []

                # Check headers
                for header_name, pattern in sig.get("headers", {}).items():
                    header_value = headers.get(header_name.lower(), "")
                    match = re.search(pattern, header_value, re.I)
                    if match:
                        confidence = max(confidence, 0.8)
                        evidence_parts.append(f"Header {header_name}: {header_value[:100]}")
                        if match.groups():
                            version = match.group(1)

                # Check cookies
                for cookie_name in sig.get("cookies", {}):
                    if cookie_name in cookies:
                        confidence = max(confidence, 0.7)
                        evidence_parts.append(f"Cookie: {cookie_name}")

                # Check HTML
                for pattern in sig.get("html", []):
                    match = re.search(pattern, html, re.I)
                    if match:
                        confidence = max(confidence, 0.7)
                        evidence_parts.append(f"HTML pattern: {pattern}")
                        if match.groups() and not version:
                            version = match.group(1)

                if confidence >= 0.5:
                    # Check for CVEs
                    cves = []
                    if tech_name in self.cve_db and version:
                        cves = self.cve_db[tech_name].get(version, [])

                    severity = "info"
                    if cves:
                        severity = "high"

                    finding = FingerprintFinding(
                        category="tech_fingerprint",
                        severity=severity,
                        url=url,
                        technology=tech_name,
                        version=version,
                        evidence="; ".join(evidence_parts) if evidence_parts else "Detected via signature matching",
                        technique="signature_matching",
                        confidence=confidence,
                        verified=bool(version),
                        cves=cves
                    )
                    all_findings.append(finding)

            # Missing-header observations are emitted once by PassiveAuditor.
            all_findings.extend(await self._check_cookie_security(url, headers))
            all_findings.extend(await self._check_csp(url, headers))

        except Exception as e:
            logger.debug(f"Tech fingerprinting failed for {url}: {e}")

        self.findings.extend(all_findings)
        return all_findings

    async def _check_security_headers(self, url: str, headers: dict) -> list[FingerprintFinding]:
        """Check for missing security headers."""
        findings = []
        security_headers = {
            "content-security-policy": "Missing Content-Security-Policy",
            "x-frame-options": "Missing X-Frame-Options",
            "x-content-type-options": "Missing X-Content-Type-Options",
            "strict-transport-security": "Missing Strict-Transport-Security",
            "referrer-policy": "Missing Referrer-Policy",
            "permissions-policy": "Missing Permissions-Policy",
        }

        for header, msg in security_headers.items():
            if header == "strict-transport-security" and not url.lower().startswith("https://"):
                continue
            if header not in headers:
                findings.append(FingerprintFinding(
                    category="headers",
                    severity="low",
                    url=url,
                    technology="Security Headers",
                    version="",
                    evidence=msg,
                    technique="header_analysis",
                    confidence=0.9,
                    verified=True,
                    cves=[]
                ))

        return findings

    async def _check_cookie_security(self, url: str, headers: dict) -> list[FingerprintFinding]:
        """Check cookie security attributes."""
        findings = []
        set_cookie = headers.get("set-cookie", "")
        if set_cookie:
            cookies = set_cookie.split(",")
            for cookie in cookies:
                cookie = cookie.strip()
                if "httponly" not in cookie.lower():
                    findings.append(FingerprintFinding(
                        category="tech_fingerprint",
                        severity="low",
                        url=url,
                        technology="Cookie Security",
                        version="",
                        evidence=f"Cookie missing HttpOnly: {cookie[:50]}",
                        technique="cookie_analysis",
                        confidence=0.85,
                        verified=True,
                        cves=[]
                    ))
                if "secure" not in cookie.lower() and url.startswith("https"):
                    findings.append(FingerprintFinding(
                        category="tech_fingerprint",
                        severity="low",
                        url=url,
                        technology="Cookie Security",
                        version="",
                        evidence=f"Cookie missing Secure flag on HTTPS: {cookie[:50]}",
                        technique="cookie_analysis",
                        confidence=0.85,
                        verified=True,
                        cves=[]
                    ))
                if "samesite" not in cookie.lower():
                    findings.append(FingerprintFinding(
                        category="tech_fingerprint",
                        severity="low",
                        url=url,
                        technology="Cookie Security",
                        version="",
                        evidence=f"Cookie missing SameSite: {cookie[:50]}",
                        technique="cookie_analysis",
                        confidence=0.8,
                        verified=True,
                        cves=[]
                    ))
        return findings

    async def _check_csp(self, url: str, headers: dict) -> list[FingerprintFinding]:
        """Check CSP for weaknesses."""
        findings = []
        csp = headers.get("content-security-policy", "")
        if csp:
            csp_lower = csp.lower()
            issues = []
            if "unsafe-inline" in csp_lower:
                issues.append("allows 'unsafe-inline'")
            if "unsafe-eval" in csp_lower:
                issues.append("allows 'unsafe-eval'")
            if "*" in csp_lower and ("script-src" in csp_lower or "default-src" in csp_lower):
                issues.append("wildcard in script-src/default-src")
            if "http:" in csp_lower:
                issues.append("allows HTTP sources")

            if issues:
                findings.append(FingerprintFinding(
                    category="tech_fingerprint",
                    severity="medium",
                    url=url,
                    technology="CSP",
                    version="",
                    evidence=f"Weak CSP: {', '.join(issues)}",
                    technique="csp_analysis",
                    confidence=0.8,
                    verified=True,
                    cves=[]
                ))
        return findings


async def scan_tech_fingerprinting(client, urls: list[str]) -> list[FingerprintFinding]:
    """Main entry point for technology fingerprinting."""
    scanner = TechFingerprintingScanner(client)
    all_findings = []
    for url in urls:
        findings = await scanner.scan_target(url)
        all_findings.extend(findings)
    return all_findings