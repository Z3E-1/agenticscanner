"""
Dynamic CVE Lookup - NVD API 2.0 integration.
Maps detected technologies to known CVEs for prioritized testing.
"""
import asyncio
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional

logger = logging.getLogger("agenticscanner.cve")

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

try:
    import aiohttp
    HAS_AIOHTTP = True
except ImportError:
    HAS_AIOHTTP = False


@dataclass
class CVEEntry:
    """Single CVE record."""
    cve_id: str
    description: str
    cvss_score: float = 0.0
    cvss_vector: str = ""
    severity: str = "medium"
    published: str = ""
    cpe_match: str = ""
    references: list[str] = field(default_factory=list)
    nuclei_template: str = ""  # Suggested nuclei template ID


@dataclass
class TechCVEResult:
    """CVE lookup results for a technology."""
    technology: str
    version: str = ""
    cves: list[CVEEntry] = field(default_factory=list)
    lookup_time: str = ""
    source: str = "nvd"


# ── Technology → CPE mapping for common web technologies ──
TECH_CPE_MAP = {
    "apache": "cpe:2.3:a:apache:http_server",
    "nginx": "cpe:2.3:a:f5:nginx",
    "iis": "cpe:2.3:a:microsoft:internet_information_services",
    "php": "cpe:2.3:a:php:php",
    "wordpress": "cpe:2.3:a:wordpress:wordpress",
    "drupal": "cpe:2.3:a:drupal:drupal",
    "joomla": "cpe:2.3:a:joomla:joomla",
    "tomcat": "cpe:2.3:a:apache:tomcat",
    "django": "cpe:2.3:a:djangoproject:django",
    "flask": "cpe:2.3:a:palletsprojects:flask",
    "rails": "cpe:2.3:a:rubyonrails:rails",
    "express": "cpe:2.3:a:expressjs:express",
    "spring": "cpe:2.3:a:vmware:spring_framework",
    "spring boot": "cpe:2.3:a:vmware:spring_boot",
    "laravel": "cpe:2.3:a:laravel:laravel",
    "react": "cpe:2.3:a:facebook:react",
    "angular": "cpe:2.3:a:google:angular",
    "vue": "cpe:2.3:a:vuejs:vue",
    "jquery": "cpe:2.3:a:jquery:jquery",
    "node.js": "cpe:2.3:a:nodejs:node.js",
    "openssl": "cpe:2.3:a:openssl:openssl",
    "mysql": "cpe:2.3:a:oracle:mysql",
    "postgresql": "cpe:2.3:a:postgresql:postgresql",
    "mongodb": "cpe:2.3:a:mongodb:mongodb",
    "redis": "cpe:2.3:a:redis:redis",
    "elasticsearch": "cpe:2.3:a:elastic:elasticsearch",
    "grafana": "cpe:2.3:a:grafana:grafana",
    "jenkins": "cpe:2.3:a:jenkins:jenkins",
    "gitlab": "cpe:2.3:a:gitlab:gitlab",
    "confluence": "cpe:2.3:a:atlassian:confluence_server",
    "jira": "cpe:2.3:a:atlassian:jira",
    "exchange": "cpe:2.3:a:microsoft:exchange_server",
    "sharepoint": "cpe:2.3:a:microsoft:sharepoint_server",
    "cloudflare": "cpe:2.3:a:cloudflare:cloudflare",
    "varnish": "cpe:2.3:a:varnish_cache_project:varnish_cache",
    "haproxy": "cpe:2.3:a:haproxy:haproxy",
    "envoy": "cpe:2.3:a:envoyproxy:envoy",
    "kong": "cpe:2.3:a:konghq:kong",
    "traefik": "cpe:2.3:a:traefik:traefik",
}

# ── CVE → Nuclei template mapping (common ones) ──
CVE_NUCLEI_MAP = {
    "CVE-2021-44228": "CVE-2021-44228",  # Log4Shell
    "CVE-2021-41773": "CVE-2021-41773",  # Apache path traversal
    "CVE-2021-26855": "CVE-2021-26855",  # ProxyLogon
    "CVE-2023-22515": "CVE-2023-22515",  # Confluence auth bypass
    "CVE-2023-44487": "CVE-2023-44487",  # HTTP/2 Rapid Reset
    "CVE-2024-21762": "CVE-2024-21762",  # FortiOS RCE
    "CVE-2023-46805": "CVE-2023-46805",  # Ivanti auth bypass
    "CVE-2024-3400": "CVE-2024-3400",    # PAN-OS RCE
}


class CVELookup:
    """NVD API 2.0 CVE lookup with caching."""

    NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    RATE_LIMIT_DELAY = 6.0  # NVD allows ~10 req/min without API key
    RATE_LIMIT_WITH_KEY = 0.6  # ~100 req/min with API key

    def __init__(self, api_key: str = "", max_age_years: int = 2):
        self.api_key = api_key
        self.max_age_years = max_age_years
        self._cache: dict[str, TechCVEResult] = {}
        self._last_request_time = 0.0
        self._initialized = False

        if not HAS_HTTPX and not HAS_AIOHTTP:
            logger.warning("[CVE] Neither httpx nor aiohttp available — CVE lookup disabled")
            return

        self._initialized = True
        key_status = "with API key" if api_key else "without API key (rate-limited)"
        logger.info(f"[CVE] NVD lookup initialized {key_status}")

    async def _rate_limit(self):
        """Respect NVD rate limits."""
        delay = self.RATE_LIMIT_WITH_KEY if (self.api_key and not getattr(self, "_key_bad", False)) \
            else self.RATE_LIMIT_DELAY
        elapsed = time.time() - self._last_request_time
        if elapsed < delay:
            await asyncio.sleep(delay - elapsed)
        self._last_request_time = time.time()

    async def _fetch_nvd(self, params: dict) -> Optional[dict]:
        """Fetch from NVD API with rate limiting."""
        await self._rate_limit()

        use_key = bool(self.api_key) and not getattr(self, "_key_bad", False)
        headers = {"apiKey": self.api_key} if use_key else {}

        async def _get(hdrs):
            if HAS_HTTPX:
                async with httpx.AsyncClient(timeout=30.0) as client:
                    r = await client.get(self.NVD_API_BASE, params=params, headers=hdrs)
                    return r.status_code, (r.json() if r.status_code == 200 else None)
            if HAS_AIOHTTP:
                async with aiohttp.ClientSession() as session:
                    async with session.get(self.NVD_API_BASE, params=params, headers=hdrs, timeout=30) as r:
                        return r.status, (await r.json() if r.status == 200 else None)
            return 0, None

        try:
            code, data = await _get(headers)
            if code == 200:
                return data
            # A keyed request that failed almost always means an INVALID/EXPIRED NVD_API_KEY (NVD
            # returns 404 for a bad key). Retry WITHOUT the key — keyless access works fine (just a
            # slower rate limit) — and disable the key for the rest of the run so it isn't retried.
            if use_key:
                if not getattr(self, "_key_bad", False):
                    logger.warning("[CVE] NVD_API_KEY rejected (HTTP %s) — it is invalid/expired; "
                                   "falling back to keyless NVD access. Replace NVD_API_KEY in .env.", code)
                    self._key_bad = True
                await self._rate_limit()
                code2, data2 = await _get({})
                if code2 == 200:
                    return data2
                logger.warning(f"[CVE] NVD API error (keyless): {code2}")
            elif code == 403:
                logger.warning("[CVE] NVD API rate limited")
            else:
                logger.warning(f"[CVE] NVD API error: {code}")
        except Exception as e:
            logger.error(f"[CVE] NVD API request failed: {e}")

        return None

    def _parse_cve_item(self, item: dict) -> Optional[CVEEntry]:
        """Parse a single CVE item from NVD response."""
        try:
            cve_data = item.get("cve", {})
            cve_id = cve_data.get("id", "")
            if not cve_id:
                return None

            # Description
            desc_list = cve_data.get("descriptions", [])
            description = ""
            for d in desc_list:
                if d.get("lang") == "en":
                    description = d.get("value", "")
                    break
            if not description and desc_list:
                description = desc_list[0].get("value", "")

            # CVSS score
            cvss_score = 0.0
            cvss_vector = ""
            severity = "medium"
            metrics = cve_data.get("metrics", {})

            # Try CVSS 3.1 first, then 3.0, then 2.0
            for metric_key in ["cvssMetricV31", "cvssMetricV30"]:
                metric_list = metrics.get(metric_key, [])
                if metric_list:
                    cvss_data = metric_list[0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore", 0.0)
                    cvss_vector = cvss_data.get("vectorString", "")
                    severity = cvss_data.get("baseSeverity", "MEDIUM").lower()
                    break

            if cvss_score == 0.0:
                metric_list = metrics.get("cvssMetricV2", [])
                if metric_list:
                    cvss_data = metric_list[0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore", 0.0)
                    cvss_vector = cvss_data.get("vectorString", "")

            # Published date
            published = cve_data.get("published", "")

            # References
            refs = []
            for ref in cve_data.get("references", [])[:3]:
                refs.append(ref.get("url", ""))

            # Nuclei template suggestion
            nuclei_template = CVE_NUCLEI_MAP.get(cve_id, "")

            # Map severity from score if not set
            if severity == "medium" and cvss_score > 0:
                if cvss_score >= 9.0:
                    severity = "critical"
                elif cvss_score >= 7.0:
                    severity = "high"
                elif cvss_score >= 4.0:
                    severity = "medium"
                else:
                    severity = "low"

            return CVEEntry(
                cve_id=cve_id,
                description=description[:300],
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,
                severity=severity,
                published=published[:10],
                references=refs,
                nuclei_template=nuclei_template,
            )
        except Exception as e:
            logger.debug(f"[CVE] Parse error: {e}")
            return None

    async def lookup_technology(self, tech: str, version: str = "") -> TechCVEResult:
        """Look up CVEs for a technology + version."""
        cache_key = f"{tech.lower()}:{version}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        result = TechCVEResult(
            technology=tech,
            version=version,
            lookup_time=datetime.now().isoformat(),
        )

        if not self._initialized:
            return result

        # Build search params
        tech_lower = tech.lower().strip()
        params = {
            "resultsPerPage": 20,
        }

        # NO pubStartDate/pubEndDate: NVD API 2.0 REJECTS any publish-date range > 120 days with a
        # 404 (the old 2-year window silently broke every lookup). For a CPE/keyword match we want
        # ALL matching CVEs — a 2019 CVE for the detected version is still valid — sorted by CVSS
        # below and capped to the top 10, so a recency filter is both wrong and self-defeating here.

        # Try CPE-based search first (more accurate)
        cpe_prefix = TECH_CPE_MAP.get(tech_lower)
        if cpe_prefix and version:
            params["cpeName"] = f"{cpe_prefix}:{version}:*"
        elif cpe_prefix:
            params["cpeName"] = f"{cpe_prefix}:*"
        else:
            # Fallback to keyword search
            keyword = f"{tech} {version}".strip() if version else tech
            params["keywordSearch"] = keyword
            params["keywordExactMatch"] = ""

        data = await self._fetch_nvd(params)
        if not data:
            # Try keyword search as fallback
            if "cpeName" in params:
                params.pop("cpeName", None)
                keyword = f"{tech} {version}".strip() if version else tech
                params["keywordSearch"] = keyword
                data = await self._fetch_nvd(params)

        if data:
            vulnerabilities = data.get("vulnerabilities", [])
            for item in vulnerabilities:
                entry = self._parse_cve_item(item)
                if entry and entry.cvss_score >= 4.0:  # Only medium+ severity
                    result.cves.append(entry)

            # Sort by CVSS score descending
            result.cves.sort(key=lambda c: c.cvss_score, reverse=True)

            # Limit to top 10
            result.cves = result.cves[:10]

        self._cache[cache_key] = result
        return result

    async def lookup_technologies(self, technologies: list[str]) -> list[TechCVEResult]:
        """Look up CVEs for multiple technologies."""
        results = []
        for tech_str in technologies:
            # Try to extract version: "PHP 8.1.2" → tech="PHP", version="8.1.2"
            version = ""
            tech = tech_str.strip()

            ver_match = re.search(r'[\s/](\d+\.\d+(?:\.\d+)?)', tech_str)
            if ver_match:
                version = ver_match.group(1)
                tech = tech_str[:ver_match.start()].strip()

            result = await self.lookup_technology(tech, version)
            if result.cves:
                results.append(result)

        return results

    def summary_for_ai(self, results: list[TechCVEResult]) -> str:
        """Generate AI-friendly summary of CVE results."""
        if not results:
            return ""

        lines = ["\n=== CVE INTELLIGENCE ==="]
        for r in results:
            if not r.cves:
                continue
            ver = f" {r.version}" if r.version else ""
            lines.append(f"\n{r.technology}{ver}: {len(r.cves)} known CVEs")
            for cve in r.cves[:5]:
                template = f" [nuclei: {cve.nuclei_template}]" if cve.nuclei_template else ""
                lines.append(f"  - {cve.cve_id} (CVSS {cve.cvss_score}) {cve.severity.upper()}{template}")
                lines.append(f"    {cve.description[:120]}")

        lines.append("\nPRIORITIZE testing for these known CVEs with nuclei templates where available.")
        return "\n".join(lines)

    def get_nuclei_templates(self, results: list[TechCVEResult]) -> list[str]:
        """Extract nuclei template IDs from CVE results."""
        templates = []
        for r in results:
            for cve in r.cves:
                if cve.nuclei_template and cve.nuclei_template not in templates:
                    templates.append(cve.nuclei_template)
        return templates
