"""
HackerOne API v1 Integration — Program listing, scope retrieval, report submission.

API Docs: https://api.hackerone.com/
Authentication: HTTP Basic Auth with username + API token.

Rate Limits: ~200 requests/minute. Built-in exponential backoff + caching.
"""
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Optional
from urllib.parse import urljoin

import httpx

logger = logging.getLogger(__name__)

# ──────────────────────────────────────────────────────────────
# Data models
# ──────────────────────────────────────────────────────────────

@dataclass
class H1Asset:
    """A single HackerOne structured scope asset."""
    identifier: str          # e.g. "*.paypal.com"
    asset_type: str          # "URL", "WILDCARD", "CIDR", "SOURCE_CODE", etc.
    eligible_for_bounty: bool = False
    eligible_for_submission: bool = True
    max_severity: str = ""   # "critical", "high", etc.
    instruction: str = ""    # Special instructions for this asset


@dataclass
class H1BountyRange:
    """Bounty range for a severity level."""
    severity: str
    min_amount: float = 0.0
    max_amount: float = 0.0
    currency: str = "USD"

    def __str__(self) -> str:
        if self.max_amount:
            return f"${self.min_amount:.0f}–${self.max_amount:.0f}"
        return f"${self.min_amount:.0f}+"


@dataclass
class H1Program:
    """HackerOne program metadata."""
    handle: str
    name: str
    url: str = ""
    state: str = ""                # "open_for_submissions", etc.
    offers_bounties: bool = False
    response_efficiency: float = 0.0
    submission_state: str = ""
    started_accepting_at: str = ""
    in_scope: list[H1Asset] = field(default_factory=list)
    out_of_scope: list[H1Asset] = field(default_factory=list)
    bounty_ranges: list[H1BountyRange] = field(default_factory=list)
    policy: str = ""

    def scope_domains(self) -> list[str]:
        """Return only in-scope domain/URL/wildcard identifiers."""
        return [
            a.identifier for a in self.in_scope
            if a.asset_type in ("URL", "WILDCARD", "DOMAIN", "IP_ADDRESS", "CIDR")
            and a.eligible_for_submission
        ]

    def excluded_domains(self) -> list[str]:
        """Return out-of-scope identifiers."""
        return [a.identifier for a in self.out_of_scope]

    def to_dict(self) -> dict:
        return {
            "handle": self.handle,
            "name": self.name,
            "url": self.url,
            "state": self.state,
            "offers_bounties": self.offers_bounties,
            "in_scope": [
                {"identifier": a.identifier, "type": a.asset_type,
                 "bounty": a.eligible_for_bounty, "max_severity": a.max_severity}
                for a in self.in_scope
            ],
            "out_of_scope": [
                {"identifier": a.identifier, "type": a.asset_type}
                for a in self.out_of_scope
            ],
            "bounty_ranges": [
                {"severity": b.severity, "min": b.min_amount,
                 "max": b.max_amount, "currency": b.currency}
                for b in self.bounty_ranges
            ],
        }


# ──────────────────────────────────────────────────────────────
# VRT → Category mapping (HackerOne uses Weakness types)
# ──────────────────────────────────────────────────────────────
H1_WEAKNESS_MAP = {
    "sqli": "sql_injection",
    "xss": "cross_site_scripting_xss",
    "reflected_xss": "cross_site_scripting_xss_reflected",
    "stored_xss": "cross_site_scripting_xss_stored",
    "dom_xss": "cross_site_scripting_xss_dom_based",
    "csrf": "cross_site_request_forgery_csrf",
    "ssrf": "server_side_request_forgery_ssrf",
    "idor": "insecure_direct_object_reference_idor",
    "lfi": "path_traversal",
    "rce": "command_injection",
    "xxe": "xml_external_entities_xxe",
    "ssti": "server_side_template_injection",
    "cors": "cors_misconfiguration",
    "open_redirect": "open_redirect",
    "clickjacking": "ui_redressing_clickjacking",
    "crlf": "crlf_injection",
    "file_upload": "unrestricted_file_upload",
    "jwt": "authentication_bypass_using_jwt",
    "headers": "missing_security_headers",
    "subdomain_takeover": "subdomain_takeover",
    "deserialization": "deserialization_of_untrusted_data",
    "cache_poison": "web_cache_poisoning",
    "host_header": "host_header_injection",
    "info": "information_disclosure",
}


class HackerOneAPI:
    """
    HackerOne API v1 client.

    Usage:
        api = HackerOneAPI(username="your_h1_user", api_token="your_token")
        programs = api.get_programs()
        scope = api.get_scope("paypal")
    """

    BASE_URL = "https://api.hackerone.com/v1/"
    MAX_RETRIES = 3
    RATE_LIMIT_PER_MIN = 200
    CACHE_TTL_SECONDS = 3600  # 1 hour

    def __init__(self, username: str, api_token: str):
        if not username or not api_token:
            raise ValueError(
                "HackerOne requires both username and API token. "
                "Generate at: https://hackerone.com/settings/api_token/edit"
            )
        self.username = username
        self.api_token = api_token
        self._client = httpx.Client(
            auth=(username, api_token),
            headers={
                "Accept": "application/json",
                "User-Agent": "AgenticScanner/7.1",
            },
            timeout=30.0,
        )
        self._cache: dict[str, tuple[datetime, object]] = {}
        self._request_timestamps: list[float] = []

    # ── HTTP helpers ────────────────────────────────────────

    def _rate_limit_wait(self):
        """Enforce 200 req/min rate limit."""
        now = time.time()
        cutoff = now - 60
        self._request_timestamps = [t for t in self._request_timestamps if t > cutoff]
        if len(self._request_timestamps) >= self.RATE_LIMIT_PER_MIN:
            sleep_time = 60 - (now - self._request_timestamps[0]) + 0.5
            if sleep_time > 0:
                logger.info(f"[H1] Rate limit reached, sleeping {sleep_time:.1f}s")
                time.sleep(sleep_time)

    def _get(self, path: str, params: Optional[dict] = None) -> dict:
        """GET with rate limiting, retries, and caching."""
        cache_key = f"{path}:{json.dumps(params or {}, sort_keys=True)}"

        # Check cache
        if cache_key in self._cache:
            cached_at, data = self._cache[cache_key]
            if datetime.now() - cached_at < timedelta(seconds=self.CACHE_TTL_SECONDS):
                logger.debug(f"[H1] Cache hit: {path}")
                return data

        url = urljoin(self.BASE_URL, path.lstrip("/"))

        for attempt in range(1, self.MAX_RETRIES + 1):
            self._rate_limit_wait()
            self._request_timestamps.append(time.time())

            try:
                resp = self._client.get(url, params=params)

                if resp.status_code == 429:
                    wait = min(2 ** attempt * 5, 60)
                    logger.warning(f"[H1] 429 Too Many Requests, retrying in {wait}s (attempt {attempt})")
                    time.sleep(wait)
                    continue

                if resp.status_code == 401:
                    raise PermissionError(
                        "HackerOne 401 Unauthorized — check your username + API token."
                    )

                if resp.status_code == 403:
                    raise PermissionError(
                        f"HackerOne 403 Forbidden for {path} — you may not have access to this program."
                    )

                if resp.status_code == 404:
                    raise LookupError(f"HackerOne 404: {path} not found.")

                resp.raise_for_status()
                data = resp.json()

                # Cache successful responses
                self._cache[cache_key] = (datetime.now(), data)
                return data

            except httpx.TimeoutException:
                logger.warning(f"[H1] Timeout on {path} (attempt {attempt})")
                if attempt == self.MAX_RETRIES:
                    raise
                time.sleep(2 ** attempt)

            except httpx.HTTPStatusError as e:
                if e.response.status_code >= 500 and attempt < self.MAX_RETRIES:
                    logger.warning(f"[H1] Server error {e.response.status_code}, retrying...")
                    time.sleep(2 ** attempt)
                    continue
                raise

        raise RuntimeError(f"[H1] Failed after {self.MAX_RETRIES} retries: {path}")

    def _post(self, path: str, data: dict) -> dict:
        """POST with rate limiting and retries."""
        url = urljoin(self.BASE_URL, path.lstrip("/"))

        for attempt in range(1, self.MAX_RETRIES + 1):
            self._rate_limit_wait()
            self._request_timestamps.append(time.time())

            try:
                resp = self._client.post(url, json=data)

                if resp.status_code == 429:
                    wait = min(2 ** attempt * 5, 60)
                    logger.warning(f"[H1] 429 rate limit on POST, retrying in {wait}s")
                    time.sleep(wait)
                    continue

                if resp.status_code == 401:
                    raise PermissionError("HackerOne 401 Unauthorized on POST.")

                resp.raise_for_status()
                return resp.json()

            except httpx.TimeoutException:
                if attempt == self.MAX_RETRIES:
                    raise
                time.sleep(2 ** attempt)

            except httpx.HTTPStatusError as e:
                if e.response.status_code >= 500 and attempt < self.MAX_RETRIES:
                    time.sleep(2 ** attempt)
                    continue
                raise

        raise RuntimeError(f"[H1] POST failed after {self.MAX_RETRIES} retries: {path}")

    # ── Public API ────────────────────────────────────────

    def get_programs(self, page_size: int = 25) -> list[H1Program]:
        """
        List programs the authenticated user has access to.

        Returns a list of H1Program with basic info (no scope yet).
        Call get_scope(handle) for detailed scope.
        """
        programs = []
        page = 1

        while True:
            data = self._get("hackers/programs", params={
                "page[size]": page_size,
                "page[number]": page,
            })

            for item in data.get("data", []):
                attrs = item.get("attributes", {})
                prog = H1Program(
                    handle=attrs.get("handle", ""),
                    name=attrs.get("name", ""),
                    url=f"https://hackerone.com/{attrs.get('handle', '')}",
                    state=attrs.get("state", ""),
                    offers_bounties=attrs.get("offers_bounties", False),
                    submission_state=attrs.get("submission_state", ""),
                    started_accepting_at=attrs.get("started_accepting_at", ""),
                )
                programs.append(prog)

            # Pagination
            links = data.get("links", {})
            if not links.get("next"):
                break
            page += 1

            if page > 50:  # Safety limit
                logger.warning("[H1] Pagination safety limit reached (50 pages)")
                break

        logger.info(f"[H1] Listed {len(programs)} programs")
        return programs

    def get_scope(self, program_handle: str) -> H1Program:
        """
        Get detailed scope for a specific program.

        Returns H1Program with in_scope, out_of_scope, and bounty_ranges populated.
        """
        # Program info
        prog_data = self._get(f"hackers/programs/{program_handle}")
        attrs = prog_data.get("data", {}).get("attributes", {})

        program = H1Program(
            handle=program_handle,
            name=attrs.get("name", program_handle),
            url=f"https://hackerone.com/{program_handle}",
            state=attrs.get("state", ""),
            offers_bounties=attrs.get("offers_bounties", False),
            submission_state=attrs.get("submission_state", ""),
            policy=attrs.get("policy", ""),
        )

        # Structured scopes
        scopes_data = self._get(
            f"hackers/programs/{program_handle}/structured_scopes",
            params={"page[size]": 100},
        )

        for item in scopes_data.get("data", []):
            sa = item.get("attributes", {})
            asset = H1Asset(
                identifier=sa.get("asset_identifier", ""),
                asset_type=sa.get("asset_type", "OTHER"),
                eligible_for_bounty=sa.get("eligible_for_bounty", False),
                eligible_for_submission=sa.get("eligible_for_submission", True),
                max_severity=sa.get("max_severity_rating", ""),
                instruction=sa.get("instruction", ""),
            )
            if sa.get("eligible_for_submission", True):
                program.in_scope.append(asset)
            else:
                program.out_of_scope.append(asset)

        # Bounty table (from top-level attributes if available)
        bounty_table = attrs.get("bounty_table", {})
        if bounty_table:
            for entry in bounty_table.get("bounties", []):
                br = H1BountyRange(
                    severity=entry.get("severity", ""),
                    min_amount=float(entry.get("min_bounty_table_amount", 0) or 0),
                    max_amount=float(entry.get("max_bounty_table_amount", 0) or 0),
                    currency=entry.get("currency", "USD"),
                )
                program.bounty_ranges.append(br)

        logger.info(
            f"[H1] Scope for '{program_handle}': "
            f"{len(program.in_scope)} in-scope, "
            f"{len(program.out_of_scope)} out-of-scope"
        )
        return program

    def get_scope_summary(self, program_handle: str) -> dict:
        """
        Simplified scope dict for pipeline integration.

        Returns:
            {
                "in_scope": ["*.paypal.com", "api.paypal.com", ...],
                "out_of_scope": ["blog.paypal.com", ...],
                "bounty_range": {"critical": "$5000–$10000", ...},
                "program": H1Program
            }
        """
        program = self.get_scope(program_handle)
        return {
            "in_scope": program.scope_domains(),
            "out_of_scope": program.excluded_domains(),
            "bounty_range": {
                br.severity: str(br) for br in program.bounty_ranges
            },
            "program": program,
        }

    def submit_report(
        self,
        program_handle: str,
        title: str,
        severity: str,
        category: str,
        description: str,
        impact: str = "",
        evidence: str = "",
        url: str = "",
        remediation: str = "",
        *,
        dry_run: bool = True,
    ) -> dict:
        """
        Submit a vulnerability report to a HackerOne program.

        IMPORTANT: dry_run=True by default — set to False to actually submit.
        Returns the API response or a dry-run preview dict.
        """
        weakness_id = H1_WEAKNESS_MAP.get(category.lower(), "other")

        # Severity → HackerOne rating mapping
        severity_map = {
            "critical": {"rating": "critical"},
            "high": {"rating": "high"},
            "medium": {"rating": "medium"},
            "low": {"rating": "low"},
            "info": {"rating": "none"},
        }
        sev_rating = severity_map.get(severity.lower(), {"rating": "medium"})

        # Build report body in HackerOne preferred format
        body = f"""## Summary
{description}

## Steps to Reproduce
1. Navigate to: {url or 'N/A'}
2. Observe the vulnerability behavior described above.

## Evidence
```
{evidence[:2000] if evidence else 'See description above.'}
```

## Impact
{impact or f'This {severity} severity {category} vulnerability could allow an attacker to compromise the target.'}

## Remediation
{remediation or 'Apply vendor-recommended security patches and follow OWASP guidelines.'}

---
*Report generated by AgenticScanner v7.1 — Autonomous AI Pentester*
"""

        payload = {
            "data": {
                "type": "report",
                "attributes": {
                    "team_handle": program_handle,
                    "title": title,
                    "vulnerability_information": body,
                    "impact": impact or description[:500],
                    "severity": sev_rating,
                    "weakness_id": weakness_id,
                },
            }
        }

        if dry_run:
            logger.info(f"[H1] DRY RUN — would submit to '{program_handle}': {title}")
            return {
                "dry_run": True,
                "program": program_handle,
                "title": title,
                "severity": severity,
                "weakness": weakness_id,
                "body_preview": body[:500],
                "payload": payload,
            }

        result = self._post("reports", payload)
        report_id = result.get("data", {}).get("id", "unknown")
        logger.info(f"[H1] Report submitted: #{report_id} to {program_handle}")
        return {
            "submitted": True,
            "report_id": report_id,
            "program": program_handle,
            "title": title,
            "url": f"https://hackerone.com/reports/{report_id}",
        }

    def clear_cache(self):
        """Clear the response cache."""
        self._cache.clear()
        logger.info("[H1] Cache cleared")

    def close(self):
        """Close the HTTP client."""
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
