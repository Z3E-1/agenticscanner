"""
BugCrowd API v4 Integration — Program listing, scope retrieval, report submission.

API Docs: https://docs.bugcrowd.com/reference/getting-started-with-the-bugcrowd-api/
Authentication: Bearer token in Authorization header.

Rate Limits: ~100 requests/minute. Built-in exponential backoff + caching.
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
class BCTarget:
    """A single BugCrowd target / scope asset."""
    name: str               # e.g. "*.tesla.com"
    uri: str = ""           # Full URI if provided
    category: str = ""      # "website", "api", "mobile", "hardware", etc.
    in_scope: bool = True
    tags: list[str] = field(default_factory=list)
    description: str = ""


@dataclass
class BCTargetGroup:
    """BugCrowd target group containing multiple targets."""
    id: str
    name: str
    in_scope: bool = True
    targets: list[BCTarget] = field(default_factory=list)


@dataclass
class BCProgram:
    """BugCrowd program metadata."""
    uuid: str
    code: str                  # Short code / slug
    name: str
    url: str = ""
    organization: str = ""
    category: str = ""         # "bug_bounty", "vdp", etc.
    starts_at: str = ""
    ends_at: str = ""
    min_reward: float = 0.0
    max_reward: float = 0.0
    currency: str = "USD"
    target_groups: list[BCTargetGroup] = field(default_factory=list)

    def scope_domains(self) -> list[str]:
        """Return in-scope target names/URIs."""
        domains = []
        for tg in self.target_groups:
            if tg.in_scope:
                for t in tg.targets:
                    if t.in_scope and t.name:
                        domains.append(t.uri or t.name)
        return domains

    def excluded_domains(self) -> list[str]:
        """Return out-of-scope target names."""
        domains = []
        for tg in self.target_groups:
            for t in tg.targets:
                if not t.in_scope:
                    domains.append(t.uri or t.name)
            if not tg.in_scope:
                for t in tg.targets:
                    domains.append(t.uri or t.name)
        return domains

    def to_dict(self) -> dict:
        return {
            "uuid": self.uuid,
            "code": self.code,
            "name": self.name,
            "url": self.url,
            "organization": self.organization,
            "category": self.category,
            "reward_range": f"${self.min_reward:.0f}–${self.max_reward:.0f}",
            "target_groups": [
                {
                    "id": tg.id,
                    "name": tg.name,
                    "in_scope": tg.in_scope,
                    "targets": [
                        {"name": t.name, "uri": t.uri, "category": t.category,
                         "in_scope": t.in_scope}
                        for t in tg.targets
                    ],
                }
                for tg in self.target_groups
            ],
        }


# ──────────────────────────────────────────────────────────────
# Vulnerability Rating Taxonomy (VRT v2) mapping
# ──────────────────────────────────────────────────────────────
BC_VRT_MAP = {
    "sqli": "server_side_injection.sql_injection",
    "xss": "cross_site_scripting_xss.reflected",
    "reflected_xss": "cross_site_scripting_xss.reflected",
    "stored_xss": "cross_site_scripting_xss.stored",
    "dom_xss": "cross_site_scripting_xss.dom_based",
    "csrf": "cross_site_request_forgery",
    "ssrf": "server_side_request_forgery",
    "idor": "insecure_direct_object_reference_idor",
    "lfi": "server_side_injection.file_inclusion.local",
    "rce": "server_side_injection.remote_code_execution",
    "xxe": "server_side_injection.xml_external_entity_injection",
    "ssti": "server_side_injection.template_injection",
    "cors": "server_security_misconfiguration.cors_misconfiguration",
    "open_redirect": "unvalidated_redirects_and_forwards.open_redirect",
    "clickjacking": "client_side_injection.clickjacking",
    "crlf": "server_side_injection.crlf_injection",
    "file_upload": "server_security_misconfiguration.unrestricted_file_upload",
    "jwt": "broken_authentication_and_session_management.authentication_bypass",
    "headers": "server_security_misconfiguration.missing_security_headers",
    "subdomain_takeover": "server_security_misconfiguration.subdomain_takeover",
    "deserialization": "server_side_injection.deserialization_of_untrusted_data",
    "cache_poison": "server_security_misconfiguration.cache_poisoning",
    "host_header": "server_side_injection.http_header_injection",
    "info": "sensitive_data_exposure",
}

# BugCrowd severity values
BC_SEVERITY_MAP = {
    "critical": 5,
    "high": 4,
    "medium": 3,
    "low": 2,
    "info": 1,
}


class BugCrowdAPI:
    """
    BugCrowd API v4 client.

    Usage:
        api = BugCrowdAPI(api_token="your_bc_token")
        programs = api.get_programs()
        scope = api.get_scope("program-uuid")
    """

    BASE_URL = "https://api.bugcrowd.com/"
    MAX_RETRIES = 3
    RATE_LIMIT_PER_MIN = 100
    CACHE_TTL_SECONDS = 3600

    def __init__(self, api_token: str):
        if not api_token:
            raise ValueError(
                "BugCrowd requires an API token. "
                "Generate at: https://bugcrowd.com/settings/api"
            )
        self.api_token = api_token
        self._client = httpx.Client(
            headers={
                "Authorization": f"Token {api_token}",
                "Accept": "application/vnd.bugcrowd+json",
                "User-Agent": "AgenticScanner/7.2",
            },
            timeout=30.0,
        )
        self._cache: dict[str, tuple[datetime, object]] = {}
        self._request_timestamps: list[float] = []

    # ── HTTP helpers ────────────────────────────────────────

    def _rate_limit_wait(self):
        """Enforce 100 req/min rate limit."""
        now = time.time()
        cutoff = now - 60
        self._request_timestamps = [t for t in self._request_timestamps if t > cutoff]
        if len(self._request_timestamps) >= self.RATE_LIMIT_PER_MIN:
            sleep_time = 60 - (now - self._request_timestamps[0]) + 0.5
            if sleep_time > 0:
                logger.info(f"[BC] Rate limit reached, sleeping {sleep_time:.1f}s")
                time.sleep(sleep_time)

    def _get(self, path: str, params: Optional[dict] = None) -> dict:
        """GET with rate limiting, retries, and caching."""
        cache_key = f"{path}:{json.dumps(params or {}, sort_keys=True)}"

        if cache_key in self._cache:
            cached_at, data = self._cache[cache_key]
            if datetime.now() - cached_at < timedelta(seconds=self.CACHE_TTL_SECONDS):
                logger.debug(f"[BC] Cache hit: {path}")
                return data

        url = urljoin(self.BASE_URL, path.lstrip("/"))

        for attempt in range(1, self.MAX_RETRIES + 1):
            self._rate_limit_wait()
            self._request_timestamps.append(time.time())

            try:
                resp = self._client.get(url, params=params)

                if resp.status_code == 429:
                    wait = min(2 ** attempt * 5, 60)
                    logger.warning(f"[BC] 429 Too Many Requests, retrying in {wait}s")
                    time.sleep(wait)
                    continue

                if resp.status_code == 401:
                    raise PermissionError(
                        "BugCrowd 401 Unauthorized — check your API token."
                    )

                if resp.status_code == 403:
                    raise PermissionError(
                        f"BugCrowd 403 Forbidden for {path}."
                    )

                if resp.status_code == 404:
                    raise LookupError(f"BugCrowd 404: {path} not found.")

                resp.raise_for_status()
                data = resp.json()
                self._cache[cache_key] = (datetime.now(), data)
                return data

            except httpx.TimeoutException:
                logger.warning(f"[BC] Timeout on {path} (attempt {attempt})")
                if attempt == self.MAX_RETRIES:
                    raise
                time.sleep(2 ** attempt)

            except httpx.HTTPStatusError as e:
                if e.response.status_code >= 500 and attempt < self.MAX_RETRIES:
                    time.sleep(2 ** attempt)
                    continue
                raise

        raise RuntimeError(f"[BC] Failed after {self.MAX_RETRIES} retries: {path}")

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
                    time.sleep(wait)
                    continue

                if resp.status_code == 401:
                    raise PermissionError("BugCrowd 401 Unauthorized on POST.")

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

        raise RuntimeError(f"[BC] POST failed after {self.MAX_RETRIES} retries: {path}")

    # ── Public API ────────────────────────────────────────

    def get_programs(self, page_size: int = 25) -> list[BCProgram]:
        """
        List programs the authenticated user can access.

        Returns basic program info. Call get_scope(uuid) for targets.
        """
        programs = []
        offset = 0

        while True:
            data = self._get("programs", params={
                "page[limit]": page_size,
                "page[offset]": offset,
                "sort": "promoted",
            })

            for item in data.get("data", []):
                attrs = item.get("attributes", {})
                prog = BCProgram(
                    uuid=item.get("id", ""),
                    code=attrs.get("code", ""),
                    name=attrs.get("name", ""),
                    url=attrs.get("program_url", "")
                        or f"https://bugcrowd.com/{attrs.get('code', '')}",
                    organization=attrs.get("organization", {}).get("name", ""),
                    category=attrs.get("category", ""),
                    starts_at=attrs.get("starts_at", ""),
                    ends_at=attrs.get("ends_at", ""),
                    min_reward=float(attrs.get("min_reward", 0) or 0),
                    max_reward=float(attrs.get("max_reward", 0) or 0),
                )
                programs.append(prog)

            # Pagination
            total = data.get("meta", {}).get("totalHits", len(programs))
            offset += page_size
            if offset >= total or not data.get("data"):
                break

            if offset > 500:  # Safety limit
                logger.warning("[BC] Pagination safety limit reached")
                break

        logger.info(f"[BC] Listed {len(programs)} programs")
        return programs

    def get_scope(self, program_id: str) -> BCProgram:
        """
        Get detailed scope for a specific program.

        program_id: UUID from get_programs() or the program code/slug.
        """
        # Try getting program info
        prog_data = self._get(f"programs/{program_id}")
        attrs = prog_data.get("data", {}).get("attributes", {})

        program = BCProgram(
            uuid=prog_data.get("data", {}).get("id", program_id),
            code=attrs.get("code", program_id),
            name=attrs.get("name", program_id),
            url=attrs.get("program_url", ""),
            organization=attrs.get("organization", {}).get("name", ""),
            category=attrs.get("category", ""),
            min_reward=float(attrs.get("min_reward", 0) or 0),
            max_reward=float(attrs.get("max_reward", 0) or 0),
        )

        # Get target groups
        tg_data = self._get(f"programs/{program_id}/target_groups", params={
            "page[limit]": 50,
        })

        for tg_item in tg_data.get("data", []):
            tg_attrs = tg_item.get("attributes", {})
            group = BCTargetGroup(
                id=tg_item.get("id", ""),
                name=tg_attrs.get("name", ""),
                in_scope=tg_attrs.get("in_scope", True),
            )

            # Get individual targets within each group
            targets_data = tg_attrs.get("targets", {}).get("data", [])
            if not targets_data:
                # Try fetching targets from relationship
                try:
                    targets_resp = self._get(
                        f"target_groups/{group.id}/targets",
                        params={"page[limit]": 100},
                    )
                    targets_data = targets_resp.get("data", [])
                except Exception:
                    pass

            for t_item in targets_data:
                t_attrs = t_item.get("attributes", {}) if isinstance(t_item, dict) else {}
                target = BCTarget(
                    name=t_attrs.get("name", ""),
                    uri=t_attrs.get("uri", ""),
                    category=t_attrs.get("category", ""),
                    in_scope=t_attrs.get("in_scope", group.in_scope),
                    tags=t_attrs.get("tags", []),
                    description=t_attrs.get("description", ""),
                )
                group.targets.append(target)

            program.target_groups.append(group)

        total_targets = sum(len(tg.targets) for tg in program.target_groups)
        logger.info(
            f"[BC] Scope for '{program.code}': "
            f"{len(program.target_groups)} groups, {total_targets} targets"
        )
        return program

    def get_scope_summary(self, program_id: str) -> dict:
        """
        Simplified scope dict for pipeline integration.

        Returns:
            {
                "in_scope": ["*.tesla.com", "api.tesla.com", ...],
                "out_of_scope": ["shop.tesla.com", ...],
                "bounty_range": {"min": 100, "max": 50000},
                "program": BCProgram
            }
        """
        program = self.get_scope(program_id)
        return {
            "in_scope": program.scope_domains(),
            "out_of_scope": program.excluded_domains(),
            "bounty_range": {
                "min": program.min_reward,
                "max": program.max_reward,
                "currency": program.currency,
            },
            "program": program,
        }

    def submit_report(
        self,
        program_id: str,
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
        Submit a vulnerability to a BugCrowd program.

        IMPORTANT: dry_run=True by default.
        """
        vrt_id = BC_VRT_MAP.get(category.lower(), "other")
        sev_value = BC_SEVERITY_MAP.get(severity.lower(), 3)

        body = f"""## Summary
{description}

## Steps to Reproduce
1. Navigate to: {url or 'N/A'}
2. Observe the vulnerability behavior.

## Proof of Concept
```
{evidence[:2000] if evidence else 'See description.'}
```

## Impact
{impact or f'{severity.title()} severity {category} vulnerability.'}

## Suggested Fix
{remediation or 'Follow OWASP remediation guidelines.'}

---
*Report by AgenticScanner v7.2*
"""

        payload = {
            "data": {
                "type": "submission",
                "attributes": {
                    "title": title,
                    "severity": sev_value,
                    "vrt_id": vrt_id,
                    "description": body,
                    "extra_info": f"Target URL: {url}",
                },
                "relationships": {
                    "program": {
                        "data": {"type": "program", "id": program_id}
                    }
                },
            }
        }

        if dry_run:
            logger.info(f"[BC] DRY RUN — would submit to '{program_id}': {title}")
            return {
                "dry_run": True,
                "program": program_id,
                "title": title,
                "severity": severity,
                "vrt_id": vrt_id,
                "body_preview": body[:500],
                "payload": payload,
            }

        result = self._post("submissions", payload)
        sub_id = result.get("data", {}).get("id", "unknown")
        logger.info(f"[BC] Submission created: {sub_id}")
        return {
            "submitted": True,
            "submission_id": sub_id,
            "program": program_id,
            "title": title,
        }

    def clear_cache(self):
        """Clear the response cache."""
        self._cache.clear()

    def close(self):
        """Close the HTTP client."""
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
