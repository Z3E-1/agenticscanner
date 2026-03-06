"""
Intigriti API Integration — Program listing, scope retrieval, report submission.

API Docs: https://kb.intigriti.com/en/articles/3828830-api-documentation
Authentication: Bearer token via API key.
"""
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

BASE_URL = "https://api.intigriti.com/external"


@dataclass
class IntiAsset:
    """A single Intigriti scope asset."""
    endpoint: str
    asset_type: str             # "url", "wildcard", "mobile", "api", "other"
    tier: int = 0               # Bounty tier (1-4)
    description: str = ""
    in_scope: bool = True


@dataclass
class IntiBountyRange:
    """Bounty range for a tier."""
    tier: int
    min_amount: float = 0.0
    max_amount: float = 0.0
    currency: str = "EUR"


@dataclass
class IntiProgram:
    """Intigriti program metadata."""
    program_id: str
    handle: str
    name: str
    company_handle: str = ""
    status: str = ""            # "open", "closed"
    min_bounty: float = 0.0
    max_bounty: float = 0.0
    currency: str = "EUR"
    confidentiality_level: str = ""  # "public", "private", "application_only"
    assets: list[IntiAsset] = field(default_factory=list)
    bounty_ranges: list[IntiBountyRange] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"https://app.intigriti.com/programs/{self.company_handle}/{self.handle}"


@dataclass
class IntiReport:
    """Intigriti vulnerability report."""
    report_id: str = ""
    program_id: str = ""
    title: str = ""
    severity: str = ""          # "critical", "high", "medium", "low", "info"
    state: str = ""
    endpoint: str = ""
    vulnerability_type: str = ""
    description: str = ""
    impact: str = ""
    proof_of_concept: str = ""
    created_at: str = ""

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "title": self.title,
            "severity": self.severity,
            "state": self.state,
            "vulnerability_type": self.vulnerability_type,
            "endpoint": self.endpoint,
        }


class IntiClient:
    """
    Intigriti API client.

    Usage:
        client = IntiClient(api_token="...")
        programs = client.list_programs()
        scope = client.get_scope(programs[0].program_id)
        report_id = client.submit_report(...)
    """

    def __init__(self, api_token: Optional[str] = None):
        self._token = api_token or ""
        self._cache: dict = {}
        self._cache_ttl = 300  # 5 minutes
        self._rate_limit_remaining = 100
        self._rate_limit_reset = 0.0

    @property
    def is_configured(self) -> bool:
        return bool(self._token)

    def _headers(self) -> dict:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _request(self, method: str, path: str,
                 data: Optional[dict] = None,
                 params: Optional[dict] = None) -> dict:
        """Make authenticated API request with rate limiting."""
        if not self.is_configured:
            raise RuntimeError("Intigriti API token not configured")

        # Rate limit check
        if self._rate_limit_remaining <= 1 and time.time() < self._rate_limit_reset:
            wait = self._rate_limit_reset - time.time() + 1
            logger.warning(f"[Intigriti] Rate limit — waiting {wait:.0f}s")
            time.sleep(wait)

        url = f"{BASE_URL}/{path.lstrip('/')}"

        for attempt in range(3):
            try:
                with httpx.Client(timeout=30) as client:
                    response = client.request(
                        method=method,
                        url=url,
                        headers=self._headers(),
                        json=data,
                        params=params,
                    )

                # Update rate limits
                self._rate_limit_remaining = int(
                    response.headers.get("X-RateLimit-Remaining", 100)
                )
                reset = response.headers.get("X-RateLimit-Reset")
                if reset:
                    self._rate_limit_reset = float(reset)

                if response.status_code == 429:
                    wait = 2 ** attempt * 5
                    logger.warning(f"[Intigriti] 429 — backing off {wait}s")
                    time.sleep(wait)
                    continue

                response.raise_for_status()
                return response.json() if response.text else {}

            except httpx.HTTPStatusError as e:
                logger.error(f"[Intigriti] HTTP {e.response.status_code}: {e.response.text[:500]}")
                if e.response.status_code >= 500 and attempt < 2:
                    time.sleep(2 ** attempt)
                    continue
                raise
            except httpx.RequestError as e:
                logger.error(f"[Intigriti] Request error: {e}")
                if attempt < 2:
                    time.sleep(2 ** attempt)
                    continue
                raise

        return {}

    def _cached(self, key: str, ttl: Optional[int] = None):
        """Check cache."""
        entry = self._cache.get(key)
        if entry:
            age = time.time() - entry["time"]
            if age < (ttl or self._cache_ttl):
                return entry["data"]
        return None

    def _set_cache(self, key: str, data):
        self._cache[key] = {"data": data, "time": time.time()}

    # ─── Program Management ───

    def list_programs(self, status: str = "open") -> list[IntiProgram]:
        """List all accessible programs."""
        cache_key = f"programs_{status}"
        cached = self._cached(cache_key)
        if cached:
            return cached

        data = self._request("GET", "/researcher/programs", params={"status": status})
        programs = []

        for item in data if isinstance(data, list) else data.get("records", []):
            p = IntiProgram(
                program_id=str(item.get("programId", item.get("id", ""))),
                handle=item.get("handle", ""),
                name=item.get("name", ""),
                company_handle=item.get("companyHandle", item.get("company", {}).get("handle", "")),
                status=item.get("status", ""),
                min_bounty=float(item.get("minBounty", 0)),
                max_bounty=float(item.get("maxBounty", 0)),
                confidentiality_level=item.get("confidentialityLevel", ""),
            )
            programs.append(p)

        self._set_cache(cache_key, programs)
        logger.info(f"[Intigriti] Found {len(programs)} programs")
        return programs

    def get_program(self, program_id: str) -> IntiProgram:
        """Get program details."""
        cache_key = f"program_{program_id}"
        cached = self._cached(cache_key)
        if cached:
            return cached

        data = self._request("GET", f"/researcher/programs/{program_id}")
        p = IntiProgram(
            program_id=str(data.get("programId", data.get("id", ""))),
            handle=data.get("handle", ""),
            name=data.get("name", ""),
            company_handle=data.get("companyHandle", ""),
            status=data.get("status", ""),
            min_bounty=float(data.get("minBounty", 0)),
            max_bounty=float(data.get("maxBounty", 0)),
        )

        self._set_cache(cache_key, p)
        return p

    def get_scope(self, program_id: str) -> list[IntiAsset]:
        """Get program scope (in-scope assets)."""
        cache_key = f"scope_{program_id}"
        cached = self._cached(cache_key)
        if cached:
            return cached

        data = self._request("GET", f"/researcher/programs/{program_id}/domains")
        assets = []

        items = data if isinstance(data, list) else data.get("records", data.get("domains", []))
        for item in items:
            a = IntiAsset(
                endpoint=item.get("endpoint", item.get("content", "")),
                asset_type=item.get("type", {}).get("value", "url") if isinstance(item.get("type"), dict) else str(item.get("type", "url")),
                tier=int(item.get("tier", {}).get("value", 0) if isinstance(item.get("tier"), dict) else item.get("tier", 0)),
                description=item.get("description", ""),
                in_scope=True,
            )
            assets.append(a)

        self._set_cache(cache_key, assets)
        logger.info(f"[Intigriti] Scope for {program_id}: {len(assets)} assets")
        return assets

    # ─── Report Submission ───

    def submit_report(
        self,
        program_id: str,
        title: str,
        severity: str,
        vulnerability_type: str,
        endpoint: str,
        description: str,
        impact: str,
        proof_of_concept: str,
    ) -> IntiReport:
        """Submit a vulnerability report to Intigriti."""
        payload = {
            "title": title,
            "severity": {"id": self._severity_id(severity)},
            "type": {"value": vulnerability_type},
            "domain": {"content": endpoint},
            "description": description,
            "impact": impact,
            "proofOfConcept": proof_of_concept,
        }

        data = self._request("POST", f"/researcher/programs/{program_id}/submissions", data=payload)

        report = IntiReport(
            report_id=str(data.get("submissionId", data.get("id", ""))),
            program_id=program_id,
            title=title,
            severity=severity,
            state=data.get("state", "new"),
            endpoint=endpoint,
            vulnerability_type=vulnerability_type,
            description=description,
            impact=impact,
            proof_of_concept=proof_of_concept,
            created_at=datetime.utcnow().isoformat(),
        )

        logger.info(f"[Intigriti] Report submitted: {report.report_id} — {title}")
        return report

    def get_submissions(self, program_id: Optional[str] = None) -> list[IntiReport]:
        """Get all submissions."""
        path = "/researcher/submissions"
        params = {}
        if program_id:
            params["programId"] = program_id

        data = self._request("GET", path, params=params)
        reports = []

        items = data if isinstance(data, list) else data.get("records", [])
        for item in items:
            r = IntiReport(
                report_id=str(item.get("submissionId", item.get("id", ""))),
                program_id=str(item.get("programId", "")),
                title=item.get("title", ""),
                severity=item.get("severity", {}).get("value", "") if isinstance(item.get("severity"), dict) else str(item.get("severity", "")),
                state=item.get("state", {}).get("value", "") if isinstance(item.get("state"), dict) else str(item.get("state", "")),
            )
            reports.append(r)

        return reports

    def _severity_id(self, severity: str) -> int:
        """Map severity name to Intigriti severity ID."""
        mapping = {
            "critical": 5,
            "high": 4,
            "medium": 3,
            "low": 2,
            "info": 1,
        }
        return mapping.get(severity.lower(), 3)
