"""
YesWeHack API Integration — Program listing, scope retrieval, report submission.

API Docs: https://api.yeswehack.com/
Authentication: Bearer JWT token.
"""
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

BASE_URL = "https://api.yeswehack.com"


@dataclass
class YWHAsset:
    """A single YesWeHack scope asset."""
    scope: str                  # e.g. "*.example.com"
    asset_type: str             # "web-application", "api", "mobile", "other"
    in_scope: bool = True
    bounty_eligible: bool = True
    severity_max: str = ""


@dataclass
class YWHProgram:
    """YesWeHack program metadata."""
    slug: str
    title: str
    public: bool = True
    vdp: bool = False           # Vulnerability Disclosure Program (no bounties)
    min_bounty: float = 0.0
    max_bounty: float = 0.0
    currency: str = "EUR"
    bug_count: int = 0
    hunter_count: int = 0
    assets: list[YWHAsset] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"https://yeswehack.com/programs/{self.slug}"


@dataclass
class YWHReport:
    """YesWeHack vulnerability report."""
    report_id: str = ""
    program_slug: str = ""
    title: str = ""
    severity: str = ""          # "critical", "high", "medium", "low"
    cvss_score: float = 0.0
    status: str = ""            # "new", "accepted", "duplicate", "informative", etc.
    vulnerability_type: str = ""
    endpoint: str = ""
    description: str = ""
    proof_of_concept: str = ""
    created_at: str = ""

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "vulnerability_type": self.vulnerability_type,
            "endpoint": self.endpoint,
        }


class YWHClient:
    """
    YesWeHack API client.

    Usage:
        client = YWHClient(email="user@example.com", password="...", totp_token="...")
        # or with JWT:
        client = YWHClient(jwt_token="...")
        programs = client.list_programs()
        scope = client.get_scope(programs[0].slug)
        report_id = client.submit_report(...)
    """

    def __init__(
        self,
        jwt_token: Optional[str] = None,
        email: Optional[str] = None,
        password: Optional[str] = None,
        totp_token: Optional[str] = None,
    ):
        self._jwt = jwt_token or ""
        self._email = email or ""
        self._password = password or ""
        self._totp = totp_token or ""
        self._cache: dict = {}
        self._cache_ttl = 300

    @property
    def is_configured(self) -> bool:
        return bool(self._jwt) or (bool(self._email) and bool(self._password))

    def _authenticate(self):
        """Authenticate with email/password to get JWT."""
        if self._jwt:
            return

        payload = {
            "email": self._email,
            "password": self._password,
        }
        if self._totp:
            payload["totp_token"] = self._totp

        try:
            with httpx.Client(timeout=30) as client:
                resp = client.post(f"{BASE_URL}/login", json=payload)
                resp.raise_for_status()
                data = resp.json()
                self._jwt = data.get("token", "")
                logger.info("[YWH] Authenticated successfully")
        except Exception as e:
            logger.error(f"[YWH] Authentication failed: {e}")
            raise

    def _headers(self) -> dict:
        if not self._jwt:
            self._authenticate()
        return {
            "Authorization": f"Bearer {self._jwt}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }

    def _request(self, method: str, path: str,
                 data: Optional[dict] = None,
                 params: Optional[dict] = None) -> dict:
        """Make authenticated API request."""
        if not self.is_configured:
            raise RuntimeError("YesWeHack credentials not configured")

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

                if response.status_code == 401 and attempt == 0:
                    # Token expired — re-authenticate
                    self._jwt = ""
                    continue

                if response.status_code == 429:
                    wait = 2 ** attempt * 5
                    logger.warning(f"[YWH] Rate limited — waiting {wait}s")
                    time.sleep(wait)
                    continue

                response.raise_for_status()
                return response.json() if response.text else {}

            except httpx.HTTPStatusError as e:
                logger.error(f"[YWH] HTTP {e.response.status_code}: {e.response.text[:500]}")
                if e.response.status_code >= 500 and attempt < 2:
                    time.sleep(2 ** attempt)
                    continue
                raise
            except httpx.RequestError as e:
                logger.error(f"[YWH] Request error: {e}")
                if attempt < 2:
                    time.sleep(2 ** attempt)
                    continue
                raise

        return {}

    def _cached(self, key: str, ttl: Optional[int] = None):
        entry = self._cache.get(key)
        if entry:
            if time.time() - entry["time"] < (ttl or self._cache_ttl):
                return entry["data"]
        return None

    def _set_cache(self, key: str, data):
        self._cache[key] = {"data": data, "time": time.time()}

    # ─── Programs ───

    def list_programs(self, public_only: bool = True) -> list[YWHProgram]:
        """List available programs."""
        cache_key = f"programs_{public_only}"
        cached = self._cached(cache_key)
        if cached:
            return cached

        params = {"page": 1, "nb": 50}
        data = self._request("GET", "/programs", params=params)
        programs = []

        items = data.get("items", data) if isinstance(data, dict) else data
        if isinstance(items, list):
            for item in items:
                p = YWHProgram(
                    slug=item.get("slug", ""),
                    title=item.get("title", ""),
                    public=item.get("public", True),
                    vdp=item.get("vdp", False),
                    min_bounty=float(item.get("bounty_reward_min", 0) or 0),
                    max_bounty=float(item.get("bounty_reward_max", 0) or 0),
                    bug_count=int(item.get("bug_count", 0) or 0),
                    hunter_count=int(item.get("hunter_count", 0) or 0),
                )
                programs.append(p)

        self._set_cache(cache_key, programs)
        logger.info(f"[YWH] Found {len(programs)} programs")
        return programs

    def get_program(self, slug: str) -> YWHProgram:
        """Get detailed program info."""
        cache_key = f"program_{slug}"
        cached = self._cached(cache_key)
        if cached:
            return cached

        data = self._request("GET", f"/programs/{slug}")
        p = YWHProgram(
            slug=data.get("slug", slug),
            title=data.get("title", ""),
            public=data.get("public", True),
            vdp=data.get("vdp", False),
            min_bounty=float(data.get("bounty_reward_min", 0) or 0),
            max_bounty=float(data.get("bounty_reward_max", 0) or 0),
        )

        self._set_cache(cache_key, p)
        return p

    def get_scope(self, slug: str) -> list[YWHAsset]:
        """Get program scope."""
        cache_key = f"scope_{slug}"
        cached = self._cached(cache_key)
        if cached:
            return cached

        data = self._request("GET", f"/programs/{slug}/scopes")
        assets = []

        items = data.get("items", data) if isinstance(data, dict) else data
        if isinstance(items, list):
            for item in items:
                a = YWHAsset(
                    scope=item.get("scope", ""),
                    asset_type=item.get("asset_type", "web-application"),
                    in_scope=item.get("scope_type", "in") == "in",
                    bounty_eligible=not item.get("out_of_scope", False),
                )
                assets.append(a)

        self._set_cache(cache_key, assets)
        logger.info(f"[YWH] Scope for {slug}: {len(assets)} assets")
        return assets

    # ─── Report Submission ───

    def submit_report(
        self,
        program_slug: str,
        title: str,
        severity: str,
        vulnerability_type: str,
        endpoint: str,
        description: str,
        proof_of_concept: str,
        cvss_score: float = 0.0,
    ) -> YWHReport:
        """Submit a vulnerability report."""
        payload = {
            "title": title,
            "severity": self._severity_value(severity),
            "vulnerability_type": vulnerability_type,
            "scope": endpoint,
            "description": description,
            "proof_of_concept": proof_of_concept,
        }
        if cvss_score:
            payload["cvss_score"] = cvss_score

        data = self._request("POST", f"/programs/{program_slug}/reports", data=payload)

        report = YWHReport(
            report_id=str(data.get("id", data.get("report_id", ""))),
            program_slug=program_slug,
            title=title,
            severity=severity,
            cvss_score=cvss_score,
            status=data.get("status", "new"),
            endpoint=endpoint,
            vulnerability_type=vulnerability_type,
            description=description,
            proof_of_concept=proof_of_concept,
            created_at=datetime.utcnow().isoformat(),
        )

        logger.info(f"[YWH] Report submitted: {report.report_id} — {title}")
        return report

    def get_reports(self, program_slug: Optional[str] = None) -> list[YWHReport]:
        """Get submitted reports."""
        path = f"/programs/{program_slug}/reports" if program_slug else "/user/reports"
        data = self._request("GET", path)
        reports = []

        items = data.get("items", data) if isinstance(data, dict) else data
        if isinstance(items, list):
            for item in items:
                r = YWHReport(
                    report_id=str(item.get("id", "")),
                    program_slug=program_slug or "",
                    title=item.get("title", ""),
                    severity=item.get("severity", {}).get("label", "") if isinstance(item.get("severity"), dict) else str(item.get("severity", "")),
                    status=item.get("status", {}).get("label", "") if isinstance(item.get("status"), dict) else str(item.get("status", "")),
                    cvss_score=float(item.get("cvss_score", 0) or 0),
                )
                reports.append(r)

        return reports

    def add_comment(self, report_id: str, comment: str,
                    private: bool = False) -> dict:
        """Add comment to a report."""
        payload = {
            "body": comment,
            "private": private,
        }
        return self._request("POST", f"/reports/{report_id}/comments", data=payload)

    def _severity_value(self, severity: str) -> dict:
        """Map severity to YWH format."""
        mapping = {
            "critical": {"id": 4, "label": "Critical"},
            "high": {"id": 3, "label": "High"},
            "medium": {"id": 2, "label": "Medium"},
            "low": {"id": 1, "label": "Low"},
        }
        return mapping.get(severity.lower(), {"id": 2, "label": "Medium"})
