"""
Business Logic Testing Tool — Price manipulation, workflow bypass, parameter tampering.
"""
import copy
import json
import logging
import re
from dataclasses import dataclass
from typing import Any, Optional

import aiohttp

logger = logging.getLogger(__name__)


@dataclass
class BusinessLogicResult:
    url: str
    technique: str
    vulnerable: bool
    original_value: Any = None
    tampered_value: Any = None
    evidence: str = ""
    severity: str = "high"
    confidence: int = 0


class BusinessLogicTool:
    """Test for business logic vulnerabilities in web applications."""

    name = "business_logic_tester"
    description = "Test for price manipulation, workflow bypass, IDOR, and parameter tampering"

    def __init__(self, proxy: Optional[str] = None):
        self.proxy = proxy
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if not self._session or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=20),
                connector=aiohttp.TCPConnector(ssl=False),
            )
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    async def _request(
        self, method: str, url: str, headers: Optional[dict] = None,
        data: Any = None, json_data: Any = None, cookies: Optional[dict] = None,
    ) -> tuple[int, dict, str]:
        session = await self._get_session()
        try:
            kwargs = {"headers": headers, "cookies": cookies, "proxy": self.proxy, "ssl": False}
            if json_data is not None:
                kwargs["json"] = json_data
            elif data is not None:
                kwargs["data"] = data
            async with session.request(method, url, **kwargs) as resp:
                body = await resp.text(errors="replace")
                return resp.status, dict(resp.headers), body
        except Exception as e:
            logger.debug(f"Request error: {e}")
            return 0, {}, ""

    async def test_price_manipulation(
        self,
        url: str,
        method: str = "POST",
        original_body: dict = None,
        price_field: str = "price",
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
    ) -> list[BusinessLogicResult]:
        """Test price/amount manipulation by tampering numeric fields."""
        results = []
        if not original_body:
            return results

        original_price = original_body.get(price_field)
        if original_price is None:
            # Auto-detect numeric fields
            for key, val in original_body.items():
                if isinstance(val, (int, float)) and val > 0:
                    price_field = key
                    original_price = val
                    break
        if original_price is None:
            return results

        # Tampering strategies
        tamper_values = [
            (0, "zero_price"),
            (-1, "negative_price"),
            (0.01, "penny_price"),
            (original_price / 100, "divided_price"),
            (original_price * -1, "negative_original"),
            (99999999, "overflow_price"),
            ("0", "string_zero"),
            (None, "null_price"),
        ]

        for tamper_val, technique in tamper_values:
            tampered = copy.deepcopy(original_body)
            if tamper_val is None:
                tampered.pop(price_field, None)
            else:
                tampered[price_field] = tamper_val

            status, _, body = await self._request(
                method, url, headers=headers, json_data=tampered, cookies=cookies,
            )

            if status and status < 400:
                # Check if the tampered price was accepted
                success_indicators = [
                    "success", "confirmed", "order", "placed", "thank",
                    "receipt", "complete", "approved", "processed",
                ]
                if any(ind in body.lower() for ind in success_indicators):
                    results.append(BusinessLogicResult(
                        url=url,
                        technique=technique,
                        vulnerable=True,
                        original_value=original_price,
                        tampered_value=tamper_val,
                        evidence=(
                            f"Price manipulation via {technique}: changed '{price_field}' from "
                            f"{original_price} to {tamper_val}, server returned HTTP {status} "
                            f"with success indicators in response."
                        ),
                        severity="critical",
                        confidence=75,
                    ))

        return results

    async def test_idor(
        self,
        url_template: str,
        id_param: str = "id",
        current_id: Any = None,
        test_ids: Optional[list] = None,
        method: str = "GET",
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
    ) -> list[BusinessLogicResult]:
        """Test Insecure Direct Object Reference by accessing other users' resources."""
        results = []

        if test_ids is None:
            if isinstance(current_id, int):
                test_ids = [current_id - 1, current_id + 1, current_id - 10, 1, 0, 999999]
            else:
                test_ids = ["1", "0", "admin", "test"]

        # First, get baseline (own resource)
        if current_id is not None:
            own_url = url_template.replace(f"{{{id_param}}}", str(current_id))
            own_status, _, own_body = await self._request(method, own_url, headers=headers, cookies=cookies)
        else:
            own_status, own_body = 200, ""

        for test_id in test_ids:
            if test_id == current_id:
                continue

            test_url = url_template.replace(f"{{{id_param}}}", str(test_id))
            status, _, body = await self._request(method, test_url, headers=headers, cookies=cookies)

            if status and 200 <= status < 300 and len(body) > 50:
                # Check if we got different content (another user's data)
                if body != own_body and "error" not in body.lower()[:200]:
                    results.append(BusinessLogicResult(
                        url=test_url,
                        technique="idor",
                        vulnerable=True,
                        original_value=current_id,
                        tampered_value=test_id,
                        evidence=(
                            f"IDOR: accessed resource with id={test_id} (own id={current_id}). "
                            f"Server returned HTTP {status} with {len(body)} bytes of content "
                            f"that differs from own resource."
                        ),
                        severity="high",
                        confidence=70,
                    ))

        return results

    async def test_parameter_tampering(
        self,
        url: str,
        method: str = "POST",
        original_body: dict = None,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
    ) -> list[BusinessLogicResult]:
        """Test parameter tampering by adding/removing/modifying fields."""
        results = []
        if not original_body:
            return results

        # Strategy 1: Add hidden fields that might grant privileges
        privilege_fields = {
            "role": "admin",
            "is_admin": True,
            "admin": True,
            "isAdmin": True,
            "user_role": "administrator",
            "access_level": 999,
            "discount": 100,
            "verified": True,
            "approved": True,
        }

        for field, value in privilege_fields.items():
            if field in original_body:
                continue
            tampered = copy.deepcopy(original_body)
            tampered[field] = value

            status, _, body = await self._request(
                method, url, headers=headers, json_data=tampered, cookies=cookies,
            )

            if status and status < 400:
                # Look for privilege-related changes in response
                priv_indicators = ["admin", "administrator", "elevated", "granted", "approved"]
                if any(ind in body.lower() for ind in priv_indicators):
                    results.append(BusinessLogicResult(
                        url=url,
                        technique="parameter_injection",
                        vulnerable=True,
                        original_value=None,
                        tampered_value={field: value},
                        evidence=(
                            f"Parameter injection: added '{field}={value}' to request body. "
                            f"Server accepted (HTTP {status}) and response contains privilege indicators."
                        ),
                        severity="critical",
                        confidence=65,
                    ))

        # Strategy 2: Remove validation/security fields
        security_fields = ["csrf", "token", "_token", "captcha", "signature", "hmac", "hash"]
        for field in security_fields:
            if field not in original_body:
                continue
            tampered = copy.deepcopy(original_body)
            del tampered[field]

            status, _, body = await self._request(
                method, url, headers=headers, json_data=tampered, cookies=cookies,
            )

            if status and status < 400:
                results.append(BusinessLogicResult(
                    url=url,
                    technique="security_field_bypass",
                    vulnerable=True,
                    original_value={field: original_body[field]},
                    tampered_value="field removed",
                    evidence=(
                        f"Security field bypass: removed '{field}' from request. "
                        f"Server still accepted the request (HTTP {status})."
                    ),
                    severity="high",
                    confidence=70,
                ))

        return results

    async def test_workflow_bypass(
        self,
        steps: list[dict],
        skip_indices: Optional[list[int]] = None,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
    ) -> list[BusinessLogicResult]:
        """Test workflow bypass by skipping intermediate steps.
        
        Each step is a dict with: url, method, body (optional), expected_status.
        """
        results = []
        if not steps or len(steps) < 2:
            return results

        if skip_indices is None:
            # Try skipping each intermediate step
            skip_indices = list(range(1, len(steps) - 1))

        for skip_idx in skip_indices:
            if skip_idx >= len(steps):
                continue

            # Execute all steps except the skipped one
            session_cookies = dict(cookies) if cookies else {}
            all_succeeded = True

            for i, step in enumerate(steps):
                if i == skip_idx:
                    continue

                status, resp_headers, body = await self._request(
                    step.get("method", "GET"),
                    step["url"],
                    headers=headers,
                    json_data=step.get("body"),
                    cookies=session_cookies,
                )

                expected = step.get("expected_status", 200)
                if status != expected and status >= 400:
                    all_succeeded = False
                    break

                # Capture any set-cookie for subsequent requests
                for cookie_header in resp_headers.get("Set-Cookie", "").split(","):
                    if "=" in cookie_header:
                        name, _, val = cookie_header.split(";")[0].strip().partition("=")
                        session_cookies[name] = val

            if all_succeeded:
                results.append(BusinessLogicResult(
                    url=steps[-1]["url"],
                    technique="workflow_bypass",
                    vulnerable=True,
                    original_value=f"step {skip_idx}: {steps[skip_idx]['url']}",
                    tampered_value="step skipped",
                    evidence=(
                        f"Workflow bypass: skipped step {skip_idx} ({steps[skip_idx]['url']}) "
                        f"and the final step still succeeded. The workflow does not enforce "
                        f"sequential step completion."
                    ),
                    severity="high",
                    confidence=80,
                ))

        return results

    async def test_quantity_manipulation(
        self,
        url: str,
        method: str = "POST",
        original_body: dict = None,
        quantity_field: str = "quantity",
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
    ) -> list[BusinessLogicResult]:
        """Test quantity/count manipulation (negative quantities, overflow, etc.)."""
        results = []
        if not original_body:
            return results

        original_qty = original_body.get(quantity_field)
        if original_qty is None:
            return results

        tamper_values = [
            (-1, "negative_quantity"),
            (0, "zero_quantity"),
            (999999999, "overflow_quantity"),
            (0.5, "fractional_quantity"),
            (-999999, "large_negative"),
        ]

        for tamper_val, technique in tamper_values:
            tampered = copy.deepcopy(original_body)
            tampered[quantity_field] = tamper_val

            status, _, body = await self._request(
                method, url, headers=headers, json_data=tampered, cookies=cookies,
            )

            if status and status < 400:
                results.append(BusinessLogicResult(
                    url=url,
                    technique=technique,
                    vulnerable=True,
                    original_value=original_qty,
                    tampered_value=tamper_val,
                    evidence=(
                        f"Quantity manipulation: changed '{quantity_field}' from {original_qty} "
                        f"to {tamper_val}. Server accepted (HTTP {status})."
                    ),
                    severity="high" if tamper_val < 0 else "medium",
                    confidence=65,
                ))

        return results

    def format_findings(self, results: list[BusinessLogicResult]) -> list[dict]:
        findings = []
        for r in results:
            if r.vulnerable:
                findings.append({
                    "category": "business_logic",
                    "type": r.technique,
                    "title": f"Business Logic — {r.technique.replace('_', ' ').title()}",
                    "severity": r.severity,
                    "url": r.url,
                    "evidence": r.evidence,
                    "confidence": r.confidence,
                    "details": {
                        "original_value": str(r.original_value),
                        "tampered_value": str(r.tampered_value),
                    },
                })
        return findings
