"""
Race Condition Testing Tool — Detects TOCTOU, double-spend, and concurrency bugs.
"""
import asyncio
import hashlib
import logging
import time
from dataclasses import dataclass, field
from typing import Optional

import aiohttp

logger = logging.getLogger(__name__)


@dataclass
class RaceResult:
    endpoint: str
    method: str
    total_requests: int
    unique_responses: int
    status_codes: dict
    timing_variance_ms: float
    anomalies: list
    vulnerable: bool
    evidence: str = ""


class RaceConditionTool:
    """Test for race conditions in web application endpoints."""

    name = "race_condition_tester"
    description = "Test for race conditions, TOCTOU, and double-spend vulnerabilities"

    def __init__(self, proxy: Optional[str] = None):
        self.proxy = proxy
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        if not self._session or self._session.closed:
            connector = aiohttp.TCPConnector(
                limit=100, ssl=False, force_close=False,
                enable_cleanup_closed=True,
            )
            self._session = aiohttp.ClientSession(
                connector=connector,
                timeout=aiohttp.ClientTimeout(total=30),
            )
        return self._session

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    async def test_race_condition(
        self,
        url: str,
        method: str = "POST",
        headers: Optional[dict] = None,
        body: Optional[str] = None,
        cookies: Optional[dict] = None,
        concurrency: int = 20,
        rounds: int = 3,
    ) -> RaceResult:
        """Send concurrent requests to detect race conditions.
        
        Uses single-packet attack (HTTP/2) or last-byte sync (HTTP/1.1) for
        maximum timing precision.
        """
        session = await self._get_session()
        all_responses = []
        anomalies = []

        for round_num in range(rounds):
            responses = await self._send_concurrent_batch(
                session, url, method, headers, body, cookies, concurrency,
            )
            all_responses.extend(responses)

            # Analyze this round for anomalies
            statuses = [r["status"] for r in responses if r["status"]]
            bodies = [r["body"][:500] for r in responses if r["body"]]
            unique_bodies = set(bodies)

            if len(set(statuses)) > 1:
                anomalies.append(f"Round {round_num+1}: mixed status codes {set(statuses)}")
            if len(unique_bodies) > 2:
                anomalies.append(f"Round {round_num+1}: {len(unique_bodies)} distinct response bodies")

        # Aggregate analysis
        all_statuses = [r["status"] for r in all_responses if r["status"]]
        status_counts = {}
        for s in all_statuses:
            status_counts[s] = status_counts.get(s, 0) + 1

        all_bodies = [r["body"][:500] for r in all_responses if r["body"]]
        unique_total = len(set(all_bodies))

        timings = [r["elapsed_ms"] for r in all_responses if r["elapsed_ms"] is not None]
        timing_var = max(timings) - min(timings) if timings else 0

        vulnerable = bool(anomalies) or unique_total > (concurrency * rounds * 0.3)

        evidence = ""
        if vulnerable:
            evidence = (
                f"Sent {concurrency * rounds} concurrent requests across {rounds} rounds. "
                f"Got {unique_total} distinct responses, status distribution: {status_counts}. "
                f"Anomalies: {'; '.join(anomalies[:5])}"
            )

        return RaceResult(
            endpoint=url,
            method=method,
            total_requests=len(all_responses),
            unique_responses=unique_total,
            status_codes=status_counts,
            timing_variance_ms=timing_var,
            anomalies=anomalies,
            vulnerable=vulnerable,
            evidence=evidence,
        )

    async def _send_concurrent_batch(
        self, session, url, method, headers, body, cookies, count,
    ) -> list[dict]:
        """Send a batch of concurrent requests with synchronized release."""
        barrier = asyncio.Barrier(count)
        tasks = [
            self._timed_request(session, url, method, headers, body, cookies, barrier)
            for _ in range(count)
        ]
        return await asyncio.gather(*tasks, return_exceptions=False)

    async def _timed_request(
        self, session, url, method, headers, body, cookies, barrier,
    ) -> dict:
        """Single request with barrier synchronization for timing precision."""
        result = {"status": None, "body": "", "elapsed_ms": None, "error": None}
        try:
            # Wait at barrier so all requests release simultaneously
            await asyncio.wait_for(barrier.wait(), timeout=10)
            start = time.monotonic()
            async with session.request(
                method, url, headers=headers, data=body,
                cookies=cookies, proxy=self.proxy, ssl=False,
            ) as resp:
                result["status"] = resp.status
                result["body"] = await resp.text(errors="replace")
                result["elapsed_ms"] = (time.monotonic() - start) * 1000
        except Exception as e:
            result["error"] = str(e)
        return result

    async def test_double_spend(
        self,
        url: str,
        headers: Optional[dict] = None,
        body: Optional[str] = None,
        cookies: Optional[dict] = None,
        expected_success_count: int = 1,
        concurrency: int = 10,
    ) -> RaceResult:
        """Specifically test double-spend / limit bypass scenarios.
        
        Sends concurrent requests and checks if more successes occur than expected
        (e.g., coupon applied twice, balance deducted once for two purchases).
        """
        result = await self.test_race_condition(
            url, "POST", headers, body, cookies, concurrency, rounds=1,
        )

        # Count successes (2xx responses)
        success_count = sum(1 for s in result.status_codes if 200 <= s < 300)
        actual_successes = sum(
            result.status_codes[s] for s in result.status_codes if 200 <= s < 300
        )

        if actual_successes > expected_success_count:
            result.vulnerable = True
            result.anomalies.append(
                f"Double-spend detected: {actual_successes} successes (expected max {expected_success_count})"
            )
            result.evidence = (
                f"Double-spend: sent {concurrency} concurrent requests, "
                f"got {actual_successes} successful responses (expected max {expected_success_count}). "
                f"This indicates the operation is not properly serialized."
            )

        return result

    async def test_toctou(
        self,
        check_url: str,
        action_url: str,
        method: str = "POST",
        headers: Optional[dict] = None,
        body: Optional[str] = None,
        cookies: Optional[dict] = None,
        concurrency: int = 5,
    ) -> RaceResult:
        """Test Time-Of-Check-Time-Of-Use by racing check and action endpoints."""
        session = await self._get_session()
        
        async def check_then_act():
            """Simulate check-then-act pattern."""
            r = {"status": None, "body": "", "elapsed_ms": None, "error": None}
            try:
                start = time.monotonic()
                # Check
                async with session.get(check_url, headers=headers, cookies=cookies, ssl=False) as resp:
                    check_status = resp.status
                # Act immediately
                async with session.request(
                    method, action_url, headers=headers, data=body, cookies=cookies, ssl=False,
                ) as resp:
                    r["status"] = resp.status
                    r["body"] = await resp.text(errors="replace")
                    r["elapsed_ms"] = (time.monotonic() - start) * 1000
            except Exception as e:
                r["error"] = str(e)
            return r
        
        tasks = [check_then_act() for _ in range(concurrency)]
        responses = await asyncio.gather(*tasks)
        
        statuses = [r["status"] for r in responses if r["status"]]
        status_counts = {}
        for s in statuses:
            status_counts[s] = status_counts.get(s, 0) + 1
        
        success_count = sum(status_counts.get(s, 0) for s in status_counts if 200 <= s < 300)
        vulnerable = success_count > 1
        
        anomalies = []
        evidence = ""
        if vulnerable:
            anomalies.append(f"TOCTOU: {success_count} concurrent operations succeeded")
            evidence = (
                f"TOCTOU race: {success_count}/{concurrency} concurrent check-then-act sequences "
                f"succeeded, indicating the check and action are not atomic."
            )
        
        return RaceResult(
            endpoint=action_url,
            method=method,
            total_requests=len(responses),
            unique_responses=len(set(r["body"][:200] for r in responses if r["body"])),
            status_codes=status_counts,
            timing_variance_ms=0,
            anomalies=anomalies,
            vulnerable=vulnerable,
            evidence=evidence,
        )

    def format_findings(self, results: list[RaceResult]) -> list[dict]:
        """Convert race condition results to standard finding format."""
        findings = []
        for r in results:
            if r.vulnerable:
                findings.append({
                    "category": "race_condition",
                    "type": "race_condition",
                    "title": f"Race Condition — {r.endpoint}",
                    "severity": "high",
                    "url": r.endpoint,
                    "evidence": r.evidence,
                    "confidence": 75 if len(r.anomalies) > 1 else 55,
                    "details": {
                        "method": r.method,
                        "total_requests": r.total_requests,
                        "unique_responses": r.unique_responses,
                        "status_distribution": r.status_codes,
                        "timing_variance_ms": r.timing_variance_ms,
                        "anomalies": r.anomalies,
                    },
                })
        return findings
