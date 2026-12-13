"""
Race Conditions & Business Logic Scanner - Burp Suite Pro level.

Covers:
- TOCTOU (Time-of-Check-Time-of-Use) vulnerabilities
- Limit overrun / race condition on counters
- Coupon/referral code reuse
- Concurrent request racing
- Payment processing races
- Account registration races
- Password reset races
- File upload races
- Business logic workflow bypasses
- Price manipulation
- Inventory races
"""
import asyncio
import logging
import random
import time
from dataclasses import dataclass
from typing import Optional, Callable, Awaitable

logger = logging.getLogger(__name__)


@dataclass
class RaceConditionFinding:
    category: str
    severity: str
    url: str
    param: str
    evidence: str
    technique: str
    confidence: float = 0.7
    verified: bool = False
    payload: str = ""

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "url": self.url,
            "param": self.param,
            "evidence": self.evidence[:1500],
            "technique": self.technique,
            "confidence": self.confidence,
            "verified": self.verified,
            "payload": self.payload[:2000],
        }


class RaceConditionScanner:
    """Comprehensive race condition and business logic scanner."""

    def __init__(self, client, timeout: float = 30.0, concurrency: int = 10):
        self.client = client
        self.timeout = timeout
        self.concurrency = concurrency
        self.findings: list[RaceConditionFinding] = []

    async def _send_concurrent(self, requests: list, num_concurrent: int = None) -> list:
        """Send multiple requests concurrently."""
        if num_concurrent is None:
            num_concurrent = self.concurrency

        semaphore = asyncio.Semaphore(num_concurrent)

        async def send_with_semaphore(req):
            async with semaphore:
                try:
                    return await self.client.send(**req)
                except Exception as e:
                    return {"error": str(e), "status": 0}

        tasks = [send_with_semaphore(req) for req in requests]
        return await asyncio.gather(*tasks)

    async def scan_limit_overrun(self, url: str, param: str, value: str,
                                  num_requests: int = 20) -> list[RaceConditionFinding]:
        """Scan for limit overrun (e.g., coupon use limit, API rate limit)."""
        findings = []

        # Build concurrent requests
        requests = []
        for i in range(num_requests):
            requests.append({
                "method": "POST",
                "url": url,
                "data": {param: value},
                "headers": {"Content-Type": "application/x-www-form-urlencoded"}
            })

        responses = await self._send_concurrent(requests)

        # Count successful responses
        success_count = sum(1 for r in responses if isinstance(r, dict) and r.get("status") == 200)
        error_count = sum(1 for r in responses if isinstance(r, dict) and r.get("status") in [400, 401, 403, 429])

        if success_count > 1:
            findings.append(RaceConditionFinding(
                category="race_condition",
                severity="high",
                url=url,
                param=param,
                evidence=f"Limit overrun: {success_count}/{num_requests} concurrent requests succeeded for {param}={value}",
                technique="limit_overrun",
                confidence=0.85,
                verified=True,
                payload=value
            ))
        elif success_count == 1 and error_count > 0:
            # Check if errors are rate limiting vs validation
            findings.append(RaceConditionFinding(
                category="race_condition",
                severity="medium",
                url=url,
                param=param,
                evidence=f"Possible limit overrun: 1/{num_requests} succeeded, {error_count} errors - may indicate race window",
                technique="limit_overrun_possible",
                confidence=0.6,
                verified=False,
                payload=value
            ))

        return findings

    async def scan_coupon_reuse(self, url: str, coupon_code: str,
                                 num_requests: int = 10) -> list[RaceConditionFinding]:
        """Scan for coupon/referral code reuse race condition."""
        findings = []

        requests = []
        for i in range(num_requests):
            requests.append({
                "method": "POST",
                "url": url,
                "data": {"coupon_code": coupon_code, "apply": "true"},
                "headers": {"Content-Type": "application/x-www-form-urlencoded"}
            })

        responses = await self._send_concurrent(requests)

        success_count = sum(1 for r in responses if isinstance(r, dict) and r.get("status") == 200)

        # Check responses for success indicators
        applied_count = 0
        for r in responses:
            if isinstance(r, dict) and r.get("status") == 200:
                text = r.get("text", "").lower()
                if any(word in text for word in ["applied", "success", "discount", "valid", "accepted"]):
                    applied_count += 1

        if applied_count > 1:
            findings.append(RaceConditionFinding(
                category="race_condition",
                severity="critical",
                url=url,
                param="coupon_code",
                evidence=f"Coupon reuse race: {applied_count}/{num_requests} concurrent applications succeeded for code {coupon_code}",
                technique="coupon_reuse",
                confidence=0.9,
                verified=True,
                payload=coupon_code
            ))
        elif applied_count == 1:
            findings.append(RaceConditionFinding(
                category="race_condition",
                severity="medium",
                url=url,
                param="coupon_code",
                evidence=f"Possible coupon reuse: 1/{num_requests} applied - test with more concurrency",
                technique="coupon_reuse_possible",
                confidence=0.6,
                verified=False,
                payload=coupon_code
            ))

        return findings

    async def scan_account_registration_race(self, url: str, username: str, email: str,
                                              num_requests: int = 10) -> list[RaceConditionFinding]:
        """Scan for account registration race condition (duplicate accounts)."""
        findings = []

        requests = []
        for i in range(num_requests):
            requests.append({
                "method": "POST",
                "url": url,
                "data": {"username": username, "email": email, "password": "TestPass123!"},
                "headers": {"Content-Type": "application/x-www-form-urlencoded"}
            })

        responses = await self._send_concurrent(requests)

        success_count = sum(1 for r in responses if isinstance(r, dict) and r.get("status") in [200, 201])

        if success_count > 1:
            findings.append(RaceConditionFinding(
                category="race_condition",
                severity="critical",
                url=url,
                param="username/email",
                evidence=f"Account registration race: {success_count}/{num_requests} concurrent registrations succeeded for {username}/{email}",
                technique="account_registration_race",
                confidence=0.9,
                verified=True,
                payload=f"{username}:{email}"
            ))

        return findings

    async def scan_password_reset_race(self, url: str, email: str,
                                        num_requests: int = 10) -> list[RaceConditionFinding]:
        """Scan for password reset race condition (multiple valid tokens)."""
        findings = []

        requests = []
        for i in range(num_requests):
            requests.append({
                "method": "POST",
                "url": url,
                "data": {"email": email},
                "headers": {"Content-Type": "application/x-www-form-urlencoded"}
            })

        responses = await self._send_concurrent(requests)

        success_count = sum(1 for r in responses if isinstance(r, dict) and r.get("status") == 200)

        # Check for multiple tokens generated
        tokens = set()
        for r in responses:
            if isinstance(r, dict) and r.get("status") == 200:
                text = r.get("text", "")
                # Look for token patterns
                import re
                token_matches = re.findall(r'[a-zA-Z0-9]{20,}', text)
                tokens.update(token_matches)

        if success_count > 1 or len(tokens) > 1:
            findings.append(RaceConditionFinding(
                category="race_condition",
                severity="high",
                url=url,
                param="email",
                evidence=f"Password reset race: {success_count}/{num_requests} requests succeeded, {len(tokens)} unique tokens generated for {email}",
                technique="password_reset_race",
                confidence=0.85,
                verified=True,
                payload=email
            ))

        return findings

    async def scan_payment_race(self, url: str, payment_data: dict,
                                 num_requests: int = 5) -> list[RaceConditionFinding]:
        """Scan for payment processing race condition (double charging)."""
        findings = []

        requests = []
        for i in range(num_requests):
            requests.append({
                "method": "POST",
                "url": url,
                "json": payment_data,
                "headers": {"Content-Type": "application/json"}
            })

        responses = await self._send_concurrent(requests, num_concurrent=5)

        success_count = sum(1 for r in responses if isinstance(r, dict) and r.get("status") in [200, 201])

        # Check for multiple successful charges
        charge_ids = set()
        for r in responses:
            if isinstance(r, dict) and r.get("status") in [200, 201]:
                text = r.get("text", "")
                import re
                charge_matches = re.findall(r'(charge|transaction|payment)[_\-]?id["\s:=]+([a-zA-Z0-9]+)', text, re.I)
                for match in charge_matches:
                    charge_ids.add(match[1])

        if success_count > 1 or len(charge_ids) > 1:
            findings.append(RaceConditionFinding(
                category="race_condition",
                severity="critical",
                url=url,
                param="payment",
                evidence=f"Payment race: {success_count}/{num_requests} charges succeeded, {len(charge_ids)} unique charge IDs",
                technique="payment_race",
                confidence=0.9,
                verified=True,
                payload=str(payment_data)
            ))

        return findings

    async def scan_file_upload_race(self, url: str, file_content: bytes, filename: str,
                                     num_requests: int = 10) -> list[RaceConditionFinding]:
        """Scan for file upload race condition (overwrite, bypass validation)."""
        findings = []

        requests = []
        for i in range(num_requests):
            requests.append({
                "method": "POST",
                "url": url,
                "files": {"file": (filename, file_content, "application/octet-stream")},
            })

        responses = await self._send_concurrent(requests)

        success_count = sum(1 for r in responses if isinstance(r, dict) and r.get("status") in [200, 201])

        if success_count > 1:
            findings.append(RaceConditionFinding(
                category="race_condition",
                severity="high",
                url=url,
                param="file",
                evidence=f"File upload race: {success_count}/{num_requests} concurrent uploads succeeded for {filename}",
                technique="file_upload_race",
                confidence=0.8,
                verified=True,
                payload=filename
            ))

        return findings

    async def scan_inventory_race(self, url: str, product_id: str, quantity: int = 1,
                                   num_requests: int = 20) -> list[RaceConditionFinding]:
        """Scan for inventory race condition (overselling)."""
        findings = []

        requests = []
        for i in range(num_requests):
            requests.append({
                "method": "POST",
                "url": url,
                "data": {"product_id": product_id, "quantity": quantity, "buy_now": "true"},
                "headers": {"Content-Type": "application/x-www-form-urlencoded"}
            })

        responses = await self._send_concurrent(requests)

        success_count = sum(1 for r in responses if isinstance(r, dict) and r.get("status") == 200)

        # Check for successful purchases
        purchased = 0
        for r in responses:
            if isinstance(r, dict) and r.get("status") == 200:
                text = r.get("text", "").lower()
                if any(word in text for word in ["success", "confirmed", "order", "purchased", "thank you"]):
                    purchased += 1

        if purchased > 1:
            findings.append(RaceConditionFinding(
                category="race_condition",
                severity="critical",
                url=url,
                param="product_id",
                evidence=f"Inventory race: {purchased}/{num_requests} concurrent purchases succeeded for product {product_id} (overselling)",
                technique="inventory_race",
                confidence=0.9,
                verified=True,
                payload=product_id
            ))

        return findings

    async def scan_price_manipulation(self, url: str, product_id: str, original_price: float,
                                       test_prices: list = None) -> list[RaceConditionFinding]:
        """Scan for price manipulation via race condition or parameter tampering."""
        findings = []

        if test_prices is None:
            test_prices = [0, 0.01, 1, original_price * 0.1, original_price * 0.5, -1, -100]

        for price in test_prices:
            try:
                resp = await self.client.send(
                    method="POST",
                    url=url,
                    data={"product_id": product_id, "price": price, "quantity": 1},
                    headers={"Content-Type": "application/x-www-form-urlencoded"}
                )
                if resp and resp.status == 200:
                    text = resp.text.lower()
                    if any(word in text for word in ["success", "confirmed", "order", "purchased"]):
                        findings.append(RaceConditionFinding(
                            category="business_logic",
                            severity="critical",
                            url=url,
                            param="price",
                            evidence=f"Price manipulation: accepted price {price} (original: {original_price}) for product {product_id}",
                            technique="price_manipulation",
                            confidence=0.9,
                            verified=True,
                            payload=str(price)
                        ))
            except Exception:
                pass

        return findings

    async def scan_workflow_bypass(self, url: str, steps: list[dict],
                                    skip_step: int = None) -> list[RaceConditionFinding]:
        """Scan for business logic workflow bypass."""
        findings = []

        if skip_step is not None and 0 <= skip_step < len(steps):
            # Try to skip a step
            for i, step in enumerate(steps):
                if i == skip_step:
                    continue
                try:
                    resp = await self.client.send(**step)
                    if resp and resp.status == 200:
                        findings.append(RaceConditionFinding(
                            category="business_logic",
                            severity="high",
                            url=url,
                            param=f"step_{i}",
                            evidence=f"Workflow bypass: step {skip_step} skipped, step {i} executed directly",
                            technique="workflow_bypass",
                            confidence=0.8,
                            verified=True,
                            payload=f"skip_step={skip_step}"
                        ))
                except Exception:
                    pass

        # Try to execute steps out of order
        for i in range(len(steps) - 1, -1, -1):
            try:
                resp = await self.client.send(**steps[i])
                if resp and resp.status == 200:
                    findings.append(RaceConditionFinding(
                        category="business_logic",
                        severity="medium",
                        url=url,
                        param=f"step_{i}",
                        evidence=f"Out-of-order execution: step {i} executed before previous steps",
                        technique="out_of_order_execution",
                        confidence=0.7,
                        verified=True,
                        payload=f"step={i}"
                    ))
            except Exception:
                pass

        return findings

    async def scan_concurrent_modification(self, url: str, read_url: str, write_data: dict,
                                            num_readers: int = 5, num_writers: int = 5) -> list[RaceConditionFinding]:
        """Scan for concurrent modification race (lost updates)."""
        findings = []

        # First read the current state
        read_resp = await self.client.send(method="GET", url=read_url)
        if not read_resp or read_resp.status != 200:
            return findings

        original_content = read_resp.text

        # Concurrent reads and writes
        read_requests = [{"method": "GET", "url": read_url} for _ in range(num_readers)]
        write_requests = [{"method": "POST", "url": url, "json": write_data,
                          "headers": {"Content-Type": "application/json"}} for _ in range(num_writers)]

        all_requests = read_requests + write_requests
        responses = await self._send_concurrent(all_requests)

        # Check final state
        final_read = await self.client.send(method="GET", url=read_url)
        if final_read and final_read.status == 200:
            if final_read.text != original_content:
                # Check if writes were lost
                write_success = sum(1 for r in responses[num_readers:] if isinstance(r, dict) and r.get("status") in [200, 201])
                if write_success > 1:
                    findings.append(RaceConditionFinding(
                        category="race_condition",
                        severity="high",
                        url=url,
                        param="concurrent_modification",
                        evidence=f"Concurrent modification: {write_success} writes succeeded but final state may have lost updates",
                        technique="concurrent_modification",
                        confidence=0.75,
                        verified=True,
                        payload=str(write_data)
                    ))

        return findings

    async def scan_target(self, url: str, test_config: dict = None) -> list[RaceConditionFinding]:
        """Scan a target for race conditions and business logic flaws."""
        all_findings = []

        if not test_config:
            test_config = {}

        logger.info(f"[race_conditions] Scanning {url}")

        # Test various race conditions based on config
        if "coupon_url" in test_config and "coupon_code" in test_config:
            all_findings.extend(await self.scan_coupon_reuse(
                test_config["coupon_url"], test_config["coupon_code"]))

        if "registration_url" in test_config:
            all_findings.extend(await self.scan_account_registration_race(
                test_config["registration_url"],
                test_config.get("username", f"testuser{random.randint(1000,9999)}"),
                test_config.get("email", f"test{random.randint(1000,9999)}@example.com")
            ))

        if "password_reset_url" in test_config and "email" in test_config:
            all_findings.extend(await self.scan_password_reset_race(
                test_config["password_reset_url"], test_config["email"]))

        if "payment_url" in test_config and "payment_data" in test_config:
            all_findings.extend(await self.scan_payment_race(
                test_config["payment_url"], test_config["payment_data"]))

        if "inventory_url" in test_config and "product_id" in test_config:
            all_findings.extend(await self.scan_inventory_race(
                test_config["inventory_url"], test_config["product_id"]))

        if "price_url" in test_config and "product_id" in test_config and "original_price" in test_config:
            all_findings.extend(await self.scan_price_manipulation(
                test_config["price_url"], test_config["product_id"], test_config["original_price"]))

        if "workflow_url" in test_config and "workflow_steps" in test_config:
            all_findings.extend(await self.scan_workflow_bypass(
                test_config["workflow_url"], test_config["workflow_steps"]))

        self.findings.extend(all_findings)
        return all_findings


async def scan_race_conditions(client, targets: list[dict]) -> list[RaceConditionFinding]:
    """Main entry point for race condition scanning.
    
    Args:
        client: HTTP client
        targets: List of test configuration dicts
    """
    scanner = RaceConditionScanner(client)
    all_findings = []
    for target in targets:
        findings = await scanner.scan_target(target.get("url", ""), target)
        all_findings.extend(findings)
    return all_findings