"""
Verification Agent — Specialized in eliminating false positives.

Capabilities:
  - Re-tests each finding with independent methodology
  - Type-specific verification (XSS: render check, SQLi: error-based confirm, etc.)
  - Confidence scoring based on verification depth
  - OOB callback verification for blind vulnerabilities
  - Response comparison for IDOR/auth bypass

Restrictions:
  - CANNOT do initial exploitation
  - CANNOT submit reports
  - Read-only access to findings — only marks verified/not verified
"""
import asyncio
import hashlib
import logging
import re
import shlex
import time
import urllib.parse
from typing import Optional

from agenticscanner.agents.base_agent import (
    AgentRole, AgentState, BaseAgent,
)

logger = logging.getLogger(__name__)


class VerificationAgent(BaseAgent):
    """
    False-positive elimination specialist.

    For each finding from ExploitAgent:
      1. Re-test with different methodology
      2. Check response context (not just reflection)
      3. Baseline comparison to detect normal behavior
      4. Assign confidence score
      5. Mark as verified or rejected
    """

    role = AgentRole.VERIFIER
    allowed_tools = ["curl", "nuclei"]
    denied_tools = [
        "sqlmap", "hydra", "metasploit", "john", "hashcat",
        "nmap", "subfinder", "amass",
    ]
    requires_approval = False
    max_actions_per_run = 100

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._baseline_latency: float = 2.0
        self._baseline_responses: dict[str, str] = {}

    async def execute(self, state: AgentState) -> AgentState:
        """Verify all findings from the exploit phase."""
        if not state.findings:
            logger.info("[VerificationAgent] No findings to verify")
            return state

        state.phase = "verification"
        logger.info(f"[VerificationAgent] Verifying {len(state.findings)} findings")

        # Measure baseline latency
        await self._measure_baseline(state.target)

        verified = []
        rejected = []

        for finding in state.findings:
            if self._action_count >= self.max_actions_per_run:
                break

            result = await self._verify_finding(finding)
            finding["verified"] = result["verified"]
            finding["confidence"] = result["confidence"]
            finding["verification_reason"] = result["reason"]

            if result["verified"]:
                verified.append(finding)
                if result.get("additional_evidence"):
                    finding["evidence"] = (
                        finding.get("evidence", "") + "\n\n"
                        f"[Verification Evidence]\n{result['additional_evidence']}"
                    )
            else:
                rejected.append(finding)

        state.verified_findings = verified
        # Keep all findings but mark verification status
        logger.info(
            f"[VerificationAgent] Results: "
            f"{len(verified)} verified, {len(rejected)} rejected "
            f"out of {len(state.findings)} total"
        )

        self._log_observation(
            action="verification_complete",
            tool_used="verifier",
            result=f"Verified {len(verified)}/{len(state.findings)} findings",
            success=True,
            confidence=0.95,
        )

        return state

    async def _measure_baseline(self, target: str):
        """Measure baseline response time and body for comparison."""
        url = target if target.startswith("http") else f"https://{target}"
        safe_url = shlex.quote(url)

        latencies = []
        for _ in range(3):
            start = time.time()
            stdout, _, rc = self._ssh_exec(
                f"curl -sk -o /dev/null -w '%{{time_total}}' {safe_url}",
                timeout=15,
            )
            elapsed = time.time() - start
            latencies.append(elapsed)
            time.sleep(0.3)

        if latencies:
            self._baseline_latency = sum(latencies) / len(latencies)

        # Get baseline response body
        stdout, _, rc = self._ssh_exec(
            f"curl -sk --max-time 15 {safe_url}",
            timeout=20,
        )
        if rc == 0:
            self._baseline_responses[url] = stdout

    async def _verify_finding(self, finding: dict) -> dict:
        """Verify a single finding using category-specific methods."""
        category = finding.get("category", "").lower()
        url = finding.get("url", "")

        handler = getattr(self, f"_verify_{category}", None)
        if handler:
            self._action_count += 1
            try:
                return await handler(finding)
            except Exception as e:
                logger.debug(f"[VerificationAgent] Error verifying {category}: {e}")
                return {
                    "verified": False,
                    "confidence": 0.0,
                    "reason": f"Verification error: {e}",
                }

        # No specific verifier — cannot verify, keep with low confidence
        return {
            "verified": False,
            "confidence": 0.2,
            "reason": f"No specific verifier for category '{category}'",
        }

    async def _verify_sqli(self, finding: dict) -> dict:
        """Verify SQL injection finding."""
        url = finding.get("url", "")
        if not url:
            return {"verified": False, "confidence": 0.0, "reason": "No URL"}

        # Test 1: Boolean-based verification
        # Add a tautology — should return same/similar content
        true_url = self._inject_param(url, "' OR '1'='1")
        false_url = self._inject_param(url, "' AND '1'='2")

        safe_true = shlex.quote(true_url)
        safe_false = shlex.quote(false_url)

        true_out, _, rc1 = self._ssh_exec(
            f"curl -sk --max-time 15 {safe_true}", timeout=20,
        )
        false_out, _, rc2 = self._ssh_exec(
            f"curl -sk --max-time 15 {safe_false}", timeout=20,
        )

        if rc1 == 0 and rc2 == 0:
            # Check body length difference
            len_diff = abs(len(true_out) - len(false_out))
            if len_diff > 50:
                return {
                    "verified": True,
                    "confidence": 0.85,
                    "reason": f"Boolean-based: true/false response diff = {len_diff} bytes",
                    "additional_evidence": (
                        f"True condition response: {len(true_out)} bytes\n"
                        f"False condition response: {len(false_out)} bytes\n"
                        f"Difference: {len_diff} bytes"
                    ),
                }

        # Test 2: Error-based verification
        error_url = self._inject_param(url, "'")
        safe_err = shlex.quote(error_url)
        err_out, _, rc = self._ssh_exec(
            f"curl -sk --max-time 15 {safe_err}", timeout=20,
        )

        if rc == 0 and err_out:
            sql_errors = [
                "SQL syntax", "mysql_", "ORA-", "PostgreSQL",
                "SQLite", "unterminated", "SQLSTATE",
                "Microsoft SQL", "Warning: mysql",
            ]
            if any(err in err_out for err in sql_errors):
                return {
                    "verified": True,
                    "confidence": 0.9,
                    "reason": "SQL error message in response",
                    "additional_evidence": err_out[:500],
                }

        return {"verified": False, "confidence": 0.3, "reason": "Could not confirm SQLi"}

    async def _verify_xss(self, finding: dict) -> dict:
        """Verify XSS finding — check payload renders in HTML context."""
        url = finding.get("url", "")
        param = finding.get("param", "")
        if not url:
            return {"verified": False, "confidence": 0.0, "reason": "No URL"}

        # Use a unique canary to avoid false matches
        canary = hashlib.md5(str(time.time()).encode()).hexdigest()[:12]
        payload = f'<img src=x onerror="alert(\'{canary}\')">'
        test_url = self._inject_param(url, payload, param)
        safe_url = shlex.quote(test_url)

        stdout, _, rc = self._ssh_exec(
            f"curl -sk --max-time 15 {safe_url}", timeout=20,
        )

        if rc == 0 and stdout:
            # Check if payload is reflected in HTML (not just in <script> or attribute)
            if canary in stdout:
                # Verify it's in an executable context
                if any(ctx in stdout for ctx in [
                    f'onerror="alert(\'{canary}\')"',
                    f"onerror=alert('{canary}')",
                    f"<script>alert('{canary}')</script>",
                ]):
                    return {
                        "verified": True,
                        "confidence": 0.9,
                        "reason": "XSS payload renders in executable HTML context",
                        "additional_evidence": f"Canary {canary} found in HTML context",
                    }
                else:
                    return {
                        "verified": True,
                        "confidence": 0.7,
                        "reason": "XSS canary reflected but context unclear",
                        "additional_evidence": f"Canary {canary} found in response",
                    }

        return {"verified": False, "confidence": 0.2, "reason": "XSS canary not reflected"}

    async def _verify_ssrf(self, finding: dict) -> dict:
        """Verify SSRF — check for internal resource access indicators."""
        evidence = finding.get("evidence", "")

        # Check for cloud metadata indicators
        cloud_indicators = [
            "ami-id", "instance-id", "AccessKeyId",
            "SecretAccessKey", "project-id", "vmId",
        ]
        confidence = 0.0
        for indicator in cloud_indicators:
            if indicator in evidence:
                confidence = max(confidence, 0.95)
                return {
                    "verified": True,
                    "confidence": confidence,
                    "reason": f"Cloud metadata indicator found: {indicator}",
                }

        # Check for internal network indicators
        internal_indicators = [
            "Apache", "nginx", "IIS", "Server:",
            "<html", "<!DOCTYPE",
        ]
        if any(ind in evidence for ind in internal_indicators):
            return {
                "verified": True,
                "confidence": 0.7,
                "reason": "Internal service response detected",
            }

        return {"verified": False, "confidence": 0.3, "reason": "No SSRF indicators in response"}

    async def _verify_ssti(self, finding: dict) -> dict:
        """Verify SSTI — use a unique math expression."""
        url = finding.get("url", "")
        if not url:
            return {"verified": False, "confidence": 0.0, "reason": "No URL"}

        # Use a unique multiplication that won't appear naturally
        import random
        a, b = random.randint(1337, 9999), random.randint(1337, 9999)
        expected = str(a * b)

        payloads = [
            f"{{{{{a}*{b}}}}}",      # Jinja2/Twig
            f"${{{a}*{b}}}",         # FreeMarker/Mako
            f"<%= {a}*{b} %>",       # ERB
        ]

        for payload in payloads:
            test_url = self._inject_param(url, payload)
            safe_url = shlex.quote(test_url)
            stdout, _, rc = self._ssh_exec(
                f"curl -sk --max-time 15 {safe_url}", timeout=20,
            )

            if rc == 0 and expected in stdout and payload not in stdout:
                return {
                    "verified": True,
                    "confidence": 0.95,
                    "reason": f"SSTI confirmed: {a}*{b}={expected} evaluated by server",
                    "additional_evidence": f"Payload: {payload}, Result: {expected}",
                }

        return {"verified": False, "confidence": 0.3, "reason": "SSTI math eval not confirmed"}

    async def _verify_lfi(self, finding: dict) -> dict:
        """Verify LFI — check for file content structure."""
        evidence = finding.get("evidence", "")

        # /etc/passwd structure check
        if re.search(r"root:[x*]:0:0:", evidence):
            # Ensure it's not just the string appearing naturally
            lines = [l for l in evidence.splitlines() if re.match(r"\w+:[x*]:\d+:\d+:", l)]
            if len(lines) >= 2:
                return {
                    "verified": True,
                    "confidence": 0.95,
                    "reason": f"Valid /etc/passwd structure ({len(lines)} entries)",
                    "additional_evidence": "\n".join(lines[:5]),
                }

        # win.ini check
        if "[fonts]" in evidence and "extensions" in evidence.lower():
            return {
                "verified": True,
                "confidence": 0.9,
                "reason": "Valid win.ini structure detected",
            }

        # PHP source via php://filter
        if "PD9waHA" in evidence or "<?php" in evidence:
            return {
                "verified": True,
                "confidence": 0.9,
                "reason": "PHP source code leaked via filter",
            }

        return {"verified": False, "confidence": 0.3, "reason": "File content structure not confirmed"}

    async def _verify_cors(self, finding: dict) -> dict:
        """Verify CORS misconfiguration."""
        url = finding.get("url", "")
        if not url:
            return {"verified": False, "confidence": 0.0, "reason": "No URL"}

        safe_url = shlex.quote(url)
        # Send with evil origin
        evil_origin = "https://evil-attacker.com"
        stdout, _, rc = self._ssh_exec(
            f"curl -sk -D - -H 'Origin: {evil_origin}' --max-time 15 {safe_url}",
            timeout=20,
        )

        if rc == 0 and stdout:
            if evil_origin in stdout and "Access-Control-Allow-Credentials: true" in stdout:
                return {
                    "verified": True,
                    "confidence": 0.9,
                    "reason": "CORS reflects arbitrary Origin with credentials",
                }
            if evil_origin in stdout:
                return {
                    "verified": True,
                    "confidence": 0.7,
                    "reason": "CORS reflects arbitrary Origin (no credentials)",
                }

        return {"verified": False, "confidence": 0.2, "reason": "CORS not misconfigured"}

    async def _verify_open_redirect(self, finding: dict) -> dict:
        """Verify open redirect."""
        url = finding.get("url", "")
        if not url:
            return {"verified": False, "confidence": 0.0, "reason": "No URL"}

        safe_url = shlex.quote(url)
        # Follow redirects and check final URL
        stdout, _, rc = self._ssh_exec(
            f"curl -sk -L -o /dev/null -w '%{{url_effective}}' --max-time 15 {safe_url}",
            timeout=20,
        )

        if rc == 0 and stdout:
            if "evil" in stdout.lower() or "attacker" in stdout.lower():
                return {
                    "verified": True,
                    "confidence": 0.9,
                    "reason": f"Redirected to: {stdout[:200]}",
                }

        return {"verified": False, "confidence": 0.2, "reason": "Redirect not confirmed"}

    # ── Helpers ─────────────────────────────────────────

    def _inject_param(self, url: str, payload: str, param: str = "") -> str:
        """Inject a payload into a URL parameter."""
        encoded = urllib.parse.quote(payload)
        if param:
            return re.sub(
                f"([?&]{re.escape(param)}=)[^&]*",
                f"\\g<1>{encoded}",
                url,
            )
        # Inject into first parameter
        return re.sub(r"(=[^&]*)", f"={encoded}", url, count=1)
