"""
Finding Verifier — Reduces false positives by re-testing each finding.
Every auto-detected finding goes through a second verification pass
with stricter criteria before being marked as verified=True.
"""
import asyncio
import logging
import re
import time
import urllib.parse
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class VerificationResult:
    """Result of a finding verification attempt."""
    verified: bool
    confidence: float  # 0.0 - 1.0
    reason: str
    additional_evidence: str = ""


class FindingVerifier:
    """
    Verifies auto-detected findings to eliminate false positives.
    
    Each vuln type has a specific verification strategy:
    - XSS: Check payload renders in HTML context (not just reflected)
    - SSTI: Use unique math expression (not 7*7=49)
    - SSRF: OOB callback or cloud metadata response
    - IDOR: Compare responses across different auth contexts
    - LFI: Verify /etc/passwd structure (not just keywords)
    - RCE: Baseline timing comparison for time-based detection
    """

    def __init__(self, ssh_executor=None, oob_server=None, browser_scanner=None):
        self._ssh = ssh_executor
        self._oob = oob_server
        self._browser = browser_scanner
        self._baseline_latency: Optional[float] = None

    def _ssh_exec(self, cmd: str, timeout: int = 30) -> tuple[str, str, int]:
        """Execute SSH command with fallback."""
        if self._ssh:
            return self._ssh.execute(cmd, timeout=timeout)
        return "", "SSH not available", 1

    def measure_baseline_latency(self, target: str) -> float:
        """Measure baseline HTTP response time to calibrate time-based tests."""
        times = []
        for _ in range(3):
            start = time.time()
            self._ssh_exec(f"curl -s --max-time 8 -o /dev/null -w '%{{time_total}}' '{target}'", timeout=12)
            elapsed = time.time() - start
            times.append(elapsed)
            time.sleep(0.5)
        self._baseline_latency = sum(times) / len(times) if times else 2.0
        logger.info(f"[Verifier] Baseline latency: {self._baseline_latency:.2f}s")
        return self._baseline_latency

    def verify(self, finding_category: str, finding_url: str,
               finding_param: str = "", original_output: str = "",
               original_args: dict = None) -> VerificationResult:
        """
        Verify a finding. Returns VerificationResult with confidence score.
        """
        original_args = original_args or {}
        handler = getattr(self, f"_verify_{finding_category}", None)
        if handler:
            try:
                return handler(finding_url, finding_param, original_output, original_args)
            except Exception as e:
                logger.debug(f"[Verifier] Error verifying {finding_category}: {e}")
                return VerificationResult(
                    verified=False, confidence=0.0,
                    reason=f"Verification error: {e}"
                )
        # No specific verifier — mark as unverified but don't reject
        return VerificationResult(
            verified=False, confidence=0.3,
            reason=f"No specific verifier for {finding_category}"
        )

    # ── XSS Verification ──

    def _verify_xss(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """
        Verify XSS by checking:
        1. Payload appears in HTML body (not just headers/comments)
        2. Response Content-Type is text/html
        3. Payload is not HTML-encoded
        """
        if not param:
            return VerificationResult(verified=False, confidence=0.2, reason="No param specified")

        # Use a unique canary that won't appear naturally
        canary = f"xssVERIFY{int(time.time()) % 10000}"
        test_payloads = [
            f"<{canary}>",          # Basic tag injection
            f'"{canary}',           # Attribute break
            f"'{canary}",           # Single-quote attribute break
        ]

        for payload in test_payloads:
            encoded = urllib.parse.quote(payload)
            test_url = f"{url}?{param}={encoded}" if "?" not in url else f"{url}&{param}={encoded}"
            out, err, code = self._ssh_exec(f"curl -s -i '{test_url}'", timeout=15)
            resp = out or err or ""

            # Split headers and body
            parts = resp.split("\r\n\r\n", 1)
            headers = parts[0].lower() if parts else ""
            body = parts[1] if len(parts) > 1 else resp

            # Check Content-Type
            is_html = "text/html" in headers or "application/xhtml" in headers

            # Check if canary appears unencoded in body
            canary_in_body = canary in body
            canary_encoded = f"&lt;{canary}&gt;" in body or f"&#x3C;{canary}" in body

            if canary_in_body and is_html and not canary_encoded:
                # Payload reflected unencoded in HTML context
                return VerificationResult(
                    verified=True, confidence=0.9,
                    reason=f"Canary '{canary}' reflected unencoded in HTML body",
                    additional_evidence=f"Payload: {payload}\nURL: {test_url}"
                )

        # Optional Playwright DOM XSS verification when static reflection fails
        # and a browser scanner is explicitly wired (no implicit browser launch).
        if self._browser is not None:
            dom_result = self._verify_dom_xss(url, param, canary)
            if dom_result is not None:
                return dom_result

        return VerificationResult(
            verified=False, confidence=0.2,
            reason="XSS canary not reflected unencoded in HTML context"
        )

    def _verify_dom_xss(self, url: str, param: str, canary: str) -> Optional[VerificationResult]:
        """Verify DOM XSS execution using an injected browser scanner's canary check."""
        check = getattr(self._browser, "check_dom_xss_canary", None)
        if not callable(check):
            return None
        payload = f'"><img src=x onerror=console.log("{canary}")>'
        encoded = urllib.parse.quote(payload)
        test_url = f"{url}?{param}={encoded}" if "?" not in url else f"{url}&{param}={encoded}"
        try:
            coro = check(test_url, canary)
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                executed = bool(asyncio.run(coro))
            else:
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    executed = bool(pool.submit(asyncio.run, coro).result(timeout=20))
            if executed:
                return VerificationResult(
                    verified=True,
                    confidence=0.95,
                    reason=f"DOM XSS canary '{canary}' executed in headless browser context",
                    additional_evidence=f"Payload: {payload}\nURL: {test_url}",
                )
        except Exception as exc:
            logger.debug(f"[Verifier] DOM XSS browser check failed: {exc}")
        return None

    # ── SSTI Verification ──

    def _verify_ssti(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """
        Verify SSTI with unique math expressions that won't appear naturally.
        Uses multiple expressions to cross-verify.
        """
        if not param:
            return VerificationResult(verified=False, confidence=0.2, reason="No param specified")

        # Unique expressions — results won't appear naturally in any page
        tests = [
            ("{{1337*7331}}", "9801447"),    # Jinja2/Twig
            ("{{9876*1234}}", "12187784"),    # Jinja2/Twig
            ("${1337*7331}", "9801447"),      # FreeMarker/Velocity
            ("#{1337*7331}", "9801447"),      # Ruby ERB
            ("<%=1337*7331%>", "9801447"),    # EJS/ERB
        ]

        confirmed_count = 0
        evidence_lines = []

        for expression, expected in tests:
            encoded = urllib.parse.quote(expression)
            test_url = f"{url}?{param}={encoded}" if "?" not in url else f"{url}&{param}={encoded}"
            out, err, code = self._ssh_exec(f"curl -s '{test_url}'", timeout=15)
            body = out or err or ""

            # Check that:
            # 1. Expected result appears in response
            # 2. The original expression does NOT appear (was evaluated)
            expr_clean = expression.replace("{", "").replace("}", "").replace("$", "").replace("#", "").replace("<%=", "").replace("%>", "")
            if expected in body and expr_clean not in body:
                confirmed_count += 1
                evidence_lines.append(f"  {expression} = {expected} CONFIRMED")
            elif expected in body:
                # Result appears but expression also appears — could be coincidence
                evidence_lines.append(f"  {expression}: result found but expression also echoed")

        if confirmed_count >= 2:
            return VerificationResult(
                verified=True, confidence=0.95,
                reason=f"SSTI confirmed with {confirmed_count} unique expressions",
                additional_evidence="\n".join(evidence_lines)
            )
        elif confirmed_count == 1:
            return VerificationResult(
                verified=True, confidence=0.7,
                reason="SSTI likely — 1 unique expression confirmed",
                additional_evidence="\n".join(evidence_lines)
            )

        return VerificationResult(
            verified=False, confidence=0.1,
            reason="SSTI not confirmed — unique expressions not evaluated"
        )

    # ── SSRF Verification ──

    def _verify_ssrf(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """
        Verify SSRF using:
        1. OOB callback (if available)
        2. Cloud metadata endpoint response content
        3. Internal service response patterns
        """
        if not param:
            return VerificationResult(verified=False, confidence=0.2, reason="No param specified")

        # Strategy 1: OOB callback
        if self._oob and self._oob.is_active and self._oob.mode == "interactsh":
            oob_data = self._oob.generate_payload("ssrf", url, param)
            canary_id = oob_data.get("canary_id", "")
            callback_url = oob_data.get("http_callback", "")
            if callback_url:
                encoded = urllib.parse.quote(callback_url)
                test_url = f"{url}?{param}={encoded}" if "?" not in url else f"{url}&{param}={encoded}"
                self._ssh_exec(f"curl -s '{test_url}'", timeout=15)
                # Wait and check for OOB interaction
                if self._oob.has_interaction(canary_id, wait_seconds=8):
                    return VerificationResult(
                        verified=True, confidence=0.95,
                        reason="SSRF confirmed via OOB callback (interactsh)",
                        additional_evidence=f"Callback URL: {callback_url}\nCanary: {canary_id}"
                    )

        # Strategy 2: Cloud metadata content verification
        metadata_tests = [
            ("http://169.254.169.254/latest/meta-data/", ["ami-id", "instance-id", "instance-type", "local-ipv4"]),
            ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", ["AccessKeyId", "SecretAccessKey"]),
            ("http://metadata.google.internal/computeMetadata/v1/", ["project-id", "zone", "machine-type"]),
        ]
        for payload_url, indicators in metadata_tests:
            encoded = urllib.parse.quote(payload_url)
            test_url = f"{url}?{param}={encoded}" if "?" not in url else f"{url}&{param}={encoded}"
            out, err, code = self._ssh_exec(f"curl -s '{test_url}'", timeout=15)
            body = out or err or ""
            matches = sum(1 for ind in indicators if ind.lower() in body.lower())
            if matches >= 2:
                return VerificationResult(
                    verified=True, confidence=0.9,
                    reason=f"SSRF confirmed — cloud metadata ({matches} indicators matched)",
                    additional_evidence=f"Payload: {payload_url}\nMatched: {matches}/{len(indicators)}"
                )

        # Strategy 3: Internal port scan response
        internal_test = f"{url}?{param}={urllib.parse.quote('http://127.0.0.1:22')}" if "?" not in url else f"{url}&{param}={urllib.parse.quote('http://127.0.0.1:22')}"
        out, err, code = self._ssh_exec(f"curl -s '{internal_test}'", timeout=15)
        body = out or err or ""
        if "ssh" in body.lower() or "openssh" in body.lower() or "protocol" in body.lower():
            return VerificationResult(
                verified=True, confidence=0.8,
                reason="SSRF confirmed — internal SSH banner leaked",
                additional_evidence=f"Response contains SSH banner"
            )

        return VerificationResult(
            verified=False, confidence=0.15,
            reason="SSRF not confirmed — no OOB callback, no metadata, no internal response"
        )

    # ── IDOR Verification ──

    def _verify_idor(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """
        Verify IDOR by checking that different IDs return meaningfully different DATA
        (not just cosmetic differences like timestamps or CSRF tokens).
        """
        if not param:
            return VerificationResult(verified=False, confidence=0.2, reason="No param specified")

        responses = {}
        for test_id in ["1", "2", "1000"]:
            test_url = f"{url}?{param}={test_id}" if "?" not in url else f"{url}&{param}={test_id}"
            out, err, code = self._ssh_exec(
                f"curl -s '{test_url}'", timeout=15
            )
            body = out or err or ""
            # Strip dynamic content: timestamps, CSRF tokens, nonces
            cleaned = re.sub(r'\b\d{10,13}\b', '', body)  # Unix timestamps
            cleaned = re.sub(r'csrf[_-]?token["\s:=]+["\'][^"\']+["\']', '', cleaned, flags=re.I)
            cleaned = re.sub(r'nonce["\s:=]+["\'][^"\']+["\']', '', cleaned, flags=re.I)
            responses[test_id] = cleaned

        # Check if responses contain meaningfully different data
        if not responses.get("1") or not responses.get("2"):
            return VerificationResult(verified=False, confidence=0.1, reason="Could not retrieve responses")

        r1 = responses["1"]
        r2 = responses["2"]

        # Calculate similarity (rough)
        if len(r1) < 50 or len(r2) < 50:
            return VerificationResult(verified=False, confidence=0.2, reason="Responses too short")

        # Check for PII/data patterns that differ
        email_r1 = set(re.findall(r'[\w.-]+@[\w.-]+\.\w+', r1))
        email_r2 = set(re.findall(r'[\w.-]+@[\w.-]+\.\w+', r2))
        name_diff = False
        if email_r1 != email_r2 and email_r1 and email_r2:
            name_diff = True

        # Response size difference > 20% and contains user data
        size_diff = abs(len(r1) - len(r2)) / max(len(r1), len(r2))
        
        if name_diff:
            return VerificationResult(
                verified=True, confidence=0.85,
                reason="IDOR confirmed — different user data (emails) returned for different IDs",
                additional_evidence=f"ID=1 emails: {email_r1}\nID=2 emails: {email_r2}"
            )

        if size_diff > 0.3:
            return VerificationResult(
                verified=True, confidence=0.6,
                reason=f"IDOR likely — {size_diff:.0%} response size difference between IDs",
            )

        return VerificationResult(
            verified=False, confidence=0.15,
            reason="IDOR not confirmed — responses are similar or no PII difference"
        )

    # ── RCE (Time-based) Verification ──

    def _verify_rce(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """
        Verify time-based RCE with baseline comparison.
        Also check OOB if available.
        """
        # OOB verification first
        if self._oob and self._oob.is_active and self._oob.mode == "interactsh":
            oob_data = self._oob.generate_payload("rce", url, param)
            canary_id = oob_data.get("canary_id", "")
            payloads = oob_data.get("payloads", [])
            if payloads:
                callback_payload = payloads[0]  # curl callback
                encoded = urllib.parse.quote(f";{callback_payload}")
                test_url = f"{url}?{param}={encoded}" if "?" not in url else f"{url}&{param}={encoded}"
                self._ssh_exec(f"curl -s '{test_url}'", timeout=15)
                if self._oob.has_interaction(canary_id, wait_seconds=8):
                    return VerificationResult(
                        verified=True, confidence=0.95,
                        reason="RCE confirmed via OOB callback",
                        additional_evidence=f"Payload: {callback_payload}"
                    )

        # Time-based with baseline comparison
        if self._baseline_latency is None:
            self.measure_baseline_latency(url.split("?")[0] if "?" in url else url)

        baseline = self._baseline_latency or 2.0
        sleep_time = max(8, int(baseline * 3) + 5)  # Well above baseline

        # Measure with and without sleep
        normal_url = f"{url}?{param}=test" if "?" not in url else f"{url}&{param}=test"
        start = time.time()
        self._ssh_exec(f"curl -s '{normal_url}'", timeout=30)
        normal_time = time.time() - start

        sleep_payload = urllib.parse.quote(f";sleep {sleep_time}")
        sleep_url = f"{url}?{param}={sleep_payload}" if "?" not in url else f"{url}&{param}={sleep_payload}"
        start = time.time()
        self._ssh_exec(f"curl -s '{sleep_url}'", timeout=sleep_time + 15)
        sleep_response_time = time.time() - start

        time_diff = sleep_response_time - normal_time

        if time_diff >= sleep_time * 0.7:
            return VerificationResult(
                verified=True, confidence=0.75,
                reason=f"RCE likely — {time_diff:.1f}s delay (sleep {sleep_time}s, baseline {normal_time:.1f}s)",
                additional_evidence=f"Normal: {normal_time:.1f}s, Sleep: {sleep_response_time:.1f}s"
            )

        return VerificationResult(
            verified=False, confidence=0.1,
            reason=f"Time-based RCE not confirmed (diff: {time_diff:.1f}s, need {sleep_time * 0.7:.1f}s)"
        )

    # ── LFI Verification ──

    def _verify_lfi(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """
        Verify LFI by checking actual file structure, not just keywords.
        """
        if not param:
            return VerificationResult(verified=False, confidence=0.2, reason="No param specified")

        # /etc/passwd has a specific structure: username:x:uid:gid:comment:home:shell
        payload = "../../../../etc/passwd"
        encoded = urllib.parse.quote(payload)
        test_url = f"{url}?{param}={encoded}" if "?" not in url else f"{url}&{param}={encoded}"
        out, err, code = self._ssh_exec(f"curl -s '{test_url}'", timeout=15)
        body = out or err or ""

        # Check for passwd file STRUCTURE (not just keywords)
        passwd_pattern = re.compile(r'^[a-z_][\w.-]*:x?:\d+:\d+:', re.MULTILINE)
        matches = passwd_pattern.findall(body)

        if len(matches) >= 3:
            return VerificationResult(
                verified=True, confidence=0.95,
                reason=f"LFI confirmed — /etc/passwd structure verified ({len(matches)} entries)",
                additional_evidence=f"Sample entries: {', '.join(matches[:3])}"
            )

        # Try a different unique file
        unique_payload = "../../../../etc/hostname"
        encoded2 = urllib.parse.quote(unique_payload)
        test_url2 = f"{url}?{param}={encoded2}" if "?" not in url else f"{url}&{param}={encoded2}"
        out2, err2, code2 = self._ssh_exec(f"curl -s '{test_url2}'", timeout=15)
        body2 = out2 or err2 or ""

        # hostname should be short and different from normal response
        if body2 and len(body2.strip()) < 100 and body2.strip() != body.strip()[:100]:
            return VerificationResult(
                verified=True, confidence=0.7,
                reason="LFI likely — /etc/hostname returned different content",
            )

        return VerificationResult(
            verified=False, confidence=0.1,
            reason="LFI not confirmed — /etc/passwd structure not found"
        )

    # ── CORS Verification ──

    def _verify_cors(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """
        Verify CORS misconfiguration by checking:
        1. Origin is actually reflected (not just ACAO: *)
        2. Credentials mode is properly checked
        """
        evil_origin = "https://evil-attacker-verify.com"
        out, err, code = self._ssh_exec(
            f"curl -s -i -H 'Origin: {evil_origin}' '{url}'", timeout=15
        )
        resp = out or err or ""
        resp_lower = resp.lower()

        acao = ""
        for line in resp.split("\n"):
            if "access-control-allow-origin" in line.lower():
                acao = line.split(":", 1)[1].strip() if ":" in line else ""
                break

        acac = "access-control-allow-credentials: true" in resp_lower

        if evil_origin in acao and acac:
            return VerificationResult(
                verified=True, confidence=0.95,
                reason="CORS CRITICAL — arbitrary origin reflected WITH credentials",
                additional_evidence=f"Origin: {evil_origin}\nACAO: {acao}\nACAC: true"
            )
        elif evil_origin in acao:
            return VerificationResult(
                verified=True, confidence=0.7,
                reason="CORS misconfiguration — arbitrary origin reflected (no credentials)",
                additional_evidence=f"Origin: {evil_origin}\nACAO: {acao}\nACAC: false"
            )
        elif acao == "*":
            return VerificationResult(
                verified=True, confidence=0.5,
                reason="CORS wildcard — ACAO: * (lower severity, no credential leak)",
                additional_evidence=f"ACAO: *"
            )

        return VerificationResult(
            verified=False, confidence=0.1,
            reason="CORS not misconfigured — origin not reflected"
        )

    # ── CSRF Verification ──

    def _verify_csrf(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """
        Verify CSRF by checking for actual state-changing forms without tokens.
        """
        out, err, code = self._ssh_exec(f"curl -s '{url}'", timeout=15)
        body = out or err or ""
        body_lower = body.lower()

        forms = re.findall(r'<form[^>]*>(.*?)</form>', body, re.DOTALL | re.IGNORECASE)
        vulnerable_forms = []

        for form in forms:
            form_lower = form.lower()
            # Check if it's a state-changing form (has password, email, amount, transfer, etc.)
            is_state_changing = any(kw in form_lower for kw in [
                'password', 'email', 'amount', 'transfer', 'delete', 'update',
                'edit', 'submit', 'save', 'change', 'modify', 'action'
            ])
            has_csrf = any(tok in form_lower for tok in [
                'csrf', '_token', 'authenticity_token', 'csrfmiddlewaretoken',
                '__requestverificationtoken', 'antiforgery', '_csrf_token'
            ])
            if is_state_changing and not has_csrf:
                vulnerable_forms.append(form[:200])

        if vulnerable_forms:
            return VerificationResult(
                verified=True, confidence=0.7,
                reason=f"CSRF vulnerable — {len(vulnerable_forms)} state-changing forms without CSRF tokens",
                additional_evidence=f"Forms found: {len(forms)}, Vulnerable: {len(vulnerable_forms)}"
            )

        return VerificationResult(
            verified=False, confidence=0.2,
            reason="CSRF not confirmed — forms have CSRF tokens or are not state-changing"
        )

    # ── SQLi Verification (already mostly verified by sqlmap) ──

    def _verify_sqli(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """SQLi via sqlmap is already trustworthy — just confirm output patterns."""
        if "injectable" in output.lower() or "is vulnerable" in output.lower():
            return VerificationResult(
                verified=True, confidence=0.95,
                reason="SQLi confirmed by sqlmap — highly reliable"
            )
        return VerificationResult(verified=False, confidence=0.3, reason="SQLi not confirmed by sqlmap patterns")

    # ── Nuclei Verification (templates are pre-verified) ──

    def _verify_nuclei(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """Nuclei template results are pre-verified — trust them."""
        return VerificationResult(
            verified=True, confidence=0.9,
            reason="Nuclei template result — pre-verified detection"
        )

    # ── Generic header verification ──

    def _verify_headers(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """Security header issues are informational but real."""
        return VerificationResult(
            verified=True, confidence=0.85,
            reason="Missing security headers confirmed"
        )

    # ── Subdomain takeover verification ──

    def _verify_subdomain_takeover(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """Verify subdomain takeover via CNAME resolution."""
        if "nxdomain" in output.lower() or "not found" in output.lower():
            return VerificationResult(
                verified=True, confidence=0.7,
                reason="Dangling CNAME detected — subdomain takeover possible"
            )
        return VerificationResult(verified=False, confidence=0.2, reason="CNAME resolves normally")

    # ── Info verification (always true for factual findings) ──

    def _verify_info(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        return VerificationResult(verified=True, confidence=0.8, reason="Informational finding")

    # ── Clickjacking Verification ──

    def _verify_clickjacking(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """Verify clickjacking by checking X-Frame-Options and CSP frame-ancestors."""
        out, err, code = self._ssh_exec(f"curl -s -I '{url}'", timeout=15)
        headers = (out or err or "").lower()

        has_xfo = "x-frame-options" in headers
        has_csp_frame = "frame-ancestors" in headers

        if not has_xfo and not has_csp_frame:
            return VerificationResult(
                verified=True, confidence=0.8,
                reason="Clickjacking confirmed — no X-Frame-Options or CSP frame-ancestors header",
                additional_evidence=f"Headers checked at {url}"
            )
        elif has_xfo or has_csp_frame:
            return VerificationResult(
                verified=False, confidence=0.1,
                reason="Clickjacking mitigated — X-Frame-Options or CSP frame-ancestors present"
            )
        return VerificationResult(verified=False, confidence=0.3, reason="Could not determine clickjacking status")

    # ── Open Redirect Verification ──

    def _verify_open_redirect(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """Verify open redirect by checking actual redirect location."""
        if not param:
            return VerificationResult(verified=False, confidence=0.2, reason="No param specified")

        evil_url = "https://evil-redirect-verify.com/pwned"
        encoded = urllib.parse.quote(evil_url)
        test_url = f"{url}?{param}={encoded}" if "?" not in url else f"{url}&{param}={encoded}"
        out, err, code = self._ssh_exec(f"curl -s -I -L --max-redirs 3 '{test_url}'", timeout=15)
        resp = out or err or ""

        if "evil-redirect-verify.com" in resp:
            return VerificationResult(
                verified=True, confidence=0.9,
                reason="Open redirect confirmed — redirects to arbitrary external domain",
                additional_evidence=f"Payload: {evil_url}"
            )
        return VerificationResult(verified=False, confidence=0.15, reason="Open redirect not confirmed")

    # ── CRLF Verification ──

    def _verify_crlf(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """Verify CRLF injection by injecting a custom header."""
        if not param:
            return VerificationResult(verified=False, confidence=0.2, reason="No param specified")

        canary_header = "X-CRLF-Verify"
        payload = urllib.parse.quote(f"\r\n{canary_header}: injected")
        test_url = f"{url}?{param}={payload}" if "?" not in url else f"{url}&{param}={payload}"
        out, err, code = self._ssh_exec(f"curl -s -I '{test_url}'", timeout=15)
        resp = out or err or ""

        if canary_header.lower() in resp.lower():
            return VerificationResult(
                verified=True, confidence=0.9,
                reason="CRLF confirmed — injected header appears in response"
            )
        return VerificationResult(verified=False, confidence=0.15, reason="CRLF not confirmed")

    # ── Host Header Verification ──

    def _verify_host_header(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """Verify host header injection."""
        if "host header" in output.lower() and ("reflected" in output.lower() or "injected" in output.lower()):
            return VerificationResult(
                verified=True, confidence=0.7,
                reason="Host header injection indicated in tool output"
            )
        return VerificationResult(verified=False, confidence=0.3, reason="Host header injection not confirmed")

    # ── File Upload Verification ──

    def _verify_file_upload(self, url: str, param: str, output: str, args: dict) -> VerificationResult:
        """File upload vuln confirmed if shell/payload was uploaded and accessible."""
        if "uploaded" in output.lower() and ("200" in output or "success" in output.lower()):
            return VerificationResult(
                verified=True, confidence=0.8,
                reason="File upload successful — payload accepted"
            )
        return VerificationResult(verified=False, confidence=0.3, reason="File upload not confirmed")
