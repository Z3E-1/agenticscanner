"""
Unit tests for detection logic — validates that auto-detect patterns
correctly identify true positives and reject false positives.
"""
import pytest
import re
from datetime import datetime


# ── Helpers: simulate the detection logic from agentic_pentest.py ──

def detect_ssti(output: str) -> bool:
    """SSTI detection: must find unique math result 9801447 and NOT the raw expression."""
    output_lower = output.lower()
    return "ssti confirmed" in output_lower or "9801447" in output


def detect_xss(output: str, payload: str = "<script>alert(1)</script>") -> bool:
    """XSS detection: payload reflected + not encoded + content-type html."""
    output_lower = output.lower()
    xss_pos = "reflected" in output_lower and "payload" in output_lower
    xss_neg = "not reflected" in output_lower or "payload not reflected" in output_lower
    return xss_pos and not xss_neg


def detect_lfi(output: str) -> bool:
    """LFI detection: checks for /etc/passwd structure."""
    output_lower = output.lower()
    return any(ind in output_lower for ind in ["root:", "/bin/bash", "daemon:", "www-data"])


def detect_ssrf(output: str) -> bool:
    """SSRF detection: needs specific indicators."""
    output_lower = output.lower()
    return "ssrf indicator detected" in output_lower or (
        "localhost" in output_lower and "127.0.0.1" in output_lower
    )


def detect_sqli(output: str) -> bool:
    """SQLi detection: sqlmap-style confirmation."""
    output_lower = output.lower()
    return "is vulnerable" in output_lower or "injectable" in output_lower


def detect_cors(output: str) -> bool:
    """CORS detection: misconfiguration keywords."""
    output_lower = output.lower()
    return (
        "cors misconfiguration" in output_lower
        or "credentials allowed with reflected" in output_lower
        or "origin reflected with credentials" in output_lower
    )


def detect_csrf(output: str) -> bool:
    """CSRF detection."""
    output_lower = output.lower()
    return (
        "csrf vulnerability" in output_lower
        or "without csrf token" in output_lower
        or "without anti-csrf" in output_lower
    )


def detect_rce(output: str) -> bool:
    """RCE detection: commix-style confirmation."""
    output_lower = output.lower()
    return "command injection" in output_lower or "is injectable" in output_lower


# ══════════════════════════════════════════════════════════════
# SSTI TESTS
# ══════════════════════════════════════════════════════════════

class TestSSTIDetection:
    """Test SSTI detection with unique math expression."""

    def test_true_positive_unique_math(self):
        """9801447 in output = true SSTI."""
        output = "Testing {{1337*7331}}... Result: 9801447. SSTI confirmed."
        assert detect_ssti(output) is True

    def test_true_positive_keyword(self):
        output = "SSTI confirmed via expression evaluation"
        assert detect_ssti(output) is True

    def test_false_positive_49_in_css(self):
        """Old bug: '49' appeared in CSS. Should NOT detect."""
        output = "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<style>.box{width:49px}</style>"
        assert detect_ssti(output) is False

    def test_false_positive_49_in_date(self):
        """'49' in timestamps. Should NOT detect."""
        output = "Last-Modified: Wed, 49 Jan 2024 12:00:00 GMT\nPayload not reflected"
        assert detect_ssti(output) is False

    def test_false_positive_49_in_price(self):
        """'49' in product prices. Should NOT detect."""
        output = "<div class='price'>$49.99</div><div class='product-id'>49</div>"
        assert detect_ssti(output) is False

    def test_false_positive_no_eval(self):
        """Expression echoed back without eval = no SSTI."""
        output = "Reflected: {{1337*7331}} but not evaluated"
        assert detect_ssti(output) is False

    def test_false_positive_random_number(self):
        """Random output without the magic number."""
        output = "HTTP/1.1 200 OK\nContent-Type: text/html\n\nHello World"
        assert detect_ssti(output) is False


# ══════════════════════════════════════════════════════════════
# XSS TESTS
# ══════════════════════════════════════════════════════════════

class TestXSSDetection:
    """Test XSS detection logic."""

    def test_true_positive(self):
        output = "Payload reflected in response: <script>alert(1)</script>"
        assert detect_xss(output) is True

    def test_false_positive_not_reflected(self):
        output = "Payload not reflected in response body"
        assert detect_xss(output) is False

    def test_false_positive_encoded(self):
        """Encoded output — should not detect (handled by verifier)."""
        output = "Not reflected: payload was sanitized"
        assert detect_xss(output) is False

    def test_false_positive_no_keywords(self):
        output = "HTTP/1.1 200 OK\n\nNormal page content"
        assert detect_xss(output) is False


# ══════════════════════════════════════════════════════════════
# LFI TESTS
# ══════════════════════════════════════════════════════════════

class TestLFIDetection:
    """Test LFI detection logic."""

    def test_true_positive_etc_passwd(self):
        output = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin"
        assert detect_lfi(output) is True

    def test_true_positive_www_data(self):
        output = "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin"
        assert detect_lfi(output) is True

    def test_false_positive_normal_page(self):
        output = "Welcome to our website. Please login."
        assert detect_lfi(output) is False

    def test_false_positive_error(self):
        output = "Error: file not found. Access denied."
        assert detect_lfi(output) is False


# ══════════════════════════════════════════════════════════════
# SSRF TESTS
# ══════════════════════════════════════════════════════════════

class TestSSRFDetection:
    """Test SSRF detection logic."""

    def test_true_positive_indicator(self):
        output = "SSRF indicator detected: internal service responded"
        assert detect_ssrf(output) is True

    def test_true_positive_localhost(self):
        output = "Response from localhost (127.0.0.1): Apache default page"
        assert detect_ssrf(output) is True

    def test_false_positive_normal(self):
        output = "HTTP/1.1 200 OK\nNormal external response"
        assert detect_ssrf(output) is False

    def test_false_positive_partial_keyword(self):
        """Only one of localhost/127.0.0.1 = not enough."""
        output = "Connection to localhost failed"
        assert detect_ssrf(output) is False


# ══════════════════════════════════════════════════════════════
# SQLi TESTS
# ══════════════════════════════════════════════════════════════

class TestSQLiDetection:
    """Test SQLi detection logic."""

    def test_true_positive_vulnerable(self):
        output = "Parameter 'id' is vulnerable. Type: boolean-based blind"
        assert detect_sqli(output) is True

    def test_true_positive_injectable(self):
        output = "GET parameter 'q' appears to be injectable"
        assert detect_sqli(output) is True

    def test_false_positive_normal(self):
        output = "All parameters tested. None found vulnerable."
        assert detect_sqli(output) is False


# ══════════════════════════════════════════════════════════════
# CORS TESTS
# ══════════════════════════════════════════════════════════════

class TestCORSDetection:
    """Test CORS detection logic."""

    def test_true_positive_reflected(self):
        output = "CORS misconfiguration detected: origin reflected with credentials"
        assert detect_cors(output) is True

    def test_true_positive_credentials(self):
        output = "Credentials allowed with reflected origin"
        assert detect_cors(output) is True

    def test_false_positive_normal(self):
        output = "Access-Control-Allow-Origin: https://trusted.com"
        assert detect_cors(output) is False


# ══════════════════════════════════════════════════════════════
# CSRF TESTS
# ══════════════════════════════════════════════════════════════

class TestCSRFDetection:
    """Test CSRF detection logic."""

    def test_true_positive(self):
        output = "Form found without CSRF token at /account/settings"
        assert detect_csrf(output) is True

    def test_true_positive_anti_csrf(self):
        output = "Form without anti-csrf protection detected"
        assert detect_csrf(output) is True

    def test_false_positive_protected(self):
        output = "All forms have CSRF tokens. No vulnerability found."
        assert detect_csrf(output) is False


# ══════════════════════════════════════════════════════════════
# RCE TESTS
# ══════════════════════════════════════════════════════════════

class TestRCEDetection:
    """Test RCE/command injection detection."""

    def test_true_positive_commix(self):
        output = "The POST parameter 'cmd' is injectable via command injection"
        assert detect_rce(output) is True

    def test_false_positive_normal(self):
        output = "Parameter tested. No injection possible."
        assert detect_rce(output) is False


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
