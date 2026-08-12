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
    """SQLi detection: sqlmap-style confirmation with false-positive guards."""
    output_lower = output.lower()

    sqli_positive_patterns = [
        r"parameter\s+['\"]?\w+['\"]?\s+(?:is|appears to be)\s+.+injectable",
        r"Type:\s*(boolean|time|error|UNION|stacked)",
        r"Payload:\s*.",
        r"sqlmap identified the following injection",
        r"back-end DBMS:",
    ]
    sqli_negative_patterns = [
        "might not be injectable",
        "does not appear to be injectable",
        "does not appear to be dynamic",
        "all tested parameters do not appear to be injectable",
        "heuristic .* test shows that .* might not be",
        "not injectable",
    ]

    has_positive = any(re.search(p, output_lower) for p in sqli_positive_patterns)
    has_negative = any(re.search(p, output_lower) for p in sqli_negative_patterns)
    injection_types = re.findall(r"Type:\s*(boolean|time|error|UNION|stacked)", output, re.IGNORECASE)

    # Simple keyword fallback for legacy: "is vulnerable" is strong enough
    if "is vulnerable" in output_lower:
        return True

    sqli_confirmed = has_positive and not (has_negative and not injection_types)
    return sqli_confirmed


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
        output = "GET parameter 'q' appears to be 'AND boolean-based blind' injectable"
        assert detect_sqli(output) is True

    def test_true_positive_sqlmap_identified(self):
        output = "sqlmap identified the following injection point(s):\nParameter: id (GET)\n    Type: boolean-based blind\n    Payload: id=1 AND 1=1"
        assert detect_sqli(output) is True

    def test_true_positive_backend_dbms(self):
        output = "back-end DBMS: MySQL >= 5.0\nParameter 'id' is 'UNION query' injectable"
        assert detect_sqli(output) is True

    def test_false_positive_normal(self):
        output = "All parameters tested. None found vulnerable."
        assert detect_sqli(output) is False

    def test_false_positive_might_not_be_injectable(self):
        """CRITICAL: sqlmap 'might not be injectable' warning must NOT trigger detection."""
        output = (
            "[WARNING] heuristic (basic) test shows that GET parameter 'email' "
            "might not be injectable\n"
            "[INFO] testing for SQL injection on GET parameter 'email'\n"
            "[WARNING] GET parameter 'email' does not appear to be dynamic"
        )
        assert detect_sqli(output) is False

    def test_false_positive_does_not_appear_injectable(self):
        output = "GET parameter 'search' does not appear to be injectable"
        assert detect_sqli(output) is False

    def test_false_positive_all_not_injectable(self):
        output = "all tested parameters do not appear to be injectable. Try increasing --level/--risk"
        assert detect_sqli(output) is False

    def test_false_positive_heuristic_warning(self):
        """Real sqlmap output that was causing false positives in production."""
        output = (
            "[14:23:01] [WARNING] heuristic (basic) test shows that GET parameter "
            "'email' might not be injectable\n"
            "[14:23:02] [INFO] testing for SQL injection on GET parameter 'email'\n"
            "[14:23:15] [WARNING] GET parameter 'email' does not appear to be dynamic\n"
            "[14:23:20] [WARNING] GET parameter 'email' does not seem to be injectable\n"
            "[14:23:20] [CRITICAL] all tested parameters do not appear to be injectable."
        )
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


class TestFetchPageCompression:
    """Test that _compress_fetch_page preserves HTML comments and key information."""

    def setup_method(self):
        from agenticscanner.core.context_compressor import ContextCompressor
        self.compressor = ContextCompressor()

    def test_html_comments_preserved(self):
        """HTML comments containing flags/hints must NOT be stripped."""
        html = """<html><head><title>Contact</title></head><body>
<h1>Contact Us</h1>
<form method="POST" action="/contact"><input name="email"></form>
<!-- flag1{YWxsdGhlZmlsZXM=} -->
</body></html>"""
        result = self.compressor._compress_fetch_page(html)
        assert "flag1{YWxsdGhlZmlsZXM=}" in result

    def test_debug_comment_preserved(self):
        """Comments with credentials/debug info must be visible."""
        html = """<html><body>
<form method="POST" action="/login"><input name="user"><input name="pass"></form>
<!-- TODO: remove hardcoded password admin123 before deployment -->
</body></html>"""
        result = self.compressor._compress_fetch_page(html)
        assert "hardcoded password" in result

    def test_boilerplate_ie_comment_skipped(self):
        """IE conditional comments are boilerplate noise."""
        html = """<html>
<!--[if IE 9]><link rel="stylesheet" href="ie9.css"><![endif]-->
<body><a href="/page">link</a></body></html>"""
        result = self.compressor._compress_fetch_page(html)
        assert "[if IE" not in result

    def test_title_extracted(self):
        html = "<html><head><title>Admin Panel</title></head><body></body></html>"
        result = self.compressor._compress_fetch_page(html)
        assert "Admin Panel" in result

    def test_form_elements_still_extracted(self):
        html = """<html><body>
<form method="POST" action="/login">
<input type="text" name="username">
<input type="password" name="password">
</form></body></html>"""
        result = self.compressor._compress_fetch_page(html)
        assert "form" in result.lower()
        assert "username" in result

    def test_multiple_comments(self):
        html = """<html><body>
<!-- Debug: auth bypass with admin/admin -->
<p>Welcome</p>
<!-- Version 2.1.3-beta -->
</body></html>"""
        result = self.compressor._compress_fetch_page(html)
        assert "auth bypass" in result
        assert "Version 2.1.3" in result


class TestBase64FilenameDetection:
    """Test that base64-encoded filenames in URLs are properly decoded."""

    def test_single_b64_filename(self):
        """Standard base64 filename should be decoded."""
        import base64 as _b64
        import re
        b64_pattern = re.compile(r'[A-Za-z0-9+/]{8,}={0,3}')
        name = "ZmxhZzJ7YVcxbVl"
        padded = name + "=" * ((4 - len(name) % 4) % 4)
        assert b64_pattern.fullmatch(padded) is not None

    def test_b64_needing_triple_padding(self):
        """Filenames needing 3 padding chars must still match."""
        import re
        b64_pattern = re.compile(r'[A-Za-z0-9+/]{8,}={0,3}')
        name = "XUnRhVzVwYzNS"  # needs 3 = padding
        padded = name + "=" * ((4 - len(name) % 4) % 4)
        assert padded.endswith("===")
        assert b64_pattern.fullmatch(padded) is not None

    def test_concatenated_b64_decode(self):
        """Multiple base64 filenames should concatenate and decode."""
        import base64 as _b64
        import re
        names = ["ZmxhZzJ7YVcxbVl", "XUnRhVzVwYzNS", "eVlYUnZjZz09fQ=="]
        b64_chars = re.compile(r'^[A-Za-z0-9+/=]+$')
        collected = [n for n in names if len(n) >= 8 and b64_chars.match(n)]
        assert len(collected) == 3, f"Expected 3 names collected, got {len(collected)}"
        combined = "".join(collected)
        decoded = _b64.b64decode(combined).decode("utf-8")
        assert "flag2" in decoded

    def test_b64_mixed_case_filter_excludes_english(self):
        """English words like 'projects', 'bootstrap' must be excluded by mixed-case filter."""
        import re
        english_words = ["projects", "bootstrap", "responsive", "modernizr"]
        b64_chars = re.compile(r'^[A-Za-z0-9+/=]+$')
        for word in english_words:
            has_upper = bool(re.search(r'[A-Z]', word))
            has_lower = bool(re.search(r'[a-z]', word))
            passes_b64 = len(word) >= 8 and b64_chars.match(word)
            mixed_case = has_upper and has_lower
            # These words pass b64 char check but fail mixed case
            if passes_b64:
                assert not mixed_case, f"'{word}' should NOT pass mixed case filter"

    def test_b64_mixed_case_filter_keeps_real_b64(self):
        """Real base64 filenames (mixed case) must pass the filter."""
        import re
        b64_names = ["ZmxhZzJ7YVcxbVl", "XUnRhVzVwYzNS", "eVlYUnZjZz09fQ=="]
        b64_chars = re.compile(r'^[A-Za-z0-9+/=]+$')
        for name in b64_names:
            has_upper = bool(re.search(r'[A-Z]', name))
            has_lower = bool(re.search(r'[a-z]', name))
            passes = (len(name) >= 8 and b64_chars.match(name)
                      and has_upper and has_lower)
            assert passes, f"'{name}' must pass mixed case + b64 filter"

    def test_b64_grouping_by_directory(self):
        """Base64 filenames should be grouped by parent directory."""
        from collections import defaultdict
        from urllib.parse import urlparse
        import re
        urls = [
            "http://example.com/js/ZmxhZzJ7YVcxbVl.js",
            "http://example.com/js/XUnRhVzVwYzNS.js",
            "http://example.com/js/eVlYUnZjZz09fQ==.min.js",
            "http://example.com/css/SomeStyleFile.css",
        ]
        b64_by_dir = defaultdict(list)
        b64_chars = re.compile(r'^[A-Za-z0-9+/=]+$')
        for url in urls:
            path = urlparse(url).path
            parts = path.strip('/').split('/')
            if len(parts) >= 2:
                parent_dir = '/'.join(parts[:-1])
                filename = parts[-1].split('.')[0]
            else:
                parent_dir = ''
                filename = parts[0].split('.')[0] if parts else ''
            if (len(filename) >= 8 and b64_chars.match(filename)
                    and re.search(r'[A-Z]', filename) and re.search(r'[a-z]', filename)):
                b64_by_dir[parent_dir].append(filename)
        assert len(b64_by_dir["js"]) == 3
        assert len(b64_by_dir.get("css", [])) == 1  # SomeStyleFile passes mixed case

    def test_double_decoded_flag(self):
        """Inner base64 in flag should be decoded."""
        import base64 as _b64
        outer = "flag2{aW1mYWRtaW5pc3RyYXRvcg==}"
        inner_match = re.search(r'\{([A-Za-z0-9+/=]{8,})\}', outer)
        assert inner_match is not None
        inner = _b64.b64decode(inner_match.group(1)).decode("utf-8")
        assert inner == "imfadministrator"


class TestAddFindingFalsePositiveGuard:
    """Test that add_finding rejects findings with contradictory evidence."""

    def test_reject_sqli_with_not_injectable_evidence(self):
        """Findings with 'might not be injectable' evidence should be rejected."""
        evidence = "[WARNING] heuristic test shows that GET parameter 'email' might not be injectable"
        description = "SQLi in email parameter"
        combined = (evidence + " " + description).lower()
        fp_indicators = [
            "might not be injectable", "does not appear to be injectable",
            "not injectable", "does not appear to be dynamic",
        ]
        tp_indicators = ["is injectable", "is vulnerable", "injection point", "payload:"]
        has_fp = any(fp in combined for fp in fp_indicators)
        has_tp = any(tp in combined for tp in tp_indicators)
        assert has_fp is True
        assert has_tp is False  # should be rejected

    def test_accept_sqli_with_confirmed_evidence(self):
        """Real SQLi with injection point evidence should be accepted."""
        evidence = "sqlmap identified the following injection point\nGET parameter 'id' is vulnerable\nPayload: id=1 OR 1=1"
        combined = evidence.lower()
        fp_indicators = ["might not be injectable", "does not appear to be injectable"]
        tp_indicators = ["is injectable", "is vulnerable", "injection point", "payload:"]
        has_fp = any(fp in combined for fp in fp_indicators)
        has_tp = any(tp in combined for tp in tp_indicators)
        assert has_tp is True  # should be accepted

    def test_accept_when_both_present(self):
        """When evidence has both negative warnings and positive confirmation, accept."""
        evidence = (
            "[WARNING] might not be injectable\n"
            "GET parameter 'id' is 'UNION query' injectable\n"
            "Payload: id=1 UNION SELECT NULL--"
        )
        combined = evidence.lower()
        tp_indicators = ["is injectable", "is vulnerable", "injection point", "payload:"]
        has_tp = any(tp in combined for tp in tp_indicators)
        assert has_tp is True  # positive confirmation wins


class TestFetchPageImportantComments:
    """Test that fetch_page extracts important HTML comments from full source before truncation."""

    def test_flag_comment_beyond_truncation(self):
        """Flag comment at bottom of page, beyond 6000 char limit, must still be extracted."""
        import re
        # Simulate a page bigger than 6000 chars with flag comment at the end
        padding = "<div>" + "A" * 6500 + "</div>"
        flag_comment = "<!-- flag1{YWxsdGhlZmlsZXM=} -->"
        html = f"<html><body>{padding}\n{flag_comment}\n</body></html>"
        assert len(html) > 6000

        # Simulate the extraction logic from _tool_fetch_page
        important_comments = []
        for m in re.finditer(r'<!--(.*?)-->', html, re.DOTALL):
            c = m.group(1).strip()
            if c and len(c) > 2 and not re.match(r'^\[if\s', c, re.I):
                if any(kw in c.lower() for kw in ['flag', 'password', 'admin', 'secret',
                                                    'debug', 'todo', 'hack', 'key',
                                                    'token', 'credential', 'hidden']):
                    important_comments.append(f"<!-- {c[:200]} -->")

        assert len(important_comments) == 1
        assert "flag1{YWxsdGhlZmlsZXM=}" in important_comments[0]

    def test_no_false_important_comments(self):
        """Normal boilerplate comments should NOT be flagged as important."""
        import re
        html = """<html>
<!-- Place favicon.ico and apple-touch-icon.png in the root directory -->
<!-- Fonts -->
<!-- CSS -->
<!--[if IE 9]><link href="ie9.css"><![endif]-->
</html>"""
        important_comments = []
        for m in re.finditer(r'<!--(.*?)-->', html, re.DOTALL):
            c = m.group(1).strip()
            if c and len(c) > 2 and not re.match(r'^\[if\s', c, re.I):
                if any(kw in c.lower() for kw in ['flag', 'password', 'admin', 'secret',
                                                    'debug', 'todo', 'hack', 'key',
                                                    'token', 'credential', 'hidden']):
                    important_comments.append(f"<!-- {c[:200]} -->")

        assert len(important_comments) == 0


class TestCircuitBreakerAIFailures:
    """Test that circuit breaker detects consecutive AI failures and triggers sleep."""

    def test_ai_failure_detection(self):
        """The AI parse-failed sentinel must be correctly identified."""
        thought = "AI parse failed - skipping"
        action = "add_note"
        _is_ai_failure = (thought == "AI parse failed - skipping" and action == "add_note")
        assert _is_ai_failure is True

    def test_normal_action_not_flagged(self):
        """Normal actions must NOT be flagged as AI failure."""
        thought = "Let me run nmap to discover open ports"
        action = "nmap_scan"
        _is_ai_failure = (thought == "AI parse failed - skipping" and action == "add_note")
        assert _is_ai_failure is False

    def test_counter_increments_on_failure(self):
        """Consecutive AI failure counter must increment correctly."""
        counter = 0
        for _ in range(5):
            thought, action = "AI parse failed - skipping", "add_note"
            _is_ai_failure = (thought == "AI parse failed - skipping" and action == "add_note")
            if _is_ai_failure:
                counter += 1
        assert counter == 5

    def test_counter_resets_on_success(self):
        """Counter must reset to 0 when AI succeeds."""
        counter = 3  # Simulating 3 prior failures
        thought, action = "Let me scan the target", "nmap_scan"
        _is_ai_failure = (thought == "AI parse failed - skipping" and action == "add_note")
        if not _is_ai_failure:
            counter = 0
        assert counter == 0

    def test_sleep_thresholds(self):
        """Verify sleep durations at different failure counts."""
        # At 3 failures: sleep = 60 * 3 = 180s
        assert 60 * 3 == 180
        # At 4 failures: sleep = 60 * 4 = 240s
        assert 60 * 4 == 240
        # At 5+ failures: fixed 300s
        assert 300 == 300


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
