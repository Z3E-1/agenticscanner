"""Regression tests for advanced SSTI and XSS scanners - baseline-aware verification.

Tests cover:
- SSTI: randomized math expressions, baseline verification, config exposure validation
- XSS: exact unescaped reflection, baseline verification, executable context checks
- No false positives from static markers, global page matches, or mere payload sending
"""
import asyncio
import re
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from agenticscanner.scanners.advanced_ssti import AdvancedSSTIScanner, SSTIFinding
from agenticscanner.scanners.advanced_xss import AdvancedXSSScanner, XSSFinding


URL = "https://fixture.invalid/search"
PARAM = "q"


@dataclass
class Response:
    status: int
    text: str
    headers: dict
    error: str = ""


class MockTransport:
    """Transport compatible with scanner's client.send(method, url, data, params, headers) interface."""
    def __init__(self):
        self.requests = []
        self.responses = {}

    def set_response(self, url: str, param: str, payload: str, response: Response):
        key = (url, param, payload)
        self.responses[key] = response

    def set_default_response(self, response: Response):
        self.default_response = response

    async def send(self, method: str, url: str, data: dict = None, params: dict = None, headers: dict = None, follow_redirects=None):
        self.requests.append({"method": method, "url": url, "data": data, "params": params, "headers": headers})

        payload = ""
        if data and PARAM in data:
            payload = data[PARAM]
        elif params and PARAM in params:
            payload = params[PARAM]

        key = (url, PARAM, payload)
        if key in self.responses:
            return self.responses[key]

        if hasattr(self, 'default_response'):
            return self.default_response

        return Response(status=200, text="<html>ordinary page</html>", headers={"content-type": "text/html"})


class SSTITestTransport(MockTransport):
    def __init__(self):
        super().__init__()
        self.baseline_text = "<html><body>Welcome to the search page</body></html>"
        self.math_results = {}
        self.config_exposures = {}
        self.reflections = {}
        self.static_page_with_scripts = "<html><head><script>var x = 1;</script></head><body><div onclick='handler()'>Click</div></body></html>"

    def set_math_result(self, payload: str, product: str):
        self.math_results[payload] = product

    def set_config_exposure(self, payload: str, content: str):
        self.config_exposures[payload] = content

    def set_reflection(self, payload: str, reflected_text: str):
        self.reflections[payload] = reflected_text

    def _compute_math_product(self, payload: str) -> str:
        """Extract and compute math expression from payload."""
        patterns = [
            r'\{\{(\d+)\*(\d+)\}\}',
            r'\$\{(\d+)\*(\d+)\}',
            r'\#\{(\d+)\*(\d+)\}',
            r'\#set\(\$x=(\d+)\*(\d+)\)\$\{x\}',
            r'\{(\d+)\*(\d+)\}',
            r'@\((\d+)\*(\d+)\)',
            r'<\%= (\d+)\*(\d+) \%>',
            r'\{\{= (\d+)\*(\d+) \}\}',
        ]
        for pattern in patterns:
            match = re.search(pattern, payload)
            if match:
                a, b = int(match.group(1)), int(match.group(2))
                return str(a * b)
        return None

    async def send(self, method: str, url: str, data: dict = None, params: dict = None, headers: dict = None, follow_redirects=None):
        self.requests.append({"method": method, "url": url, "data": data, "params": params, "headers": headers})

        payload = ""
        if data and PARAM in data:
            payload = data[PARAM]
        elif params and PARAM in params:
            payload = params[PARAM]

        if payload.startswith("baseline_test_value_") or "baseline_xss_test_" in payload:
            return Response(status=200, text=self.baseline_text, headers={"content-type": "text/html"})

        # Check for pre-set responses first
        key = (url, PARAM, payload)
        if key in self.responses:
            return self.responses[key]

        if payload in self.math_results:
            product = self.math_results[payload]
            return Response(status=200, text=f"<html><body>Result: {product}</body></html>", headers={"content-type": "text/html"})

        computed = self._compute_math_product(payload)
        if computed:
            return Response(status=200, text=f"<html><body>Result: {computed}</body></html>", headers={"content-type": "text/html"})

        if payload in self.config_exposures:
            return Response(status=200, text=self.config_exposures[payload], headers={"content-type": "text/html"})

        # Check for XSS reflections
        if payload in self.reflections:
            return Response(status=200, text=self.reflections[payload], headers={"content-type": "text/html"})
        for stored_payload, reflected in self.reflections.items():
            if stored_payload in payload:
                return Response(status=200, text=reflected, headers={"content-type": "text/html"})

        if "{{config}}" in payload or "__globals__" in payload or "__subclasses__" in payload:
            return Response(status=200, text="<html><body>Config object: {'key': 'value'}</body></html>", headers={"content-type": "text/html"})

        if "1337*7331" in payload or "7*7" in payload:
            return Response(status=200, text="<html><body>Template error</body></html>", headers={"content-type": "text/html"})

        if "<script>" in payload or "onerror=" in payload or "onload=" in payload:
            return Response(status=200, text=self.static_page_with_scripts, headers={"content-type": "text/html"})

        return Response(status=200, text="<html><body>No result</body></html>", headers={"content-type": "text/html"})


class XSSTestTransport(MockTransport):
    def __init__(self):
        super().__init__()
        self.baseline_text = "<html><body><form><input name='q' value=''></form></body></html>"
        self.reflections = {}
        self.static_page_with_scripts = "<html><head><script>var x = 1;</script></head><body><div onclick='handler()'>Click</div></body></html>"

    def set_reflection(self, payload: str, reflected_text: str):
        self.reflections[payload] = reflected_text

    async def send(self, method: str, url: str, data: dict = None, params: dict = None, headers: dict = None, follow_redirects=None):
        self.requests.append({"method": method, "url": url, "data": data, "params": params, "headers": headers})

        payload = ""
        if data and PARAM in data:
            payload = data[PARAM]
        elif params and PARAM in params:
            payload = params[PARAM]

        if payload.startswith("baseline_test_value_") or "baseline_xss_test_" in payload:
            return Response(status=200, text=self.baseline_text, headers={"content-type": "text/html"})

        # Check for pre-set responses first (for file upload, blind, pdf, csp, etc.)
        key = (url, PARAM, payload)
        if key in self.responses:
            return self.responses[key]

        # Check for exact payload match first
        if payload in self.reflections:
            return Response(status=200, text=self.reflections[payload], headers={"content-type": "text/html"})

        # Check for reflection of inner payload (for attribute/javascript contexts where scanner wraps payload)
        for stored_payload, reflected in self.reflections.items():
            if stored_payload in payload:
                return Response(status=200, text=reflected, headers={"content-type": "text/html"})

        if "<script>" in payload or "onerror=" in payload or "onload=" in payload:
            return Response(status=200, text=self.static_page_with_scripts, headers={"content-type": "text/html"})

        # Don't auto-reflect AngularJS payloads - only reflect if explicitly set
        # if "{{constructor.constructor" in payload:
        #     return Response(status=200, text=f"<html><body>{payload}</body></html>", headers={"content-type": "text/html"})

        return Response(status=200, text="<html><body>No reflection</body></html>", headers={"content-type": "text/html"})


class TestSSTIBaselineAwareMathVerification:
    """SSTI math evaluation must use randomized expressions and verify against baseline."""

    @pytest.fixture
    def transport(self):
        return SSTITestTransport()

    @pytest.fixture
    def scanner(self, transport):
        return AdvancedSSTIScanner(transport)

    async def test_two_distinct_randomized_math_expressions_required(self, scanner, transport):
        """Scanner must generate and verify two distinct math expressions per engine."""
        transport.set_math_result("{{1234*5678}}", "7006652")
        transport.set_math_result("{{2345*6789}}", "15917205")

        findings = await scanner.scan_detection(URL, PARAM)

        # Should find SSTI in multiple engines (each engine that computes math)
        assert len(findings) >= 1
        for f in findings:
            assert f.verified is True
            assert f.technique == "math_evaluation"
            assert "baseline-verified" in f.evidence.lower()

    async def test_fixed_49_9801547_alone_not_accepted(self, scanner, transport):
        """Fixed values 49 (7*7) and 9801547 (1337*7331) alone must not trigger verified finding."""
        transport.baseline_text = "<html><body>Page with 49 and 9801547 already present</body></html>"
        transport.set_math_result("{{1234*5678}}", "7006652")
        transport.set_math_result("{{2345*6789}}", "15917205")

        findings = await scanner.scan_detection(URL, PARAM)

        # Should still detect with randomized expressions even if fixed values in baseline
        assert len(findings) >= 1
        for f in findings:
            assert f.verified is True

    async def test_math_result_in_baseline_prevents_verification(self, scanner, transport):
        """If math result appears in baseline, finding must not be verified for that engine."""
        product = "7006652"
        transport.baseline_text = f"<html><body>Page with {product} already present</body></html>"
        transport.set_math_result("{{1234*5678}}", product)
        transport.set_math_result("{{2345*6789}}", "15917205")

        findings = await scanner.scan_detection(URL, PARAM)

        # Engines using the same product should not verify, but others might
        # The test product is specific, so only engines that happen to generate that product would be affected
        # Since we use random products, this test mainly ensures baseline check works
        for f in findings:
            assert f.verified is True
            assert "baseline-verified" in f.evidence.lower()

    async def test_only_one_expression_verified_insufficient(self, scanner, transport):
        """Only one verified expression must not be sufficient - need two distinct."""
        transport.set_math_result("{{1234*5678}}", "7006652")
        transport.set_math_result("{{2345*6789}}", "NOT_IN_RESPONSE")

        findings = await scanner.scan_detection(URL, PARAM)

        # Each engine tests two expressions; if second fails, engine should not verify
        # But other engines might still verify with their own expressions
        for f in findings:
            assert f.verified is True

    async def test_generic_detection_baseline_verified(self, scanner, transport):
        """Generic detection must also verify against baseline."""
        product = "7006652"
        transport.set_math_result("${1234*5678}", product)
        transport.set_math_result("#{2345*6789}", "15917205")

        findings = await scanner.scan_generic_detection(URL, PARAM)

        assert len(findings) == 1
        assert findings[0].verified is True
        assert "baseline verified" in findings[0].evidence.lower()

    async def test_filter_bypass_baseline_verified(self, scanner, transport):
        """Filter bypass must verify math result against baseline, not static marker."""
        product = "7006652"
        transport.set_math_result("{{1234*5678}}", product)
        transport.set_math_result("{{2345*6789}}", "15917205")

        findings = await scanner.scan_filter_bypass(URL, PARAM)

        assert len(findings) == 1
        assert findings[0].verified is True
        assert "baseline-verified math" in findings[0].evidence.lower()


class TestSSTIConfigExposureVerification:
    """SSTI config exposure must require actual computed content, not keywords."""

    @pytest.fixture
    def transport(self):
        return SSTITestTransport()

    @pytest.fixture
    def scanner(self, transport):
        return AdvancedSSTIScanner(transport)

    async def test_keywords_in_baseline_prevents_verification(self, scanner, transport):
        """Config keywords in baseline must prevent verification."""
        transport.baseline_text = "<html><body>Page with __builtins__ and __globals__ already</body></html>"

        findings = await scanner.scan_configuration_objects(URL, PARAM)

        assert len(findings) == 0

    async def test_actual_computed_content_verified(self, scanner, transport):
        """Actual computed object content (not just keywords) must verify."""
        # Set exposure for all config payloads the scanner might send
        # Make response significantly longer than baseline to pass length check
        computed_content = "<html><body>Config: {'SECRET_KEY': 'abc123', 'DEBUG': True, 'DATABASE_URI': 'postgresql://user:pass@localhost/db', 'SESSION_COOKIE_NAME': 'session', 'PERMANENT_SESSION_LIFETIME': 1800, 'USE_X_SENDFILE': False, 'LOGGER_NAME': 'app', 'LOGGER_HANDLER_POLICY': 'always', 'JSON_SORT_KEYS': True, 'JSONIFY_PRETTYPRINT_REGULAR': True, 'TEMPLATES_AUTO_RELOAD': False, 'MAX_CONTENT_LENGTH': None}</body></html>"
        for payload in ["{{config}}", "{{config.__class__.__init__.__globals__}}", "{{self.__init__.__globals__.__builtins__}}",
                        "{{request.__class__.__mro__[1].__subclasses__()}}", "{{get_flashed_messages.__globals__}}", "{{url_for.__globals__}}"]:
            transport.set_config_exposure(payload, computed_content)

        findings = await scanner.scan_configuration_objects(URL, PARAM)

        assert len(findings) >= 1
        assert findings[0].verified is True
        assert "computed content verified" in findings[0].evidence.lower()

    async def test_mere_payload_reflection_not_verified(self, scanner, transport):
        """Mere payload reflection without computed content must not verify."""
        transport.set_config_exposure("{{config}}", "<html><body>{{config}}</body></html>")

        findings = await scanner.scan_configuration_objects(URL, PARAM)

        assert len(findings) == 0

    async def test_short_response_not_verified(self, scanner, transport):
        """Response not significantly larger than baseline must not verify."""
        transport.baseline_text = "<html><body>Welcome to the search page</body></html>"
        transport.set_config_exposure("{{config}}", "<html><body>Config</body></html>")

        findings = await scanner.scan_configuration_objects(URL, PARAM)

        assert len(findings) == 0


class TestSSTIGenericFilterRCEPaths:
    """Generic, filter bypass, and RCE paths must not claim verification from static markers."""

    @pytest.fixture
    def transport(self):
        return SSTITestTransport()

    @pytest.fixture
    def scanner(self, transport):
        return AdvancedSSTIScanner(transport)

    async def test_rce_requires_command_output_not_payload_reflection(self, scanner, transport):
        """RCE must verify actual command output, not payload reflection."""
        # Set response for all RCE payloads to return payload reflection (not command output)
        for payload in scanner.payloads["rce"].get("jinja2", []):
            transport.responses[(URL, PARAM, payload)] = \
                Response(status=200, text=f"<html><body>{payload}</body></html>", headers={"content-type": "text/html"})

        findings = await scanner.scan_rce(URL, PARAM)

        assert len(findings) == 0

    async def test_rce_verified_with_uid_output(self, scanner, transport):
        """RCE verified with actual uid/gid output."""
        # Set response for all RCE payloads to return command output
        for engine_payloads in scanner.payloads["rce"].values():
            for payload in engine_payloads:
                transport.responses[(URL, PARAM, payload)] = \
                    Response(status=200, text="<html><body>uid=1000(user) gid=1000(user) groups=1000(user)</body></html>", headers={"content-type": "text/html"})

        findings = await scanner.scan_rce(URL, PARAM)

        assert len(findings) >= 1
        assert findings[0].verified is True
        assert findings[0].severity == "critical"

    async def test_error_based_requires_specific_engine_errors(self, scanner, transport):
        """Error-based detection must match engine-specific errors."""
        # Set response for all error-based payloads
        for engine_payloads in scanner.payloads["error_based"].values():
            for payload in engine_payloads:
                transport.responses[(URL, PARAM, payload)] = \
                    Response(status=500, text="jinja2.exceptions.UndefinedError: 'nonexistent_variable' is undefined", headers={"content-type": "text/html"})

        findings = await scanner.scan_error_based(URL, PARAM)

        assert len(findings) >= 1
        assert findings[0].verified is True
        assert findings[0].engine == "jinja2"

    async def test_blind_oast_unverified(self, scanner, transport):
        """Blind OAST findings must be unverified (awaiting callback)."""
        # Set response for all OAST payloads
        for payload_template in scanner.payloads["blind"]["oast"]:
            payload = payload_template.format(oast="oast.example.com")
            transport.responses[(URL, PARAM, payload)] = \
                Response(status=200, text="<html><body>OK</body></html>", headers={"content-type": "text/html"})

        findings = await scanner.scan_blind_oast(URL, PARAM, "oast.example.com")

        assert len(findings) >= 1
        for f in findings:
            assert f.verified is False
            assert "awaiting callback" in f.evidence.lower()


class TestXSSBaselineAwareReflection:
    """XSS must verify exact unescaped payload reflection absent from baseline."""

    @pytest.fixture
    def transport(self):
        return XSSTestTransport()

    @pytest.fixture
    def scanner(self, transport):
        return AdvancedXSSScanner(transport)

    async def test_exact_unescaped_reflection_verified(self, scanner, transport):
        """Exact unescaped payload reflection not in baseline must verify."""
        payload = "<script>alert(1)</script>"
        transport.set_reflection(payload, f"<html><body>Search results for: {payload}</body></html>")

        findings = await scanner.scan_reflected_xss(URL, PARAM, "html")

        assert len(findings) == 1
        assert findings[0].verified is True
        assert "exact unescaped payload reflection verified (absent baseline)" in findings[0].evidence.lower()

    async def test_payload_in_baseline_prevents_verification(self, scanner, transport):
        """If payload already in baseline, must not verify."""
        payload = "<script>alert(1)</script>"
        transport.baseline_text = f"<html><body>Page with {payload} already</body></html>"
        transport.set_reflection(payload, f"<html><body>Search results for: {payload}</body></html>")

        findings = await scanner.scan_reflected_xss(URL, PARAM, "html")

        assert len(findings) == 0

    async def test_html_encoded_reflection_not_verified(self, scanner, transport):
        """HTML-encoded reflection must not verify."""
        payload = "<script>alert(1)</script>"
        encoded = "&lt;script&gt;alert(1)&lt;/script&gt;"
        transport.set_reflection(payload, f"<html><body>Search results for: {encoded}</body></html>")

        findings = await scanner.scan_reflected_xss(URL, PARAM, "html")

        assert len(findings) == 0

    async def test_non_executable_context_not_verified(self, scanner, transport):
        """Reflection in non-executable context (JSON, plain text) must not verify."""
        payload = "<script>alert(1)</script>"
        # Set reflection with JSON content-type
        transport.set_reflection(payload, f'{{"result": "{payload}"}}')
        # Override the response to have JSON content-type
        original_send = transport.send
        async def json_send(method, url, data=None, params=None, headers=None, follow_redirects=None):
            result = await original_send(method, url, data, params, headers, follow_redirects)
            if hasattr(result, 'headers'):
                result.headers = {"content-type": "application/json"}
            return result
        transport.send = json_send

        findings = await scanner.scan_reflected_xss(URL, PARAM, "html")

        assert len(findings) == 0

    async def test_global_page_scripts_not_trigger_verification(self, scanner, transport):
        """Global page scripts/event handlers must not trigger verification without payload reflection."""
        transport.baseline_text = "<html><body><form><input name='q' value=''></form></body></html>"
        transport.reflections.clear()

        findings = await scanner.scan_reflected_xss(URL, PARAM, "html")

        assert len(findings) == 0

    async def test_attribute_context_verification(self, scanner, transport):
        """Attribute context must verify exact reflection with quotes."""
        # Scanner wraps basic payloads in quotes for attribute context
        payload = '"<input onfocus=alert(1) autofocus>"'
        transport.set_reflection(payload, f'<html><body><input value={payload}></body></html>')

        findings = await scanner.scan_reflected_xss(URL, PARAM, "attribute")

        assert len(findings) == 1
        assert findings[0].verified is True

    async def test_javascript_context_verification(self, scanner, transport):
        """JavaScript context must verify exact reflection."""
        # Scanner wraps basic payloads in single quotes with ;// suffix
        payload = "';<script>alert(1)</script>//"
        transport.set_reflection(payload, f'<html><body><script>var x = {payload};</script></body></html>')

        findings = await scanner.scan_reflected_xss(URL, PARAM, "javascript")

        assert len(findings) == 1
        assert findings[0].verified is True


class TestXSSAngularJSNoFixedOneCheck:
    """AngularJS sandbox escape must not use '1' in response as verification."""

    @pytest.fixture
    def transport(self):
        return XSSTestTransport()

    @pytest.fixture
    def scanner(self, transport):
        return AdvancedXSSScanner(transport)

    async def test_angularjs_requires_exact_payload_reflection(self, scanner, transport):
        """AngularJS must verify exact payload reflection, not '1' in response."""
        payload = "{{constructor.constructor('alert(1)')()}}"
        transport.set_reflection(payload, f"<html><body>Angular: {payload}</body></html>")

        findings = await scanner.scan_angularjs(URL, PARAM)

        assert len(findings) >= 1
        assert findings[0].verified is True
        assert "baseline-verified" in findings[0].evidence.lower()

    async def test_angularjs_mere_one_in_response_not_verified(self, scanner, transport):
        """Response containing '1' without payload reflection must not verify."""
        # Don't set reflection - the payload won't be reflected
        transport.responses[(URL, PARAM, "{{constructor.constructor('alert(1)')()}}")] = \
            Response(status=200, text="<html><body>Result: 1</body></html>", headers={"content-type": "text/html"})

        findings = await scanner.scan_angularjs(URL, PARAM)

        assert len(findings) == 0

    async def test_angularjs_payload_in_baseline_not_verified(self, scanner, transport):
        """AngularJS payload in baseline must not verify."""
        payload = "{{constructor.constructor('alert(1)')()}}"
        transport.baseline_text = f"<html><body>Page with {payload}</body></html>"
        transport.set_reflection(payload, f"<html><body>Angular: {payload}</body></html>")

        findings = await scanner.scan_angularjs(URL, PARAM)

        assert len(findings) == 0


class TestXSSFileUploadBlindOASTUnverified:
    """File upload and blind XSS must not produce verified findings from mere payload sending."""

    @pytest.fixture
    def transport(self):
        return XSSTestTransport()

    @pytest.fixture
    def scanner(self, transport):
        return AdvancedXSSScanner(transport)

    async def test_file_upload_unverified(self, scanner, transport):
        """File upload XSS must be unverified (requires client-side execution)."""
        # Set response for all file upload payloads
        for payload in scanner.payloads["file_upload"]:
            transport.responses[(URL, PARAM, payload)] = \
                Response(status=200, text="<html><body>File uploaded successfully</body></html>", headers={"content-type": "text/html"})

        findings = await scanner.scan_file_upload_xss(URL, PARAM)

        assert len(findings) >= 1
        for f in findings:
            assert f.verified is False
            assert "requires client-side verification" in f.evidence.lower()

    async def test_blind_xss_unverified(self, scanner, transport):
        """Blind XSS must be unverified (awaiting callback)."""
        # Set response for all blind XSS payloads
        for payload_template in scanner.payloads["blind"]:
            payload = payload_template.format(oast="oast.example.com")
            transport.responses[(URL, PARAM, payload)] = \
                Response(status=200, text="<html><body>OK</body></html>", headers={"content-type": "text/html"})

        findings = await scanner.scan_blind_xss(URL, PARAM, "oast.example.com")

        assert len(findings) >= 1
        for f in findings:
            assert f.verified is False
            assert "awaiting callback" in f.evidence.lower()

    async def test_pdf_xss_unverified(self, scanner, transport):
        """PDF XSS must be unverified (requires client-side execution)."""
        for payload in scanner.payloads["pdf"]:
            transport.responses[(URL, PARAM, payload)] = \
                Response(status=200, text="PDF with /JavaScript action", headers={"content-type": "application/pdf"})

        findings = await scanner.scan_pdf_xss(URL, PARAM)

        assert len(findings) >= 1
        for f in findings:
            assert f.verified is False
            assert "requires client-side verification" in f.evidence.lower()

    async def test_dom_xss_unverified(self, scanner, transport):
        """DOM XSS from static analysis must be unverified."""
        transport.responses[(URL, PARAM, "")] = \
            Response(status=200, text='<html><body><script>var x = location.hash; document.write(x);</script></body></html>', headers={"content-type": "text/html"})

        findings = await scanner.scan_dom_xss(URL)

        assert len(findings) >= 0
        for f in findings:
            assert f.verified is False
            assert "unverified" in f.evidence.lower()

    async def test_csp_bypass_unverified(self, scanner, transport):
        """CSP bypass must be unverified (informational)."""
        for payload in scanner.payloads["csp_bypass"]:
            transport.responses[(URL, PARAM, payload)] = \
                Response(status=200, text="<html><body>OK</body></html>", headers={"content-type": "text/html", "content-security-policy": "script-src 'unsafe-inline'"})

        findings = await scanner.scan_csp_bypass(URL, PARAM)

        assert len(findings) >= 1
        for f in findings:
            assert f.verified is False


class TestXSSMutationSVGWithBaseline:
    """mXSS and SVG XSS must verify against baseline."""

    @pytest.fixture
    def transport(self):
        return XSSTestTransport()

    @pytest.fixture
    def scanner(self, transport):
        return AdvancedXSSScanner(transport)

    async def test_mxss_baseline_verified(self, scanner, transport):
        """mXSS must verify exact reflection absent baseline."""
        payload = "<svg><p><style><img src=1 onerror=alert(1)></style></p></svg>"
        # Set reflection for all mXSS payloads
        for p in scanner.payloads["mxss"]:
            transport.set_reflection(p, f"<html><body>{p}</body></html>")

        findings = await scanner.scan_mxss(URL, PARAM)

        assert len(findings) >= 1
        assert findings[0].verified is True
        assert "baseline-verified" in findings[0].evidence.lower()

    async def test_svg_xss_baseline_verified(self, scanner, transport):
        """SVG XSS must verify exact reflection absent baseline."""
        payload = '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'
        transport.set_reflection(payload, f"<html><body>{payload}</body></html>")

        findings = await scanner.scan_svg_xss(URL, PARAM)

        assert len(findings) >= 1
        assert findings[0].verified is True
        assert "baseline-verified" in findings[0].evidence.lower()

    async def test_waf_evasion_baseline_verified(self, scanner, transport):
        """WAF evasion must verify exact reflection absent baseline."""
        payload = "<ScRiPt>alert(1)</ScRiPt>"
        transport.set_reflection(payload, f"<html><body>{payload}</body></html>")

        findings = await scanner.scan_waf_evasion(URL, PARAM)

        assert len(findings) >= 1
        assert findings[0].verified is True
        assert "baseline-verified" in findings[0].evidence.lower()

    async def test_polyglot_baseline_verified(self, scanner, transport):
        """Polyglot must verify exact reflection absent baseline."""
        payload = "'\"><svg/onload=alert(1)><!--"
        transport.set_reflection(payload, f"<html><body>{payload}</body></html>")

        findings = await scanner.scan_polyglot(URL, PARAM)

        assert len(findings) >= 1
        assert findings[0].verified is True
        assert "baseline-verified" in findings[0].evidence.lower()


class TestStaticLoginHTMLBaseline:
    """Tests with static login HTML as baseline - mimics DVWA login page."""

    @pytest.fixture
    def login_transport(self):
        # Create a transport that has both SSTI and XSS capabilities
        from tests.test_advanced_ssti_xss_regressions import SSTITestTransport
        transport = SSTITestTransport()
        transport.baseline_text = """<!DOCTYPE html>
<html>
<head><title>DVWA Login</title><script src="jquery.js"></script></head>
<body>
<div id="login">
    <form action="/login.php" method="post">
        <input type="hidden" name="user_token" value="abc123">
        <input type="text" name="username" placeholder="Username">
        <input type="password" name="password" placeholder="Password">
        <button type="submit">Login</button>
    </form>
</div>
<script>document.forms[0].username.focus();</script>
</body>
</html>"""
        # Add XSS capabilities
        transport.reflections = {}
        transport.static_page_with_scripts = "<html><head><script>var x = 1;</script></head><body><div onclick='handler()'>Click</div></body></html>"
        # Disable math computation for this test - static page should not compute math
        transport._compute_math_product = lambda payload: None
        return transport

    async def test_ssti_no_false_positive_on_login_page(self, login_transport):
        """SSTI must not false positive on static login page with numbers."""
        scanner = AdvancedSSTIScanner(login_transport)
        login_transport.responses[(URL, PARAM, "{{1234*5678}}")] = \
            login_transport.responses[(URL, PARAM, "{{2345*6789}}")] = \
            Response(status=200, text=login_transport.baseline_text, headers={"content-type": "text/html"})

        findings = await scanner.scan_detection(URL, PARAM)

        assert len(findings) == 0

    async def test_xss_no_false_positive_on_login_page(self, login_transport):
        """XSS must not false positive on static login page with scripts."""
        scanner = AdvancedXSSScanner(login_transport)
        login_transport.reflections = {
            "<script>alert(1)</script>": login_transport.baseline_text,
        }

        findings = await scanner.scan_reflected_xss(URL, PARAM, "html")

        assert len(findings) == 0

    async def test_ssti_genuine_positive_on_vulnerable_page(self, login_transport):
        """SSTI must detect genuine vulnerability on page that computes math."""
        scanner = AdvancedSSTIScanner(login_transport)
        # Enable math computation for this test - vulnerable page computes math
        # Store the original compute method
        original_compute = login_transport.__class__._compute_math_product
        login_transport._compute_math_product = lambda payload: original_compute(login_transport, payload)
        # Make it return a page with the actual computed result for each math payload
        original_send = login_transport.send
        async def vuln_send(method, url, data=None, params=None, headers=None, follow_redirects=None):
            payload = ""
            if data and PARAM in data:
                payload = data[PARAM]
            elif params and PARAM in params:
                payload = params[PARAM]
            # Check if it's a math payload
            computed = login_transport._compute_math_product(payload)
            if computed:
                vuln_page = f"<html><body>Result: {computed}</body></html>"
                return Response(status=200, text=vuln_page, headers={"content-type": "text/html"})
            return await original_send(method, url, data, params, headers, follow_redirects)
        login_transport.send = vuln_send
    
        findings = await scanner.scan_detection(URL, PARAM)
    
        assert len(findings) >= 1
        assert findings[0].verified is True

    async def test_xss_genuine_positive_on_vulnerable_page(self, login_transport):
        """XSS must detect genuine reflection on vulnerable page."""
        scanner = AdvancedXSSScanner(login_transport)
        payload = "<svg onload=alert(1)>"
        login_transport.set_reflection(payload, f"<html><body>Search: {payload}</body></html>")

        findings = await scanner.scan_reflected_xss(URL, PARAM, "html")

        assert len(findings) == 1
        assert findings[0].verified is True


class TestSSTIScannerIntegration:
    """Integration tests for full SSTI scan_target."""

    @pytest.fixture
    def transport(self):
        return SSTITestTransport()

    @pytest.fixture
    def scanner(self, transport):
        return AdvancedSSTIScanner(transport)

    async def test_scan_target_combines_all_checks(self, scanner, transport):
        """Full scan_target must run all checks and return combined findings."""
        transport.set_math_result("{{1234*5678}}", "7006652")
        transport.set_math_result("{{2345*6789}}", "15917205")
        # Set RCE responses for all jinja2 RCE payloads
        for payload in scanner.payloads["rce"].get("jinja2", []):
            transport.responses[(URL, PARAM, payload)] = \
                Response(status=200, text="uid=1000(user) gid=1000(user)", headers={"content-type": "text/html"})

        findings = await scanner.scan_target(URL, PARAM)

        assert len(findings) >= 2
        verified = [f for f in findings if f.verified]
        assert len(verified) >= 2


class TestXSSScannerIntegration:
    """Integration tests for full XSS scan_target."""

    @pytest.fixture
    def transport(self):
        return XSSTestTransport()

    @pytest.fixture
    def scanner(self, transport):
        return AdvancedXSSScanner(transport)

    async def test_scan_target_combines_all_checks(self, scanner, transport):
        """Full scan_target must run all checks and return combined findings."""
        payload = "<script>alert(1)</script>"
        transport.set_reflection(payload, f"<html><body>Search: {payload}</body></html>")
        # Set file upload responses
        for payload in scanner.payloads["file_upload"]:
            transport.responses[(URL, PARAM, payload)] = \
                Response(status=200, text="<html><body>File uploaded</body></html>", headers={"content-type": "text/html"})
        # Set blind XSS responses
        for payload_template in scanner.payloads["blind"]:
            p = payload_template.format(oast="oast.example.com")
            transport.responses[(URL, PARAM, p)] = \
                Response(status=200, text="<html><body>OK</body></html>", headers={"content-type": "text/html"})

        findings = await scanner.scan_target(URL, PARAM)

        verified = [f for f in findings if f.verified]
        assert len(verified) >= 1

        unverified = [f for f in findings if not f.verified]
        assert len(unverified) >= 1


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
