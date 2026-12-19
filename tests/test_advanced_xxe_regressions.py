"""Regression tests for Advanced XXE scanner (agenticscanner.scanners.advanced_xxe).

These tests verify the fix for false positives on normal HTML/XML content:
- Generic <?xml and <!DOCTYPE declarations must never prove XXE
- Baseline subtraction: indicators must be ABSENT from baseline to confirm
- True positives (actual file/command content) must still be detected
- No duplicate findings for same technique/param
- Unverified OAST attempts not reported as confirmed
"""
import asyncio
import base64
import pytest

from agenticscanner.scanners.advanced_xxe import AdvancedXXEScanner, XXEFinding, scan_advanced_xxe


PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "[extensions]\n[fonts]\n[mci extensions]\n"
PHP_SOURCE = "<?php echo 'hello'; ?>"
PROC_ENVIRON = "PATH=/usr/bin HOME=/root USER=root SHELL=/bin/bash"
PROC_VERSION = "Linux version 5.15.0 gcc version 11.2.0"
ID_OUTPUT = "uid=33(www-data) gid=33(www-data) groups=33(www-data)"


class MockResponse:
    def __init__(self, status=200, text="", headers=None, error=None):
        self.status = status
        self.text = text
        self.headers = headers or {}
        self.error = error


class MockClient:
    """Mock HTTP client that returns predefined responses based on request content."""
    
    def __init__(self, responses: dict):
        """
        responses: dict mapping (payload_substring, content_type) -> MockResponse
        Special keys:
        - "baseline" -> baseline response (empty payload)
        - "default" -> fallback for unmatched requests
        """
        self.responses = responses
        self.requests = []
    
    async def send(self, method="POST", url="", body="", data=None, headers=None):
        self.requests.append({"method": method, "url": url, "body": body, "data": data, "headers": headers})
        
        # Extract payload from body or data dict
        payload_text = body or ""
        if data:
            for v in data.values():
                if isinstance(v, str):
                    payload_text += v
        
        # Check for payload-specific responses first
        content_type = headers.get("Content-Type", "") if headers else ""
        for key, resp in self.responses.items():
            if key == "baseline" or key == "default":
                continue
            payload_substr, ct = key
            if payload_substr in payload_text and (not ct or ct in content_type):
                return resp
        
        # Check for baseline (empty payload)
        if not payload_text and "baseline" in self.responses:
            return self.responses["baseline"]
        
        # Default
        return self.responses.get("default", MockResponse())


def run_async(coro):
    """Helper to run async test functions."""
    return asyncio.run(coro)


class TestAdvancedXXEBaselineSubtraction:
    """Tests for baseline subtraction - indicators must be absent from baseline."""
    
    def test_classic_xxe_no_fp_on_html_with_xml_declaration(self):
        """HTML page with <?xml and <!DOCTYPE must not trigger XXE."""
        client = MockClient({
            "baseline": MockResponse(text="<!DOCTYPE html><html><?xml version='1.0'?><body>Login</body></html>"),
            ("file:///etc/passwd", "application/xml"): MockResponse(text="<!DOCTYPE html><html><?xml version='1.0'?><body>Login</body></html>"),
            ("file:///c:/windows/win.ini", "application/xml"): MockResponse(text="<!DOCTYPE html><html><?xml version='1.0'?><body>Login</body></html>"),
            "default": MockResponse(text="<!DOCTYPE html><html><?xml version='1.0'?><body>Login</body></html>"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/login", "xml"))
        assert findings == [], "Generic XML/HTML declarations must not trigger XXE"
    
    def test_classic_xxe_no_fp_when_passwd_already_in_baseline(self):
        """If baseline already contains /etc/passwd content, must not report XXE."""
        client = MockClient({
            "baseline": MockResponse(text=f"Documentation: {PASSWD}"),
            ("file:///etc/passwd", "application/xml"): MockResponse(text=f"Response: {PASSWD}"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "xml"))
        assert findings == [], "Signatures already in baseline must suppress XXE"
    
    def test_classic_xxe_confirms_when_passwd_absent_from_baseline(self):
        """Must confirm XXE when /etc/passwd appears in response but not baseline."""
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            ("file:///etc/passwd", "application/xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "xml"))
        assert len(findings) == 1
        assert findings[0].verified is True
        assert findings[0].technique == "classic_file_read"
        assert "/etc/passwd" in findings[0].evidence
    
    def test_classic_xxe_confirms_winini_absent_from_baseline(self):
        """Must confirm XXE when win.ini appears in response but not baseline."""
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            ("file:///C:/Windows/win.ini", "application/xml"): MockResponse(text=f"<response>{WININI}</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "xml"))
        # deduplicate within scan method - should only have 1 finding for classic_file_read
        classic_findings = [f for f in findings if f.technique == "classic_file_read"]
        assert len(classic_findings) == 1
        assert classic_findings[0].verified is True
        assert "win.ini" in classic_findings[0].evidence
    
    def test_classic_xxe_confirms_proc_environ_absent_from_baseline(self):
        """Must confirm XXE when /proc/self/environ appears in response but not baseline."""
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            ("file:///proc/self/environ", "application/xml"): MockResponse(text=f"<response>{PROC_ENVIRON}</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "xml"))
        assert len(findings) == 1
        assert findings[0].verified is True
        assert "/proc/self/environ" in findings[0].evidence
    
    def test_classic_xxe_confirms_proc_version_absent_from_baseline(self):
        """Must confirm XXE when /proc/version appears in response but not baseline."""
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            ("file:///proc/version", "application/xml"): MockResponse(text=f"<response>{PROC_VERSION}</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "xml"))
        assert len(findings) == 1
        assert findings[0].verified is True
        assert "/proc/version" in findings[0].evidence
    
    def test_classic_xxe_confirms_php_source_absent_from_baseline(self):
        """Must confirm XXE when PHP source appears in response but not baseline.
        
        Note: classic_file_read payloads don't include PHP file paths by default.
        This test simulates a custom payload that reads a PHP file.
        """
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            # Use /proc/self/environ which is in classic_file_read payloads
            ("file:///proc/self/environ", "application/xml"): MockResponse(text=f"<response>{PHP_SOURCE}</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "xml"))
        # deduplicate within scan method
        classic_findings = [f for f in findings if f.technique == "classic_file_read"]
        assert len(classic_findings) == 1
        assert classic_findings[0].verified is True
        assert "PHP source" in classic_findings[0].evidence


class TestAdvancedXXEPhpFilter:
    """Tests for php://filter base64 disclosure."""
    
    def test_php_filter_no_fp_when_b64_blob_in_baseline(self):
        """Base64 blob in baseline (e.g., reflected payload) must not trigger."""
        passwd_b64 = base64.b64encode(PASSWD.encode()).decode()
        client = MockClient({
            "baseline": MockResponse(text=f"<response>{passwd_b64}</response>"),
            ("base64", "application/xml"): MockResponse(text=f"<response>{passwd_b64}</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "xml"))
        assert findings == [], "Base64 blob already in baseline must not trigger"
    
    def test_php_filter_confirms_when_b64_absent_from_baseline(self):
        """Must confirm when decoded base64 reveals file content absent from baseline."""
        passwd_b64 = base64.b64encode(PASSWD.encode()).decode()
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            ("base64", "application/xml"): MockResponse(text=f"<response>{passwd_b64}</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "xml"))
        assert len(findings) == 1
        assert findings[0].technique == "php_filter"
        assert findings[0].verified is True
        assert "php://filter" in findings[0].evidence.lower()


class TestAdvancedXXEParameterEntity:
    """Tests for parameter entity XXE (bypass filters)."""
    
    def test_parameter_entity_no_fp_on_html_with_doctype(self):
        """HTML with DOCTYPE must not trigger parameter entity XXE."""
        client = MockClient({
            "baseline": MockResponse(text="<!DOCTYPE html><html><body>Login</body></html>"),
            ("ENTITY %", "application/xml"): MockResponse(text="<!DOCTYPE html><html><body>Login</body></html>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_parameter_entity("http://test/login", "xml"))
        assert findings == [], "Generic DOCTYPE must not trigger parameter entity XXE"
    
    def test_parameter_entity_confirms_when_passwd_absent_from_baseline(self):
        """Must confirm when file content appears in response but not baseline."""
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            ("ENTITY %", "application/xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_parameter_entity("http://test/xml", "xml"))
        assert len(findings) == 1
        assert findings[0].technique == "parameter_entity"
        assert findings[0].verified is True


class TestAdvancedXXEXInclude:
    """Tests for XInclude attacks."""
    
    def test_xinclude_no_fp_on_html(self):
        """Normal HTML must not trigger XInclude."""
        client = MockClient({
            "baseline": MockResponse(text="<html><body>Login</body></html>"),
            ("xi:include", "application/xml"): MockResponse(text="<html><body>Login</body></html>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_xinclude("http://test/login", "xml"))
        assert findings == [], "Normal HTML must not trigger XInclude"
    
    def test_xinclude_confirms_when_passwd_absent_from_baseline(self):
        """Must confirm XInclude when file content appears in response but not baseline."""
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            ("xi:include", "application/xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_xinclude("http://test/xml", "xml"))
        assert len(findings) == 1
        assert findings[0].technique == "xinclude"
        assert findings[0].verified is True


class TestAdvancedXXESvgXxe:
    """Tests for SVG XXE."""
    
    def test_svg_xxe_no_fp_on_svg_without_entities(self):
        """Benign SVG must not trigger XXE."""
        client = MockClient({
            "baseline": MockResponse(text='<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>', headers={"content-type": "image/svg+xml"}),
            ("ENTITY", "image/svg+xml"): MockResponse(text='<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>'),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_svg_xxe("http://test/upload", "file"))
        assert findings == [], "Benign SVG must not trigger XXE"
    
    def test_svg_xxe_confirms_when_passwd_absent_from_baseline(self):
        """Must confirm SVG XXE when file content appears in response but not baseline."""
        client = MockClient({
            "baseline": MockResponse(text='<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>'),
            ("ENTITY", "image/svg+xml"): MockResponse(text=f"<svg>{PASSWD}</svg>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_svg_xxe("http://test/upload", "file"))
        assert len(findings) == 1
        assert findings[0].technique == "svg_xxe"
        assert findings[0].verified is True


class TestAdvancedXXESoapXxe:
    """Tests for SOAP XXE."""
    
    def test_soap_xxe_no_fp_on_normal_soap(self):
        """Normal SOAP response must not trigger XXE."""
        client = MockClient({
            "baseline": MockResponse(text='<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Result>ok</Result></soap:Body></soap:Envelope>'),
            ("ENTITY", "text/xml"): MockResponse(text='<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Result>ok</Result></soap:Body></soap:Envelope>'),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_soap_xxe("http://test/soap", "xml"))
        assert findings == [], "Normal SOAP must not trigger XXE"
    
    def test_soap_xxe_confirms_when_passwd_absent_from_baseline(self):
        """Must confirm SOAP XXE when file content appears in response but not baseline."""
        client = MockClient({
            "baseline": MockResponse(text='<soap:Envelope><soap:Body><Result>ok</Result></soap:Body></soap:Envelope>'),
            ("ENTITY", "text/xml"): MockResponse(text=f"<soap:Envelope><soap:Body><Result>{PASSWD}</Result></soap:Body></soap:Envelope>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_soap_xxe("http://test/soap", "xml"))
        assert len(findings) == 1
        assert findings[0].technique == "soap_xxe"
        assert findings[0].verified is True


class TestAdvancedXXEXmlRpcXxe:
    """Tests for XML-RPC XXE."""
    
    def test_xmlrpc_xxe_no_fp_on_normal_xmlrpc(self):
        """Normal XML-RPC response must not trigger XXE."""
        client = MockClient({
            "baseline": MockResponse(text='<methodResponse><params><param><value><string>ok</string></value></param></params></methodResponse>'),
            ("ENTITY", "text/xml"): MockResponse(text='<methodResponse><params><param><value><string>ok</string></value></param></params></methodResponse>'),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_xmlrpc_xxe("http://test/xmlrpc", "xml"))
        assert findings == [], "Normal XML-RPC must not trigger XXE"
    
    def test_xmlrpc_xxe_confirms_when_passwd_absent_from_baseline(self):
        """Must confirm XML-RPC XXE when file content appears in response but not baseline."""
        client = MockClient({
            "baseline": MockResponse(text='<methodResponse><params><param><value><string>ok</string></value></param></params></methodResponse>'),
            ("ENTITY", "text/xml"): MockResponse(text=f"<methodResponse><params><param><value><string>{PASSWD}</string></value></param></params></methodResponse>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_xmlrpc_xxe("http://test/xmlrpc", "xml"))
        assert len(findings) == 1
        assert findings[0].technique == "xmlrpc_xxe"
        assert findings[0].verified is True


class TestAdvancedXXESamlXxe:
    """Tests for SAML XXE."""
    
    def test_saml_xxe_no_fp_on_normal_saml(self):
        """Normal SAML response must not trigger XXE."""
        client = MockClient({
            "baseline": MockResponse(text='<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><Assertion>ok</Assertion></samlp:Response>'),
            ("ENTITY", "application/xml"): MockResponse(text='<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><Assertion>ok</Assertion></samlp:Response>'),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_saml_xxe("http://test/saml", "xml"))
        assert findings == [], "Normal SAML must not trigger XXE"
    
    def test_saml_xxe_confirms_when_passwd_absent_from_baseline(self):
        """Must confirm SAML XXE when file content appears in response but not baseline."""
        client = MockClient({
            "baseline": MockResponse(text='<samlp:Response><Assertion>ok</Assertion></samlp:Response>'),
            ("ENTITY", "application/xml"): MockResponse(text=f"<samlp:Response><Assertion>{PASSWD}</Assertion></samlp:Response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_saml_xxe("http://test/saml", "xml"))
        assert len(findings) == 1
        assert findings[0].technique == "saml_xxe"
        assert findings[0].verified is True


class TestAdvancedXXEExpectRce:
    """Tests for expect:// wrapper RCE."""
    
    def test_expect_rce_no_fp_on_normal_response(self):
        """Normal response must not trigger expect RCE."""
        client = MockClient({
            "baseline": MockResponse(text="ok"),
            ("expect://", "application/xml"): MockResponse(text="ok"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_expect_rce("http://test/xml", "xml"))
        assert findings == [], "Normal response must not trigger expect RCE"
    
    def test_expect_rce_confirms_when_uid_gid_in_response(self):
        """Must confirm when command output (uid/gid) appears in response."""
        client = MockClient({
            "baseline": MockResponse(text="ok"),
            ("expect://", "application/xml"): MockResponse(text=ID_OUTPUT),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_expect_rce("http://test/xml", "xml"))
        assert len(findings) == 1
        assert findings[0].technique == "expect_rce"
        assert findings[0].verified is True


class TestAdvancedXXEBlindOob:
    """Tests for blind XXE OOB - must be unverified."""
    
    def test_blind_http_oob_unverified(self):
        """Blind HTTP OOB findings must be unverified."""
        client = MockClient({
            "baseline": MockResponse(text="ok"),
            ("http://oast.example", "application/xml"): MockResponse(text="ok"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_blind_xxe("http://test/xml", "xml", oast_domain="oast.example"))
        # All blind OOB findings should be unverified
        for f in findings:
            assert f.verified is False, f"Blind OOB finding {f.technique} must be unverified"
            assert f.confidence <= 0.7, "Blind OOB confidence should be <= 0.7"
    
    def test_blind_ftp_oob_unverified(self):
        """Blind FTP OOB findings must be unverified."""
        client = MockClient({
            "baseline": MockResponse(text="ok"),
            ("ftp://oast.example", "application/xml"): MockResponse(text="ok"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_blind_xxe("http://test/xml", "xml", oast_domain="oast.example"))
        for f in findings:
            if f.technique == "blind_ftp_oob":
                assert f.verified is False
    
    def test_blind_dns_oob_unverified(self):
        """Blind DNS OOB findings must be unverified."""
        client = MockClient({
            "baseline": MockResponse(text="ok"),
            ("http://xxe.oast.example", "application/xml"): MockResponse(text="ok"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_blind_xxe("http://test/xml", "xml", oast_domain="oast.example"))
        for f in findings:
            if f.technique == "blind_dns_oob":
                assert f.verified is False


class TestAdvancedXXEDtdRetrieval:
    """Tests for DTD retrieval - must be unverified."""
    
    def test_dtd_retrieval_unverified(self):
        """External DTD retrieval findings must be unverified."""
        client = MockClient({
            "baseline": MockResponse(text="ok"),
            ("evil.dtd", "application_xml"): MockResponse(text="ok"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_dtd_retrieval("http://test/xml", "xml", oast_domain="oast.example"))
        for f in findings:
            assert f.verified is False, "DTD retrieval must be unverified"
            assert f.technique == "dtd_retrieval"


class TestAdvancedXXEDeduplication:
    """Tests for deduplication of findings."""
    
    def test_deduplicate_same_technique_param(self):
        """Multiple payloads for same technique/param must produce single finding."""
        # Both classic payloads would trigger - should deduplicate
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            ("file:///etc/passwd", "application/xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            ("file:///c:/windows/win.ini", "application/xml"): MockResponse(text=f"<response>{WININI}</response>"),
            ("file:///proc/self/environ", "application/xml"): MockResponse(text=f"<response>{PROC_ENVIRON}</response>"),
            ("base64", "application/xml"): MockResponse(text="<response>ok</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "xml"))
        # Should only have 1 finding for classic_file_read technique
        classic_findings = [f for f in findings if f.technique == "classic_file_read"]
        assert len(classic_findings) == 1, f"Expected 1 classic_file_read finding, got {len(classic_findings)}"
    
    def test_scan_target_deduplicates_across_techniques(self):
        """scan_target must deduplicate by (technique, param)."""
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            ("file:///etc/passwd", "application/xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            ("ENTITY %", "application/xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            ("xi:include", "application/xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            ("ENTITY", "image/svg+xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            ("ENTITY", "text/xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            ("ENTITY", "application/xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            ("base64", "application/xml"): MockResponse(text="<response>ok</response>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_target("http://test/xml", "xml"))
        # Each technique should appear at most once
        techniques = [f.technique for f in findings]
        assert len(techniques) == len(set(techniques)), f"Duplicate techniques found: {techniques}"


class TestAdvancedXXEScanAdvancedXxe:
    """Tests for the main entry point scan_advanced_xxe."""
    
    def test_scan_advanced_xxe_deduplicates_across_targets(self):
        """Main entry point must deduplicate across different URLs."""
        client = MockClient({
            "baseline": MockResponse(text="<response>ok</response>"),
            ("file:///etc/passwd", "application/xml"): MockResponse(text=f"<response>{PASSWD}</response>"),
            "default": MockResponse(text="ok"),
        })
        targets = [
            ("http://test/xml1", "xml"),
            ("http://test/xml2", "xml"),
        ]
        findings = run_async(scan_advanced_xxe(client, targets))
        # Each (url, technique, param) should be unique
        keys = [(f.url, f.technique, f.param) for f in findings]
        assert len(keys) == len(set(keys)), f"Duplicate findings across targets: {keys}"
    
    def test_scan_advanced_xxe_no_fp_on_dvwa_like_html(self):
        """DVWA-like login page with XML declarations must not produce false positives."""
        # Simulate a DVWA login page with normal HTML
        dvwa_html = """<!DOCTYPE html>
<html>
<head><?xml version="1.0" encoding="UTF-8"?></head>
<body>
<form action="login.php" method="post">
<input type="text" name="username">
<input type="password" name="password">
<input type="submit" value="Login">
</form>
</body>
</html>"""
        client = MockClient({
            "baseline": MockResponse(text=dvwa_html),
            ("file:///etc/passwd", "application/xml"): MockResponse(text=dvwa_html),
            ("file:///c:/windows/win.ini", "application/xml"): MockResponse(text=dvwa_html),
            ("ENTITY %", "application/xml"): MockResponse(text=dvwa_html),
            ("xi:include", "application/xml"): MockResponse(text=dvwa_html),
            ("ENTITY", "image/svg+xml"): MockResponse(text=dvwa_html),
            ("ENTITY", "text/xml"): MockResponse(text=dvwa_html),
            ("ENTITY", "application/xml"): MockResponse(text=dvwa_html),
            ("base64", "application/xml"): MockResponse(text=dvwa_html),
            ("expect://", "application/xml"): MockResponse(text=dvwa_html),
            ("http://oast.example", "application/xml"): MockResponse(text=dvwa_html),
            ("ftp://oast.example", "application/xml"): MockResponse(text=dvwa_html),
            ("evil.dtd", "application_xml"): MockResponse(text=dvwa_html),
            "default": MockResponse(text=dvwa_html),
        })
        targets = [("http://dvwa/login.php", "username")]
        findings = run_async(scan_advanced_xxe(client, targets))
        # Should have no verified findings (only unverified OAST attempts at most)
        verified_findings = [f for f in findings if f.verified]
        assert verified_findings == [], f"DVWA-like HTML must not produce verified XXE findings, got: {[f.technique for f in verified_findings]}"


class TestAdvancedXXEInBandFileReadPositive:
    """Tests for genuine in-band file-read positives."""
    
    def test_genuine_in_band_passwd_disclosure(self):
        """Genuine /etc/passwd disclosure must be detected and verified."""
        client = MockClient({
            "baseline": MockResponse(text="<root>OK</root>"),
            ("file:///etc/passwd", "application/xml"): MockResponse(text=f"<root>{PASSWD}</root>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "data"))
        assert len(findings) == 1
        f = findings[0]
        assert f.verified is True
        assert f.severity == "critical"
        assert f.technique == "classic_file_read"
        assert "/etc/passwd" in f.evidence
        assert f.confidence >= 0.9
    
    def test_genuine_in_band_winini_disclosure(self):
        """Genuine win.ini disclosure must be detected and verified."""
        client = MockClient({
            "baseline": MockResponse(text="<root>OK</root>"),
            ("file:///C:/Windows/win.ini", "application/xml"): MockResponse(text=f"<root>{WININI}</root>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "data"))
        # deduplicate within scan method
        classic_findings = [f for f in findings if f.technique == "classic_file_read"]
        assert len(classic_findings) == 1
        f = classic_findings[0]
        assert f.verified is True
        assert f.technique == "classic_file_read"
        assert "win.ini" in f.evidence
    
    def test_genuine_in_band_php_filter_disclosure(self):
        """Genuine php://filter base64 disclosure must be detected and verified."""
        passwd_b64 = base64.b64encode(PASSWD.encode()).decode()
        client = MockClient({
            "baseline": MockResponse(text="<root>OK</root>"),
            ("base64", "application/xml"): MockResponse(text=f"<root>{passwd_b64}</root>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_classic_xxe("http://test/xml", "data"))
        php_filter_findings = [f for f in findings if f.technique == "php_filter"]
        assert len(php_filter_findings) == 1
        f = php_filter_findings[0]
        assert f.verified is True
        assert f.technique == "php_filter"
        assert "php://filter" in f.evidence.lower()
    
    def test_genuine_in_band_xinclude_disclosure(self):
        """Genuine XInclude file disclosure must be detected and verified."""
        client = MockClient({
            "baseline": MockResponse(text="<root>OK</root>"),
            ("xi:include", "application/xml"): MockResponse(text=f"<root>{PASSWD}</root>"),
            "default": MockResponse(text="ok"),
        })
        scanner = AdvancedXXEScanner(client)
        findings = run_async(scanner.scan_xinclude("http://test/xml", "data"))
        assert len(findings) == 1
        f = findings[0]
        assert f.verified is True
        assert f.technique == "xinclude"
        assert "/etc/passwd" in f.evidence


class TestAdvancedXXECheckFileRead:
    """Direct tests for _check_file_read helper."""
    
    def test_check_file_read_ignores_xml_declaration(self):
        """<?xml must not be flagged as file read indicator."""
        scanner = AdvancedXXEScanner(None)
        indicators = scanner._check_file_read("<?xml version='1.0'?><root>ok</root>", "")
        assert "XML file" not in indicators
        assert "DOCTYPE" not in indicators
        assert indicators == []
    
    def test_check_file_read_ignores_doctype(self):
        """<!DOCTYPE must not be flagged as file read indicator."""
        scanner = AdvancedXXEScanner(None)
        indicators = scanner._check_file_read("<!DOCTYPE html><html><body>ok</body></html>", "")
        assert "XML file" not in indicators
        assert "DOCTYPE" not in indicators
        assert indicators == []
    
    def test_check_file_read_detects_passwd(self):
        """Must detect /etc/passwd pattern."""
        scanner = AdvancedXXEScanner(None)
        indicators = scanner._check_file_read("root:x:0:0:root:/root:/bin/bash", "")
        assert "/etc/passwd" in indicators
    
    def test_check_file_read_detects_winini(self):
        """Must detect win.ini pattern."""
        scanner = AdvancedXXEScanner(None)
        indicators = scanner._check_file_read("[extensions]\n[fonts]", "")
        assert "win.ini" in indicators
    
    def test_check_file_read_detects_proc_environ(self):
        """Must detect /proc/self/environ pattern."""
        scanner = AdvancedXXEScanner(None)
        indicators = scanner._check_file_read("PATH=/usr/bin HOME=/root USER=root", "")
        assert "/proc/self/environ" in indicators
    
    def test_check_file_read_detects_proc_version(self):
        """Must detect /proc/version pattern."""
        scanner = AdvancedXXEScanner(None)
        indicators = scanner._check_file_read("Linux version 5.15.0 gcc version 11.2.0", "")
        assert "/proc/version" in indicators
    
    def test_check_file_read_detects_php_source(self):
        """Must detect PHP source pattern."""
        scanner = AdvancedXXEScanner(None)
        indicators = scanner._check_file_read("<?php echo 'hello'; ?>", "")
        assert "PHP source" in indicators
    
    def test_check_file_read_baseline_subtraction(self):
        """Indicators present in baseline must not be reported."""
        scanner = AdvancedXXEScanner(None)
        baseline = "Documentation: root:x:0:0:root:/root:/bin/bash"
        response = "Response: root:x:0:0:root:/root:/bin/bash"
        indicators = scanner._check_file_read(response, baseline)
        assert "/etc/passwd" not in indicators
        assert indicators == []
    
    def test_check_file_read_baseline_subtraction_partial(self):
        """Only new indicators not in baseline must be reported."""
        scanner = AdvancedXXEScanner(None)
        baseline = "root:x:0:0:root:/root:/bin/bash"
        response = "root:x:0:0:root:/root:/bin/bash\n[extensions]\n[fonts]"
        indicators = scanner._check_file_read(response, baseline)
        assert "/etc/passwd" not in indicators
        assert "win.ini" in indicators


class TestAdvancedXXECheckBase64FileRead:
    """Direct tests for _check_base64_file_read helper."""
    
    def test_check_base64_file_read_skips_blob_in_baseline(self):
        """Base64 blob present in baseline must be skipped."""
        scanner = AdvancedXXEScanner(None)
        passwd_b64 = base64.b64encode(PASSWD.encode()).decode()
        baseline = f"Page with {passwd_b64} already"
        response = f"Response with {passwd_b64} again"
        indicators = scanner._check_base64_file_read(response, baseline)
        assert indicators == []
    
    def test_check_base64_file_read_detects_new_blob(self):
        """New base64 blob with file content must be detected."""
        scanner = AdvancedXXEScanner(None)
        passwd_b64 = base64.b64encode(PASSWD.encode()).decode()
        baseline = "Page without blob"
        response = f"Response with {passwd_b64}"
        indicators = scanner._check_base64_file_read(response, baseline)
        assert "/etc/passwd (base64)" in indicators


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
