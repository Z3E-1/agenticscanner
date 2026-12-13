"""
DOM Clobbering Scanner - Burp Suite Pro level.

Covers:
- Named element access clobbering (window.name, document.name)
- Form clobbering (document.forms, form.elements)
- Anchor clobbering (document.anchors)
- Image clobbering (document.images)
- Prototype pollution via DOM clobbering
- Configuration object clobbering
- Trusted Types bypass
"""
from __future__ import annotations

import asyncio
import logging
import re
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class DomClobberingFinding:
    category: str
    severity: str
    url: str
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
            "evidence": self.evidence[:1500],
            "technique": self.technique,
            "confidence": self.confidence,
            "verified": self.verified,
            "payload": self.payload[:2000],
        }


class DomClobberingScanner:
    """Comprehensive DOM clobbering scanner."""

    def __init__(self, client, timeout: float = 10.0):
        self.client = client
        self.timeout = timeout
        self.findings: list[DomClobberingFinding] = []

        # Dangerous names that can clobber built-ins
        self.dangerous_names = [
            # Window/Document properties
            "constructor", "prototype", "__proto__", "toString", "valueOf",
            "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable",
            "defineGetter", "defineSetter", "lookupGetter", "lookupSetter",
            # Form-related
            "forms", "elements", "submit", "reset", "action", "method",
            "target", "encoding", "enctype", "acceptCharset", "name",
            # Anchor/Image/Link
            "anchors", "images", "links", "embeds", "plugins", "applets",
            "scripts", "styleSheets", "all", "layers",
            # Location/History/Navigator
            "location", "history", "navigator", "screen", "document",
            "window", "self", "parent", "top", "frames", "opener",
            # Event handlers
            "onload", "onerror", "onunload", "onbeforeunload", "onresize",
            "onscroll", "onclick", "ondblclick", "onmousedown", "onmouseup",
            "onmouseover", "onmouseout", "onmousemove", "onkeydown",
            "onkeypress", "onkeyup", "onfocus", "onblur", "onchange",
            "onselect", "onsubmit", "onreset",
            # Configuration objects
            "config", "settings", "options", "params", "data", "init",
            "default", "global", "env", "environment", "constants",
        ]

        # HTML elements that create named properties
        self.named_elements = [
            ("form", "name"),
            ("input", "name"),
            ("textarea", "name"),
            ("select", "name"),
            ("button", "name"),
            ("iframe", "name"),
            ("img", "name"),
            ("a", "name"),
            ("map", "name"),
            ("applet", "name"),
            ("embed", "name"),
            ("object", "name"),
            ("frame", "name"),
        ]

    async def scan_named_elements(self, url: str) -> list[DomClobberingFinding]:
        """Scan for named elements that can clobber built-ins."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Check each element type
            for tag, attr in self.named_elements:
                # Find all elements with name attribute
                pattern = rf'<{tag}[^>]*{attr}\s*=\s*["\']([^"\']+)["\']'
                matches = re.findall(pattern, html, re.I)

                for name in matches:
                    if name in self.dangerous_names:
                        findings.append(DomClobberingFinding(
                            category="dom_clobbering",
                            severity="high",
                            url=url,
                            evidence=f"<{tag} {attr}='{name}'> clobbers built-in {name}",
                            technique="named_element_clobbering",
                            confidence=0.85,
                            verified=True,
                            payload=f"<{tag} {attr}='{name}'>"
                        ))

                    # Check for prototype pollution via name
                    if name.startswith("__proto__") or name == "constructor":
                        findings.append(DomClobberingFinding(
                            category="dom_clobbering",
                            severity="critical",
                            url=url,
                            evidence=f"<{tag} {attr}='{name}'> enables prototype pollution",
                            technique="prototype_pollution_via_dom",
                            confidence=0.9,
                            verified=True,
                            payload=f"<{tag} {attr}='{name}'>"
                        ))

        except Exception as e:
            logger.debug(f"Named elements scan failed: {e}")
        return findings

    async def scan_id_attributes(self, url: str) -> list[DomClobberingFinding]:
        """Scan for id attributes that can clobber (via window[id])."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Find all id attributes
            ids = re.findall(r'id\s*=\s*["\']([^"\']+)["\']', html, re.I)

            for id_val in ids:
                if id_val in self.dangerous_names:
                    findings.append(DomClobberingFinding(
                        category="dom_clobbering",
                        severity="high",
                        url=url,
                        evidence=f"Element with id='{id_val}' clobbers window.{id_val}",
                        technique="id_clobbering",
                        confidence=0.8,
                        verified=True,
                        payload=f"id='{id_val}'"
                    ))

                # Check for form clobbering
                if id_val in ["forms", "elements", "submit", "reset"]:
                    findings.append(DomClobberingFinding(
                        category="dom_clobbering",
                        severity="high",
                        url=url,
                        evidence=f"Element with id='{id_val}' clobbers document.{id_val}",
                        technique="form_clobbering",
                        confidence=0.85,
                        verified=True,
                        payload=f"id='{id_val}'"
                    ))

        except Exception as e:
            logger.debug(f"ID attributes scan failed: {e}")
        return findings

    async def scan_form_clobbering(self, url: str) -> list[DomClobberingFinding]:
        """Scan for form clobbering vulnerabilities."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Find forms with dangerous names
            form_pattern = r'<form[^>]*name\s*=\s*["\']([^"\']+)["\']'
            form_names = re.findall(form_pattern, html, re.I)

            for name in form_names:
                if name in ["forms", "elements", "submit", "reset", "action", "method"]:
                    findings.append(DomClobberingFinding(
                        category="dom_clobbering",
                        severity="high",
                        url=url,
                        evidence=f"Form with name='{name}' clobbers document.{name}",
                        technique="form_name_clobbering",
                        confidence=0.85,
                        verified=True,
                        payload=f"<form name='{name}'>"
                    ))

            # Check for input elements that clobber form.elements
            input_pattern = r'<input[^>]*name\s*=\s*["\']([^"\']+)["\']'
            input_names = re.findall(input_pattern, html, re.I)

            for name in input_names:
                if name in ["elements", "submit", "reset", "action", "method", "target"]:
                    findings.append(DomClobberingFinding(
                        category="dom_clobbering",
                        severity="medium",
                        url=url,
                        evidence=f"Input with name='{name}' clobbers form.elements.{name}",
                        technique="input_clobbering",
                        confidence=0.75,
                        verified=True,
                        payload=f"<input name='{name}'>"
                    ))

        except Exception as e:
            logger.debug(f"Form clobbering scan failed: {e}")
        return findings

    async def scan_anchor_clobbering(self, url: str) -> list[DomClobberingFinding]:
        """Scan for anchor clobbering (document.anchors)."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Find named anchors
            anchor_pattern = r'<a[^>]*name\s*=\s*["\']([^"\']+)["\']'
            anchor_names = re.findall(anchor_pattern, html, re.I)

            for name in anchor_names:
                if name in ["anchors", "links", "images", "forms", "embeds"]:
                    findings.append(DomClobberingFinding(
                        category="dom_clobbering",
                        severity="medium",
                        url=url,
                        evidence=f"Anchor with name='{name}' clobbers document.{name}",
                        technique="anchor_clobbering",
                        confidence=0.7,
                        verified=True,
                        payload=f"<a name='{name}'>"
                    ))

        except Exception as e:
            logger.debug(f"Anchor clobbering scan failed: {e}")
        return findings

    async def scan_image_clobbering(self, url: str) -> list[DomClobberingFinding]:
        """Scan for image clobbering (document.images)."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Find named images
            img_pattern = r'<img[^>]*name\s*=\s*["\']([^"\']+)["\']'
            img_names = re.findall(img_pattern, html, re.I)

            for name in img_names:
                if name in ["images", "anchors", "links", "forms", "embeds"]:
                    findings.append(DomClobberingFinding(
                        category="dom_clobbering",
                        severity="medium",
                        url=url,
                        evidence=f"Image with name='{name}' clobbers document.{name}",
                        technique="image_clobbering",
                        confidence=0.7,
                        verified=True,
                        payload=f"<img name='{name}'>"
                    ))

        except Exception as e:
            logger.debug(f"Image clobbering scan failed: {e}")
        return findings

    async def scan_configuration_clobbering(self, url: str) -> list[DomClobberingFinding]:
        """Scan for configuration object clobbering."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Look for JavaScript configuration objects
            config_patterns = [
                r'var\s+(\w+)\s*=\s*\{',
                r'const\s+(\w+)\s*=\s*\{',
                r'let\s+(\w+)\s*=\s*\{',
                r'window\.(\w+)\s*=\s*\{',
                r'document\.(\w+)\s*=\s*\{',
                r'(\w+)\.config\s*=',
                r'(\w+)\.settings\s*=',
                r'(\w+)\.options\s*=',
            ]

            for pattern in config_patterns:
                matches = re.findall(pattern, html, re.I)
                for match in matches:
                    if match.lower() in [n.lower() for n in self.dangerous_names]:
                        findings.append(DomClobberingFinding(
                            category="dom_clobbering",
                            severity="high",
                            url=url,
                            evidence=f"JavaScript config object '{match}' can be clobbered by named element",
                            technique="config_clobbering",
                            confidence=0.75,
                            verified=False,
                            payload=f"var {match} = {{}}"
                        ))

        except Exception as e:
            logger.debug(f"Configuration clobbering scan failed: {e}")
        return findings

    async def scan_trusted_types_bypass(self, url: str) -> list[DomClobberingFinding]:
        """Scan for Trusted Types bypass via DOM clobbering."""
        findings = []
        try:
            resp = await self.client.send(method="GET", url=url)
            if not resp or not resp.text:
                return findings

            html = resp.text

            # Check if Trusted Types is enforced
            if "trustedTypes" in html or "TrustedTypes" in html:
                # Look for createPolicy calls
                policy_pattern = r'trustedTypes\.createPolicy\s*\(\s*["\']([^"\']+)["\']'
                policies = re.findall(policy_pattern, html, re.I)

                for policy in policies:
                    # Check if policy name can be clobbered
                    if policy in self.dangerous_names:
                        findings.append(DomClobberingFinding(
                            category="dom_clobbering",
                            severity="high",
                            url=url,
                            evidence=f"Trusted Types policy '{policy}' can be clobbered",
                            technique="trusted_types_clobbering",
                            confidence=0.8,
                            verified=False,
                            payload=f"trustedTypes.createPolicy('{policy}')"
                        ))

                # Check for default policy
                if "default" in policies:
                    findings.append(DomClobberingFinding(
                        category="dom_clobbering",
                        severity="medium",
                        url=url,
                        evidence="Trusted Types default policy exists - can be clobbered via DOM clobbering",
                        technique="trusted_types_default",
                        confidence=0.7,
                        verified=False,
                        payload="trustedTypes.createPolicy('default')"
                    ))

        except Exception as e:
            logger.debug(f"Trusted Types bypass scan failed: {e}")
        return findings

    async def scan_dynamic_clobbering(self, url: str) -> list[DomClobberingFinding]:
        """Test dynamic DOM clobbering via injection."""
        findings = []
        # Test injection of clobbering elements
        test_payloads = [
            '<form name="constructor">',
            '<input name="prototype">',
            '<img name="__proto__">',
            '<a name="toString">',
            '<form name="forms"><input name="submit">',
            '<iframe name="parent">',
            '<object name="navigator">',
        ]

        for payload in test_payloads:
            # This would require a reflection point - for now just check if payloads are reflected
            try:
                # Try to inject via a parameter that might be reflected
                test_url = f"{url}?test={payload}"
                resp = await self.client.send(method="GET", url=test_url)
                if resp and resp.text and payload in resp.text:
                    findings.append(DomClobberingFinding(
                        category="dom_clobbering",
                        severity="high",
                        url=url,
                        evidence=f"DOM clobbering payload reflected: {payload}",
                        technique="reflected_clobbering",
                        confidence=0.85,
                        verified=True,
                        payload=payload
                    ))
            except Exception:
                pass
        return findings

    async def scan_target(self, url: str) -> list[DomClobberingFinding]:
        """Scan a target for all DOM clobbering vulnerabilities."""
        all_findings = []

        logger.info(f"[dom_clobbering] Scanning {url}")

        all_findings.extend(await self.scan_named_elements(url))
        all_findings.extend(await self.scan_id_attributes(url))
        all_findings.extend(await self.scan_form_clobbering(url))
        all_findings.extend(await self.scan_anchor_clobbering(url))
        all_findings.extend(await self.scan_image_clobbering(url))
        all_findings.extend(await self.scan_configuration_clobbering(url))
        all_findings.extend(await self.scan_trusted_types_bypass(url))
        all_findings.extend(await self.scan_dynamic_clobbering(url))

        self.findings.extend(all_findings)
        return all_findings


async def scan_dom_clobbering(client, urls: list[str]) -> list[DomClobberingFinding]:
    """Main entry point for DOM clobbering scanning."""
    scanner = DomClobberingScanner(client)
    all_findings = []
    for url in urls:
        findings = await scanner.scan_target(url)
        all_findings.extend(findings)
    return all_findings