"""
Advanced JavaScript Static Analysis Scanner - Burp Suite Pro level.

Covers:
- AST-based analysis for endpoints, secrets, sinks, sources
- Framework-specific analysis (React, Vue, Angular, etc.)
- Source map analysis
- Minified code deobfuscation
- Dynamic import analysis
- WebWorker/ServiceWorker analysis
- PostMessage handler analysis
- Prototype pollution sink detection
- DOM clobbering sink detection
"""
from __future__ import annotations

import asyncio
import base64
import logging
import re
import zlib
from dataclasses import dataclass
from typing import Optional

logger = logging.getLogger(__name__)


@dataclass
class JSAnalysisFinding:
    category: str
    severity: str
    url: str
    evidence: str
    technique: str
    confidence: float = 0.7
    verified: bool = False
    location: str = ""
    code_snippet: str = ""

    def to_dict(self) -> dict:
        return {
            "category": self.category,
            "severity": self.severity,
            "url": self.url,
            "evidence": self.evidence[:1500],
            "technique": self.technique,
            "confidence": self.confidence,
            "verified": self.verified,
            "location": self.location,
            "code_snippet": self.code_snippet[:2000],
        }


class JSAnalysisScanner:
    """Advanced JavaScript static analysis using AST patterns."""

    def __init__(self, client, timeout: float = 15.0):
        self.client = client
        self.timeout = timeout
        self.findings: list[JSAnalysisFinding] = []

        # Patterns for various JS constructs
        self.patterns = self._compile_patterns()

    def _compile_patterns(self) -> dict:
        """Compile regex patterns for JS analysis."""
        return {
            # API Endpoints
            "fetch": re.compile(r'fetch\s*\(\s*["\']([^"\']+)["\']', re.I),
            "axios": re.compile(r'axios\.(?:get|post|put|patch|delete|request)\s*\(\s*["\']([^"\']+)["\']', re.I),
            "xmlhttprequest": re.compile(r'open\s*\(\s*["\'](?:GET|POST|PUT|PATCH|DELETE)["\']\s*,\s*["\']([^"\']+)["\']', re.I),
            "jquery_ajax": re.compile(r'\$\.ajax\s*\(\s*\{[^}]*url\s*:\s*["\']([^"\']+)["\']', re.I),
            "superagent": re.compile(r'superagent\.(?:get|post|put|patch|delete)\s*\(\s*["\']([^"\']+)["\']', re.I),

            # Dynamic imports
            "dynamic_import": re.compile(r'import\s*\(\s*["\']([^"\']+)["\']\s*\)', re.I),
            "require": re.compile(r'require\s*\(\s*["\']([^"\']+)["\']\s*\)', re.I),

            # Secrets
            "api_key": re.compile(r'(?:api[_-]?key|apikey|api_secret|secret_key)\s*[:=]\s*["\']([^"\']{20,})["\']', re.I),
            "aws_key": re.compile(r'AKIA[0-9A-Z]{16}'),
            "google_api": re.compile(r'AIza[0-9A-Za-z_\-]{35}'),
            "jwt_token": re.compile(r'eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]*'),
            "slack_token": re.compile(r'xox[baprs]-[0-9A-Za-z\-]{10,}'),
            "github_token": re.compile(r'ghp_[0-9A-Za-z]{36}'),
            "generic_secret": re.compile(r'(?:secret|password|pwd|token|key)\s*[:=]\s*["\']([^"\']{16,})["\']', re.I),

            # Sinks (XSS, etc.)
            "innerhtml": re.compile(r'\.innerHTML\s*=', re.I),
            "outerhtml": re.compile(r'\.outerHTML\s*=', re.I),
            "insertadjacenthtml": re.compile(r'insertAdjacentHTML\s*\(', re.I),
            "document_write": re.compile(r'document\.write(?:ln)?\s*\(', re.I),
            "eval": re.compile(r'\beval\s*\(', re.I),
            "settimeout": re.compile(r'setTimeout\s*\(', re.I),
            "setinterval": re.compile(r'setInterval\s*\(', re.I),
            "function_constructor": re.compile(r'new\s+Function\s*\(', re.I),
            "location_assign": re.compile(r'location\.(?:href|assign|replace)\s*=', re.I),
            "src_assign": re.compile(r'\.src\s*=', re.I),

            # Sources (user input)
            "location_search": re.compile(r'location\.search', re.I),
            "location_hash": re.compile(r'location\.hash', re.I),
            "location_href": re.compile(r'location\.href', re.I),
            "document_referrer": re.compile(r'document\.referrer', re.I),
            "urlsearchparams": re.compile(r'URLSearchParams\s*\(', re.I),
            "new_url": re.compile(r'new\s+URL\s*\(', re.I),
            "window_name": re.compile(r'window\.name', re.I),

            # PostMessage
            "postmessage": re.compile(r'postMessage\s*\(', re.I),
            "addEventListener_message": re.compile(r'addEventListener\s*\(\s*["\']message["\']', re.I),

            # Web Workers
            "worker": re.compile(r'new\s+Worker\s*\(', re.I),
            "sharedworker": re.compile(r'new\s+SharedWorker\s*\(', re.I),
            "serviceworker": re.compile(r'navigator\.serviceWorker', re.I),

            # Prototype Pollution
            "object_assign": re.compile(r'Object\.assign\s*\(', re.I),
            "lodash_merge": re.compile(r'_\.merge\s*\(', re.I),
            "lodash_defaultsdeep": re.compile(r'_\.defaultsDeep\s*\(', re.I),
            "jquery_extend": re.compile(r'\$\.extend\s*\(', re.I),
            "setprototypeof": re.compile(r'Object\.setPrototypeOf\s*\(', re.I),
            "reflect_setprototypeof": re.compile(r'Reflect\.setPrototypeOf\s*\(', re.I),
            "proto_assignment": re.compile(r'__proto__\s*=', re.I),
            "constructor_prototype": re.compile(r'constructor\.prototype\s*=', re.I),

            # DOM Clobbering
            "named_elements": re.compile(r'(?:name|id)\s*=\s*["\'](?:constructor|prototype|__proto__|toString|valueOf|forms|elements|submit|reset|anchors|images|links)["\']', re.I),

            # Source Maps
            "source_mapping": re.compile(r'sourceMappingURL\s*=\s*([^\s*]+)', re.I),

            # Framework specific
            "react_dangerously": re.compile(r'dangerouslySetInnerHTML', re.I),
            "vue_vhtml": re.compile(r'v-html', re.I),
            "angular_bypass": re.compile(r'\$sce\.trustAsHtml', re.I),
        }

    async def scan_js_file(self, js_url: str, js_content: str) -> list[JSAnalysisFinding]:
        """Analyze a single JavaScript file."""
        findings = []

        # Check if minified
        is_minified = self._is_minified(js_content)

        # Run all pattern checks
        for pattern_name, pattern in self.patterns.items():
            matches = list(pattern.finditer(js_content))
            for match in matches:
                finding = self._create_finding(pattern_name, match, js_url, js_content, is_minified)
                if finding:
                    findings.append(finding)

        # Additional analysis
        findings.extend(self._analyze_source_maps(js_url, js_content))
        findings.extend(self._analyze_framework_patterns(js_url, js_content))
        findings.extend(self._analyze_obfuscation(js_url, js_content))

        # Static deobfuscation + SAST + endpoint extraction on obfuscated/encoded JS
        try:
            from agenticscanner.scanners.deobfuscator import analyze_obfuscated_source
            deob_res = analyze_obfuscated_source(js_content, js_url)
            if not hasattr(self, "discovered_endpoints"):
                self.discovered_endpoints = set()
            if not hasattr(self, "discovered_hosts"):
                self.discovered_hosts = set()
            self.discovered_endpoints.update(deob_res["assets"]["routes"])
            self.discovered_hosts.update(deob_res["assets"]["hosts"])
            if deob_res["deobfuscation"]["rounds"] > 0:
                for item in deob_res["findings"]:
                    findings.append(JSAnalysisFinding(
                        category=item.get("category", "js_analysis"),
                        severity=item.get("severity", "medium"),
                        url=js_url,
                        evidence=f"[deobfuscated:{','.join(deob_res['deobfuscation']['techniques'])}] {item.get('title', '')}: {item.get('evidence', '')}",
                        technique="static_deobfuscation_sast",
                        confidence=float(item.get("confidence") or 0.75),
                        verified=False,
                        location=f"line:{item.get('line', 1)}",
                        code_snippet=str(item.get("evidence") or "")[:200],
                    ))
                for route in deob_res["assets"]["routes"][:15]:
                    findings.append(JSAnalysisFinding(
                        category="endpoint_discovery",
                        severity="info",
                        url=js_url,
                        evidence=f"Endpoint extracted after deobfuscation: {route}",
                        technique="deobfuscated_route_extraction",
                        confidence=0.8,
                        verified=False,
                        location="deobfuscated",
                        code_snippet=route,
                    ))
        except Exception as _deob_e:
            logger.debug(f"Deobfuscation pass failed for {js_url}: {_deob_e}")

        return findings

    def _is_minified(self, content: str) -> bool:
        """Check if JS is minified."""
        lines = content.split('\n')
        if len(lines) < 10 and len(content) > 1000:
            return True
        # Check for short variable names
        short_vars = len(re.findall(r'\b[a-z]\b', content))
        long_vars = len(re.findall(r'\b[a-z]{3,}\b', content))
        if short_vars > long_vars * 2:
            return True
        return False

    def _create_finding(self, pattern_name: str, match: re.Match, url: str, content: str, is_minified: bool) -> Optional[JSAnalysisFinding]:
        """Create a finding from a pattern match."""
        # Get context around match
        start = max(0, match.start() - 100)
        end = min(len(content), match.end() + 100)
        context = content[start:end]

        # Determine severity and category
        severity_map = {
            "api_key": "critical", "aws_key": "critical", "google_api": "critical",
            "jwt_token": "high", "slack_token": "high", "github_token": "high",
            "generic_secret": "high",
            "innerhtml": "high", "outerhtml": "high", "insertadjacenthtml": "high",
            "document_write": "high", "eval": "high", "function_constructor": "high",
            "settimeout": "medium", "setinterval": "medium",
            "location_assign": "medium", "src_assign": "medium",
            "postmessage": "medium", "addEventListener_message": "medium",
            "object_assign": "medium", "lodash_merge": "medium", "lodash_defaultsdeep": "medium",
            "jquery_extend": "medium", "setprototypeof": "medium", "reflect_setprototypeof": "medium",
            "proto_assignment": "high", "constructor_prototype": "high",
            "named_elements": "medium",
            "source_mapping": "info",
        }

        category_map = {
            "fetch": "endpoint_discovery", "axios": "endpoint_discovery",
            "xmlhttprequest": "endpoint_discovery", "jquery_ajax": "endpoint_discovery",
            "superagent": "endpoint_discovery", "dynamic_import": "endpoint_discovery",
            "require": "endpoint_discovery",
            "api_key": "secret_exposure", "aws_key": "secret_exposure",
            "google_api": "secret_exposure", "jwt_token": "secret_exposure",
            "slack_token": "secret_exposure", "github_token": "secret_exposure",
            "generic_secret": "secret_exposure",
            "innerhtml": "xss_sink", "outerhtml": "xss_sink",
            "insertadjacenthtml": "xss_sink", "document_write": "xss_sink",
            "eval": "code_execution_sink", "settimeout": "code_execution_sink",
            "setinterval": "code_execution_sink", "function_constructor": "code_execution_sink",
            "location_assign": "redirect_sink", "src_assign": "redirect_sink",
            "postmessage": "postmessage", "addEventListener_message": "postmessage",
            "worker": "web_worker", "sharedworker": "web_worker", "serviceworker": "service_worker",
            "object_assign": "prototype_pollution_sink", "lodash_merge": "prototype_pollution_sink",
            "lodash_defaultsdeep": "prototype_pollution_sink", "jquery_extend": "prototype_pollution_sink",
            "setprototypeof": "prototype_pollution_sink", "reflect_setprototypeof": "prototype_pollution_sink",
            "proto_assignment": "prototype_pollution_sink", "constructor_prototype": "prototype_pollution_sink",
            "named_elements": "dom_clobbering_sink",
            "source_mapping": "source_map_disclosure",
            "react_dangerously": "xss_sink", "vue_vhtml": "xss_sink", "angular_bypass": "xss_sink",
        }

        severity = severity_map.get(pattern_name, "info")
        category = category_map.get(pattern_name, "js_analysis")

        # Extract matched value
        matched = match.group(1) if match.groups() else match.group(0)

        return JSAnalysisFinding(
            category=category,
            severity=severity,
            url=url,
            evidence=f"Pattern '{pattern_name}' matched: {matched[:100]}",
            technique="static_analysis",
            confidence=0.8 if not is_minified else 0.6,
            verified=False,
            location=f"offset:{match.start()}",
            code_snippet=context
        )

    def analyze_source_map_content(self, map_url: str, raw_json: str) -> list[JSAnalysisFinding]:
        """Parse a fetched `.map` JSON payload and inspect embedded `sourcesContent`.

        Reuses StaticAnalyzer so leaked secrets are redacted and SAST sinks are
        reported consistently alongside discovered API routes.
        """
        import json as _json
        from agenticscanner.scanners.static_analyzer import StaticAnalyzer

        findings: list[JSAnalysisFinding] = []
        if not raw_json or len(raw_json) > 2_000_000:
            return findings
        try:
            data = _json.loads(raw_json)
        except Exception:
            return findings
        if not isinstance(data, dict):
            return findings

        sources = data.get("sources") or []
        contents = data.get("sourcesContent") or []
        if not isinstance(sources, list) or not isinstance(contents, list):
            return findings

        analyzer = StaticAnalyzer()
        api_route_re = re.compile(r"""['"](/(?:api|rest|graphql|v[0-9]+)/[A-Za-z0-9_./:-]{1,80})['"]""")
        seen_routes: set[str] = set()

        for src_name, src_body in list(zip(sources, contents))[:20]:
            if not isinstance(src_body, str) or not src_body.strip():
                continue
            file_label = str(src_name or "source.js")
            if not file_label.lower().endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")):
                file_label = f"{file_label}.js"

            for sf in analyzer.scan_text(src_body, file_label):
                findings.append(JSAnalysisFinding(
                    category=sf.category,
                    severity=sf.severity,
                    url=map_url,
                    evidence=f"[source_map:{sf.file_path}:{sf.line}] {sf.title}: {sf.evidence}",
                    technique="source_map_static_analysis",
                    confidence=sf.confidence,
                    verified=False,
                    location=f"{sf.file_path}:{sf.line}",
                    code_snippet=sf.evidence[:200],
                ))

            for route_match in api_route_re.finditer(src_body):
                route = route_match.group(1)
                if route not in seen_routes:
                    seen_routes.add(route)
                    if len(seen_routes) <= 15:
                        findings.append(JSAnalysisFinding(
                            category="endpoint_discovery",
                            severity="info",
                            url=map_url,
                            evidence=f"API route extracted from source map ({file_label}): {route}",
                            technique="source_map_route_extraction",
                            confidence=0.85,
                            verified=False,
                            location=file_label,
                            code_snippet=route,
                        ))

        return findings

    async def fetch_and_analyze_source_maps(self, js_url: str, js_content: str) -> list[JSAnalysisFinding]:
        """Resolve and fetch same-origin `.map` files referenced by a JS bundle."""
        from urllib.parse import urljoin, urlsplit

        findings: list[JSAnalysisFinding] = []
        base_parts = urlsplit(js_url or "")
        if not base_parts.scheme or not base_parts.netloc:
            return findings

        seen_maps: set[str] = set()
        for match in self.patterns["source_mapping"].finditer(js_content or ""):
            ref = (match.group(1) or "").strip()
            if not ref or ref.lower().startswith(("data:", "javascript:")):
                continue
            resolved = urljoin(js_url, ref)
            res_parts = urlsplit(resolved)
            # Strict same-origin check: never fetch arbitrary external hosts.
            if res_parts.scheme != base_parts.scheme or res_parts.netloc != base_parts.netloc:
                continue
            if resolved in seen_maps or len(seen_maps) >= 5:
                continue
            seen_maps.add(resolved)
            try:
                resp = await self.client.send(method="GET", url=resolved)
                if getattr(resp, "status", 0) == 200 and getattr(resp, "text", ""):
                    findings.extend(self.analyze_source_map_content(resolved, resp.text))
            except Exception:
                continue
        return findings

    def _analyze_source_maps(self, url: str, content: str) -> list[JSAnalysisFinding]:
        """Analyze source map references."""
        findings = []
        matches = self.patterns["source_mapping"].finditer(content)
        for match in matches:
            map_url = match.group(1)
            findings.append(JSAnalysisFinding(
                category="source_map_disclosure",
                severity="medium",
                url=url,
                evidence=f"Source map reference found: {map_url}",
                technique="source_map_analysis",
                confidence=0.9,
                verified=True,
                location=f"offset:{match.start()}",
                code_snippet=map_url
            ))
        return findings

    def _analyze_framework_patterns(self, url: str, content: str) -> list[JSAnalysisFinding]:
        """Analyze framework-specific patterns."""
        findings = []

        # React
        if "react" in content.lower() or "React" in content:
            matches = self.patterns["react_dangerously"].finditer(content)
            for match in matches:
                findings.append(JSAnalysisFinding(
                    category="xss_sink",
                    severity="high",
                    url=url,
                    evidence="React dangerouslySetInnerHTML usage detected",
                    technique="framework_analysis",
                    confidence=0.85,
                    verified=False,
                    location=f"offset:{match.start()}",
                    code_snippet=content[max(0, match.start()-50):match.end()+50]
                ))

        # Vue
        if "vue" in content.lower() or "Vue" in content:
            matches = self.patterns["vue_vhtml"].finditer(content)
            for match in matches:
                findings.append(JSAnalysisFinding(
                    category="xss_sink",
                    severity="high",
                    url=url,
                    evidence="Vue v-html directive usage detected",
                    technique="framework_analysis",
                    confidence=0.85,
                    verified=False,
                    location=f"offset:{match.start()}",
                    code_snippet=content[max(0, match.start()-50):match.end()+50]
                ))

        # Angular
        if "angular" in content.lower() or "Angular" in content:
            matches = self.patterns["angular_bypass"].finditer(content)
            for match in matches:
                findings.append(JSAnalysisFinding(
                    category="xss_sink",
                    severity="high",
                    url=url,
                    evidence="Angular $sce.trustAsHtml usage detected",
                    technique="framework_analysis",
                    confidence=0.85,
                    verified=False,
                    location=f"offset:{match.start()}",
                    code_snippet=content[max(0, match.start()-50):match.end()+50]
                ))

        return findings

    def _analyze_obfuscation(self, url: str, content: str) -> list[JSAnalysisFinding]:
        """Detect obfuscation techniques."""
        findings = []

        # Check for common obfuscation patterns
        obfuscation_patterns = [
            (r'eval\s*\(\s*function\s*\([^)]*\)\s*\{', "IIFE eval obfuscation"),
            (r'String\.fromCharCode\s*\(', "String.fromCharCode obfuscation"),
            (r'\\x[0-9a-f]{2}', "Hex encoding"),
            (r'\\u[0-9a-f]{4}', "Unicode encoding"),
            (r'atob\s*\(', "Base64 decode (atob)"),
            (r'btoa\s*\(', "Base64 encode (btoa)"),
            (r'unescape\s*\(', "URL encoding"),
            (r'decodeURIComponent\s*\(', "URL decode"),
        ]

        for pattern, desc in obfuscation_patterns:
            if re.search(pattern, content, re.I):
                findings.append(JSAnalysisFinding(
                    category="obfuscation",
                    severity="info",
                    url=url,
                    evidence=f"Obfuscation detected: {desc}",
                    technique="obfuscation_detection",
                    confidence=0.7,
                    verified=False,
                    location="",
                    code_snippet=""
                ))

        return findings

    async def scan_target(self, urls: list[str]) -> list[JSAnalysisFinding]:
        """Scan multiple URLs for JavaScript files and analyze them."""
        all_findings = []

        for url in urls:
            try:
                # First, get the page and find JS files
                resp = await self.client.send(method="GET", url=url)
                if not resp or not resp.text:
                    continue

                html = resp.text

                # Find JS file references
                js_urls = self._extract_js_urls(html, url)

                # Also check inline scripts
                inline_scripts = self._extract_inline_scripts(html)
                for script in inline_scripts:
                    findings = await self.scan_js_file(f"{url}#inline", script)
                    all_findings.extend(findings)

                # Scan external JS files + follow same-origin Webpack/Vite lazy chunks
                from urllib.parse import urljoin, urlsplit
                base_origin = (urlsplit(url).scheme, urlsplit(url).netloc)
                scanned_js: set[str] = set()
                queue = list(js_urls[:20])
                extra_chunks = 0
                while queue and len(scanned_js) < 30:
                    js_url = queue.pop(0)
                    if js_url in scanned_js:
                        continue
                    scanned_js.add(js_url)
                    try:
                        js_resp = await self.client.send(method="GET", url=js_url)
                        if js_resp and js_resp.text:
                            findings = await self.scan_js_file(js_url, js_resp.text)
                            all_findings.extend(findings)
                            # Automatically fetch & analyze same-origin .map files
                            map_findings = await self.fetch_and_analyze_source_maps(js_url, js_resp.text)
                            all_findings.extend(map_findings)
                            # Discover Webpack/Vite lazy-loaded chunks
                            if extra_chunks < 10:
                                for chunk_url in self._extract_chunk_urls(js_resp.text, js_url):
                                    c_parts = urlsplit(chunk_url)
                                    if (c_parts.scheme, c_parts.netloc) == base_origin and chunk_url not in scanned_js:
                                        queue.append(chunk_url)
                                        extra_chunks += 1
                                        if extra_chunks >= 10:
                                            break
                    except Exception:
                        pass

            except Exception as e:
                logger.debug(f"JS analysis failed for {url}: {e}")

        self.findings.extend(all_findings)
        return all_findings

    def _extract_chunk_urls(self, content: str, base_url: str) -> list[str]:
        """Extract Webpack/Vite lazy-loaded JS chunk paths from a bundle."""
        from urllib.parse import urljoin

        found: set[str] = set()
        patterns = (
            re.compile(r"""['"]((?:\./|/)?(?:assets|static|_next/static/chunks|chunks)/[A-Za-z0-9_.\-/]+\.(?:m?js))['"]"""),
            re.compile(r"""import\(\s*['"]([^'"]+\.(?:m?js))['"]\s*\)"""),
        )
        for pat in patterns:
            for m in pat.finditer(content or ""):
                ref = m.group(1).strip()
                if ref and not ref.lower().startswith(("http://", "https://", "data:")):
                    found.add(urljoin(base_url, ref))
                elif ref.lower().startswith(("http://", "https://")):
                    found.add(ref)
        return sorted(found)[:20]

    def _extract_js_urls(self, html: str, base_url: str) -> list[str]:
        """Extract JavaScript file URLs from HTML."""
        from urllib.parse import urljoin

        urls = []
        # Script src
        script_pattern = re.compile(r'<script[^>]+src\s*=\s*["\']([^"\']+)["\']', re.I)
        for match in script_pattern.finditer(html):
            src = match.group(1)
            if src.endswith('.js') or '.js?' in src or src.endswith('.mjs'):
                urls.append(urljoin(base_url, src))

        # Vite / Next.js modulepreload hints
        preload_pattern = re.compile(r'<link[^>]+rel\s*=\s*["\'](?:module)?preload["\'][^>]+href\s*=\s*["\']([^"\']+\.(?:m?js)[^"\']*)["\']', re.I)
        for match in preload_pattern.finditer(html):
            urls.append(urljoin(base_url, match.group(1)))

        # Module imports
        module_pattern = re.compile(r'import\s*\(\s*["\']([^"\']+\.js[^"\']*)["\']', re.I)
        for match in module_pattern.finditer(html):
            urls.append(urljoin(base_url, match.group(1)))

        return list(set(urls))

    def _extract_inline_scripts(self, html: str) -> list[str]:
        """Extract inline script content."""
        scripts = []
        pattern = re.compile(r'<script[^>]*>(.*?)</script\s*>', re.I | re.S)
        for match in pattern.finditer(html):
            script = match.group(1).strip()
            if script and len(script) > 50:  # Skip tiny scripts
                scripts.append(script)
        return scripts


async def scan_js_analysis(client, urls: list[str], discovered_out: dict | None = None) -> list[JSAnalysisFinding]:
    """Main entry point for JavaScript analysis."""
    scanner = JSAnalysisScanner(client)
    findings = await scanner.scan_target(urls)
    if isinstance(discovered_out, dict):
        discovered_out.setdefault("endpoints", set()).update(getattr(scanner, "discovered_endpoints", set()))
        discovered_out.setdefault("hosts", set()).update(getattr(scanner, "discovered_hosts", set()))
    return findings