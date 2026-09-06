"""
JavaScript Analyzer Tool — Static analysis of client-side JavaScript.

Capabilities:
  - API endpoint extraction from JS bundles
  - Source map detection and download
  - API key / secret detection in JS
  - DOM XSS sink/source mapping
  - Webpack chunk discovery and analysis
  - Postmessage handler analysis
  - Hidden route discovery (SPA frameworks)
  - Dependency version extraction (for CVE matching)
"""
import json
import logging
import re
from typing import Optional

from agenticscanner.tools.base import BaseTool, ToolResult

logger = logging.getLogger(__name__)

# Patterns for secret detection in JavaScript
SECRET_PATTERNS = {
    "aws_access_key": r"AKIA[0-9A-Z]{16}",
    "aws_secret_key": r"(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*['\"]([A-Za-z0-9/+=]{40})['\"]",
    "google_api_key": r"AIza[0-9A-Za-z\-_]{35}",
    "google_oauth": r"[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com",
    "github_token": r"gh[pousr]_[A-Za-z0-9_]{36,}",
    "slack_token": r"xox[baprs]-[0-9]+-[0-9]+-[A-Za-z0-9]+",
    "slack_webhook": r"https://hooks\.slack\.com/services/T[a-zA-Z0-9_]{8}/B[a-zA-Z0-9_]{8}/[a-zA-Z0-9_]{24}",
    "stripe_key": r"(?:sk|pk)_(?:test|live)_[0-9a-zA-Z]{24,}",
    "firebase_key": r"AIza[0-9A-Za-z]{35}",
    "jwt_token": r"eyJ[A-Za-z0-9-_]+\.eyJ[A-Za-z0-9-_]+\.[A-Za-z0-9-_.+/=]+",
    "private_key": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
    "generic_api_key": r"(?:api[_-]?key|apikey|api_secret)\s*[:=]\s*['\"]([A-Za-z0-9_\-]{16,})['\"]",
    "generic_secret": r"(?:secret|password|passwd|token)\s*[:=]\s*['\"]([^'\"]{8,})['\"]",
    "authorization_header": r"['\"](?:Authorization|Bearer)\s*[:]\s*['\"]?\s*([A-Za-z0-9._\-+/=]{20,})",
    "mailgun_key": r"key-[0-9a-zA-Z]{32}",
    "twilio_sid": r"AC[a-zA-Z0-9_\-]{32}",
    "sendgrid_key": r"SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43}",
    "heroku_api": r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
}

# DOM XSS sinks — functions/properties that execute or render user input
DOM_SINKS = [
    r"\.innerHTML\s*=",
    r"\.outerHTML\s*=",
    r"document\.write\s*\(",
    r"document\.writeln\s*\(",
    r"eval\s*\(",
    r"setTimeout\s*\(\s*['\"]",
    r"setInterval\s*\(\s*['\"]",
    r"Function\s*\(",
    r"\.insertAdjacentHTML\s*\(",
    r"\.src\s*=",
    r"\.href\s*=",
    r"\.action\s*=",
    r"window\.location\s*=",
    r"location\.(?:href|replace|assign)\s*(?:=|\()",
    r"\.setAttribute\s*\(\s*['\"](?:on\w+|href|src|action)['\"]",
    r"jquery\.html\s*\(",
    r"\$\s*\(\s*['\"]<",
    r"\.append\s*\(",
    r"\.prepend\s*\(",
    r"React\.createElement\s*\(\s*['\"]div['\"].*dangerouslySetInnerHTML",
    r"v-html\s*=",
    r"\[innerHTML\]\s*=",
]

# DOM XSS sources — user-controllable data entry points
DOM_SOURCES = [
    r"location\.(?:hash|search|href|pathname)",
    r"document\.(?:URL|documentURI|baseURI|referrer|cookie)",
    r"window\.name",
    r"(?:URL|URLSearchParams)\s*\(",
    r"postMessage",
    r"localStorage\.getItem",
    r"sessionStorage\.getItem",
    r"\.getAttribute\s*\(",
    r"document\.getElementById\s*\(",
    r"window\.location\.(?:hash|search)",
]


class JSAnalyzerTool(BaseTool):
    """JavaScript static analysis tool for security assessment."""

    name = "js_analyzer_tool"
    description = "JavaScript analysis: endpoints, secrets, DOM XSS, source maps"
    binary_name = "curl"

    def discover_js_files(self, url: str,
                          headers: Optional[dict] = None) -> ToolResult:
        """
        Discover JavaScript files referenced in the target page.
        """
        cmd = ["curl", "-s", url]
        if headers:
            for k, v in headers.items():
                cmd.extend(["-H", f"{k}: {v}"])

        result = self._run_command(cmd, timeout=15)

        if result.success:
            result.parsed_data = self._extract_js_urls(result.stdout, url)

        return result

    def analyze_js(self, js_url: str,
                   headers: Optional[dict] = None) -> ToolResult:
        """
        Download and analyze a JavaScript file for security issues.
        """
        cmd = ["curl", "-s", "--max-time", "30", js_url]
        if headers:
            for k, v in headers.items():
                cmd.extend(["-H", f"{k}: {v}"])

        result = self._run_command(cmd, timeout=35)

        if result.success and result.stdout:
            js_content = result.stdout
            analysis = {
                "url": js_url,
                "size": len(js_content),
                "endpoints": self._extract_endpoints(js_content),
                "secrets": self._scan_secrets(js_content),
                "dom_xss": self._find_dom_xss(js_content),
                "dependencies": self._extract_dependencies(js_content),
                "source_map": self._check_source_map(js_url, js_content),
                "postmessage_handlers": self._find_postmessage(js_content),
                "spa_routes": self._extract_routes(js_content),
            }
            result.parsed_data = analysis

        return result

    def check_source_maps(self, js_url: str,
                          headers: Optional[dict] = None) -> ToolResult:
        """
        Check for exposed source maps (.map files).
        Source maps can expose original source code.
        """
        results = {"source_maps": []}

        # Common source map patterns
        map_urls = [
            f"{js_url}.map",
            js_url.replace(".js", ".js.map"),
            js_url.replace(".min.js", ".js.map"),
        ]

        for map_url in map_urls:
            cmd = ["curl", "-s", "-o", "/dev/null", "-w",
                   "%{http_code}|%{size_download}", map_url]
            if headers:
                for k, v in headers.items():
                    cmd.extend(["-H", f"{k}: {v}"])

            result = self._run_command(cmd, timeout=10)
            parts = result.stdout.split("|")
            status = parts[0] if parts else ""
            size = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0

            if status == "200" and size > 100:
                results["source_maps"].append({
                    "url": map_url,
                    "size": size,
                    "accessible": True,
                })

        results["exposed"] = len(results["source_maps"]) > 0

        return ToolResult(
            tool_name=self.name,
            command=f"check_source_maps {js_url}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def webpack_chunk_discovery(self, base_url: str,
                                headers: Optional[dict] = None) -> ToolResult:
        """
        Discover Webpack chunks by brute-forcing common chunk IDs.
        """
        results = {"chunks_found": []}
        base_url = base_url.rstrip("/")

        # Common webpack chunk patterns
        patterns = [
            "{base}/static/js/{id}.chunk.js",
            "{base}/static/js/{id}.js",
            "{base}/js/chunk-{id}.js",
            "{base}/dist/{id}.js",
            "{base}/build/static/js/{id}.chunk.js",
            "{base}/assets/js/{id}.js",
            "{base}/_next/static/chunks/{id}.js",
        ]

        # Test chunk IDs 0-20 and common named chunks
        chunk_ids = list(range(21)) + [
            "main", "vendor", "runtime", "app", "common",
            "polyfills", "vendors~main", "react", "framework",
        ]

        for pattern in patterns:
            for chunk_id in chunk_ids:
                url = pattern.format(base=base_url, id=chunk_id)
                cmd = ["curl", "-s", "-o", "/dev/null", "-w",
                       "%{http_code}|%{size_download}", url]
                if headers:
                    for k, v in headers.items():
                        cmd.extend(["-H", f"{k}: {v}"])

                result = self._run_command(cmd, timeout=5)
                parts = result.stdout.split("|")
                status = parts[0] if parts else ""
                size = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0

                if status == "200" and size > 100:
                    results["chunks_found"].append({
                        "url": url,
                        "size": size,
                    })

            if results["chunks_found"]:
                break  # Found the right pattern

        results["total_found"] = len(results["chunks_found"])

        return ToolResult(
            tool_name=self.name,
            command=f"webpack_chunks {base_url}",
            stdout=json.dumps(results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=results,
        )

    def full_js_analysis(self, url: str,
                         headers: Optional[dict] = None) -> ToolResult:
        """Run full JavaScript security analysis for a target."""
        all_results = {}

        # Step 1: Discover JS files
        discover_result = self.discover_js_files(url, headers)
        js_urls = discover_result.parsed_data.get("js_urls", []) if discover_result.parsed_data else []
        all_results["discovered_files"] = len(js_urls)

        # Step 2: Analyze each JS file (limit to 10)
        all_endpoints = []
        all_secrets = []
        all_dom_xss = []
        all_routes = []

        for js_url in js_urls[:10]:
            analysis = self.analyze_js(js_url, headers)
            if analysis.parsed_data:
                all_endpoints.extend(analysis.parsed_data.get("endpoints", []))
                all_secrets.extend(analysis.parsed_data.get("secrets", []))
                all_dom_xss.extend(analysis.parsed_data.get("dom_xss", []))
                all_routes.extend(analysis.parsed_data.get("spa_routes", []))

        # Step 3: Check source maps
        source_maps = []
        for js_url in js_urls[:5]:
            sm_result = self.check_source_maps(js_url, headers)
            if sm_result.parsed_data and sm_result.parsed_data.get("exposed"):
                source_maps.extend(sm_result.parsed_data.get("source_maps", []))

        # Step 4: Webpack chunks
        chunk_result = self.webpack_chunk_discovery(url, headers)
        chunks = chunk_result.parsed_data.get("chunks_found", []) if chunk_result.parsed_data else []

        # Deduplicate
        unique_endpoints = list(set(all_endpoints))
        unique_routes = list(set(all_routes))

        all_results.update({
            "endpoints": unique_endpoints[:100],
            "endpoint_count": len(unique_endpoints),
            "secrets": all_secrets[:50],
            "secret_count": len(all_secrets),
            "dom_xss_sinks": all_dom_xss[:50],
            "dom_xss_count": len(all_dom_xss),
            "spa_routes": unique_routes[:50],
            "source_maps_exposed": source_maps,
            "webpack_chunks": len(chunks),
        })

        # Summary
        findings = []
        if all_secrets:
            findings.append(f"{len(all_secrets)} secrets/API keys found in JS")
        if all_dom_xss:
            findings.append(f"{len(all_dom_xss)} DOM XSS sinks identified")
        if source_maps:
            findings.append(f"{len(source_maps)} source maps exposed")

        all_results["summary"] = {
            "findings": findings,
            "risk_level": "high" if all_secrets else ("medium" if all_dom_xss else "low"),
        }

        return ToolResult(
            tool_name=self.name,
            command=f"full_js_analysis {url}",
            stdout=json.dumps(all_results, indent=2),
            stderr="",
            return_code=0,
            execution_time=0,
            success=True,
            parsed_data=all_results,
        )

    # ---- Internal extraction methods ----

    def _extract_js_urls(self, html: str, base_url: str) -> dict:
        """Extract JavaScript URLs from HTML."""
        import urllib.parse

        # <script src="...">
        src_matches = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html, re.IGNORECASE)

        # Also look for runtime chunk references
        chunk_matches = re.findall(r'["\']([^"\']*\.(?:chunk\.)?js(?:\?[^"\']*)?)["\']', html)

        all_urls = set()
        for match in src_matches + chunk_matches:
            if match.startswith("//"):
                match = "https:" + match
            elif match.startswith("/"):
                parsed = urllib.parse.urlparse(base_url)
                match = f"{parsed.scheme}://{parsed.netloc}{match}"
            elif not match.startswith("http"):
                match = urllib.parse.urljoin(base_url, match)

            # Filter out obvious non-targets
            if "google" not in match and "facebook" not in match and "analytics" not in match:
                all_urls.add(match)

        return {"js_urls": sorted(all_urls), "count": len(all_urls)}

    def _extract_endpoints(self, js: str) -> list[str]:
        """Extract API endpoints from JavaScript code."""
        patterns = [
            r'["\'](/api/[^"\'?\s]+)',
            r'["\'](/v[0-9]+/[^"\'?\s]+)',
            r'fetch\s*\(\s*["\']([^"\']+)',
            r'axios\.[a-z]+\s*\(\s*["\']([^"\']+)',
            r'\.(?:get|post|put|delete|patch)\s*\(\s*["\']([^"\']+)',
            r'url\s*[:=]\s*["\']([^"\']*(?:api|v[0-9])[^"\']*)',
            r'endpoint\s*[:=]\s*["\']([^"\']+)',
            r'baseURL\s*[:=]\s*["\']([^"\']+)',
            r'XMLHttpRequest.*?\.open\([^,]+,\s*["\']([^"\']+)',
        ]
        endpoints = set()
        for pattern in patterns:
            for match in re.findall(pattern, js):
                if len(match) > 3 and not match.endswith(".js") and not match.endswith(".css"):
                    endpoints.add(match)
        return sorted(endpoints)

    def _scan_secrets(self, js: str) -> list[dict]:
        """Scan for secrets and API keys in JavaScript."""
        found = []
        for secret_type, pattern in SECRET_PATTERNS.items():
            matches = re.findall(pattern, js)
            for match in matches:
                # Skip short or common false positives
                value = match if isinstance(match, str) else str(match)
                if len(value) < 8:
                    continue
                if value.lower() in ("your_api_key", "your-api-key", "replace_me",
                                      "xxx", "yyy", "placeholder"):
                    continue
                found.append({
                    "type": secret_type,
                    "value": value[:50] + "..." if len(value) > 50 else value,
                    "preview": value[:20],
                })
        return found

    def _collect_tainted_vars(self, js: str) -> dict:
        """Intra-file, assignment-level taint. Seed variables whose initializer reads a DOM source,
        then propagate taint transitively through `x = <expr referencing a tainted var>` to a
        fixpoint. Returns {var_name: origin_source_string}. Not a full AST engine, but REAL def-use
        data-flow — a substantial upgrade over 'a source appears within 200 chars of a sink'."""
        src_re = re.compile("|".join(DOM_SOURCES))
        # LHS = RHS (optional var/let/const decl), RHS captured up to a statement boundary.
        assign_re = re.compile(r"(?:\b(?:var|let|const)\s+)?([A-Za-z_$][\w$]*)\s*=\s*([^;\n]{1,300})")
        assigns = [(m.group(1), m.group(2)) for m in assign_re.finditer(js)
                   if m.group(1) not in ("if", "for", "while", "switch", "return", "else")]
        tainted: dict = {}
        for name, rhs in assigns:                        # seed: variable initialized from a source
            if name not in tainted and src_re.search(rhs):
                tainted[name] = src_re.search(rhs).group(0)
        for _ in range(6):                               # propagate to a fixpoint (bounded)
            grew = False
            for name, rhs in assigns:
                if name in tainted:
                    continue
                for tv in list(tainted):
                    if re.search(r"\b" + re.escape(tv) + r"\b", rhs):
                        tainted[name] = tainted[tv]
                        grew = True
                        break
            if not grew:
                break
        return tainted

    def _find_dom_xss(self, js: str) -> list[dict]:
        """Find DOM XSS sinks and REAL source->sink flows via assignment-level taint tracking (was a
        ±200-char proximity heuristic). `high_risk` now means a source or a tainted variable actually
        reaches the sink's argument, not merely appears near it."""
        findings = []
        tainted = self._collect_tainted_vars(js)
        src_re = re.compile("|".join(DOM_SOURCES))
        # every var in `tainted` is confirmed source-derived (seeded from a DOM source), so match all
        # of them in sink arguments — including 1-char names, which dominate minified bundles.
        tnames = sorted(tainted, key=len, reverse=True)   # longest-first so alternation prefers full names
        tvar_re = re.compile(r"\b(" + "|".join(re.escape(t) for t in tnames) + r")\b") if tnames else None

        for pattern in DOM_SINKS:
            for match in re.finditer(pattern, js):
                start = max(0, match.start() - 50)
                end = min(len(js), match.end() + 50)
                context = js[start:end].replace("\n", " ")
                # the sink's argument / assigned value: text right after the sink up to a boundary.
                arg = js[match.end():min(len(js), match.end() + 200)].split(";")[0].split("\n")[0]
                ds = src_re.search(arg)                         # a source flows DIRECTLY into the sink
                tv = tvar_re.search(arg) if tvar_re else None   # a TAINTED variable flows into the sink
                tainted_flow = bool(ds or tv)
                if ds:
                    flow = f"{ds.group(0)} -> {match.group().strip()}"
                elif tv:
                    flow = f"{tainted.get(tv.group(1), 'source')} -> {tv.group(1)} -> {match.group().strip()}"
                else:
                    flow = ""
                near = bool(src_re.search(js[max(0, match.start() - 200):min(len(js), match.end() + 200)]))
                findings.append({
                    "sink": match.group()[:80],
                    "context": context[:150],
                    "source_nearby": near,          # weak proximity signal (kept for visibility)
                    "tainted": tainted_flow,        # a real data-flow reaches the sink
                    "flow": flow[:160],
                    "high_risk": tainted_flow,      # high-risk = confirmed flow, not mere proximity
                })
        # real flows first, then dedup
        seen = set()
        out = []
        for f in sorted(findings, key=lambda x: (not x["tainted"],)):
            k = (f["sink"], f["flow"], f["context"][:40])
            if k in seen:
                continue
            seen.add(k)
            out.append(f)
        return out[:50]

    def _extract_dependencies(self, js: str) -> list[dict]:
        """Extract library versions from JavaScript bundle."""
        deps = []
        version_patterns = [
            r'(?:React|react).*?["\'](\d+\.\d+\.\d+)',
            r'(?:Angular|angular).*?["\'](\d+\.\d+\.\d+)',
            r'(?:Vue|vue).*?["\'](\d+\.\d+\.\d+)',
            r'jQuery v?(\d+\.\d+\.\d+)',
            r'lodash.*?(\d+\.\d+\.\d+)',
            r'axios.*?(\d+\.\d+\.\d+)',
            r'moment.*?(\d+\.\d+\.\d+)',
        ]
        lib_names = ["react", "angular", "vue", "jquery", "lodash", "axios", "moment"]

        for pattern, lib in zip(version_patterns, lib_names):
            match = re.search(pattern, js, re.IGNORECASE)
            if match:
                deps.append({"library": lib, "version": match.group(1)})

        return deps

    def _check_source_map(self, js_url: str, js_content: str) -> dict:
        """Check for source map reference in JS file."""
        match = re.search(r"//[#@]\s*sourceMappingURL\s*=\s*(\S+)", js_content)
        if match:
            map_url = match.group(1)
            if not map_url.startswith("data:"):
                return {"referenced": True, "url": map_url}
        return {"referenced": False}

    def _find_postmessage(self, js: str) -> list[dict]:
        """Find postMessage handlers that might be exploitable."""
        handlers = []
        # Look for addEventListener("message", ...)
        pattern = r'addEventListener\s*\(\s*["\']message["\']'
        for match in re.finditer(pattern, js):
            start = max(0, match.start() - 50)
            end = min(len(js), match.end() + 300)
            context = js[start:end].replace("\n", " ")

            # Check if origin is validated
            origin_check = "origin" in context.lower()
            handlers.append({
                "context": context[:200],
                "origin_validated": origin_check,
                "potentially_vulnerable": not origin_check,
            })

        return handlers

    def _extract_routes(self, js: str) -> list[str]:
        """Extract SPA routes from JavaScript."""
        routes = set()
        patterns = [
            r'path\s*:\s*["\']([/][^"\']*)',
            r'route\s*:\s*["\']([/][^"\']*)',
            r'to\s*[:=]\s*["\']([/][^"\']*)',
            r'navigate\s*\(\s*["\']([/][^"\']*)',
            r'push\s*\(\s*["\']([/][^"\']*)',
            r'replace\s*\(\s*["\']([/][^"\']*)',
            r'redirect\s*[:=]\s*["\']([/][^"\']*)',
        ]
        for pattern in patterns:
            for match in re.findall(pattern, js):
                if len(match) > 1 and not match.endswith(".js"):
                    routes.add(match)
        return sorted(routes)
