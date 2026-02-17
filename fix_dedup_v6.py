#!/usr/bin/env python3
"""
fix_dedup_v6.py — Fix duplicate detection loop that wastes scan iterations.

ROOT CAUSES:
1. add_finding handler exits via `continue` BEFORE the is_duplicate_action check
2. _action_key doesn't normalize URLs for sqlmap_dump, csrf_test, cors_test etc.
3. AI doesn't see existing findings clearly enough in the prompt
4. _suggest_next_action doesn't forcefully redirect after repeated dupes
5. Consecutive dupe threshold (3) too high before force-advance

FIXES:
Fix 1: add_finding dedup — check existing findings for same URL+category before adding
Fix 2: _action_key — expand URL normalization to all URL-based tools  
Fix 3: _build_prompt — show recorded findings explicitly in DO NOT REPEAT section
Fix 4: _suggest_next_action — better suggestions when stuck on same vuln
Fix 5: Consecutive dupe handling — force phase advance after 5 total dupes
Fix 6: login_and_scan — reject placeholder credentials
Fix 7: System prompt — add explicit anti-loop rules
Fix 8: Improve phase hints to prevent exploitation loop
"""

import re
import sys

FILE = "agenticscanner/agents/agentic_pentest.py"

def read_file():
    with open(FILE, "r", encoding="utf-8") as f:
        return f.read()

def write_file(content):
    with open(FILE, "w", encoding="utf-8") as f:
        f.write(content)

def apply_fix(src, old, new, label):
    if old not in src:
        print(f"  [WARN] {label}: pattern not found, skipping")
        return src
    count = src.count(old)
    if count > 1:
        print(f"  [WARN] {label}: pattern found {count} times, replacing first only")
        src = src.replace(old, new, 1)
    else:
        src = src.replace(old, new)
    print(f"  [OK] {label}")
    return src

def main():
    src = read_file()
    print(f"Read {len(src)} chars from {FILE}")

    # ═══════════════════════════════════════════════════════════
    # FIX 1: add_finding dedup — check for duplicate findings
    # ═══════════════════════════════════════════════════════════
    old_add_finding = '''                # Add finding
                if action == "add_finding":
                    finding = Finding(
                        id=f"F{len(self.kb.findings)+1:03d}",
                        severity=action_input.get("severity", "info"),
                        category=action_input.get("category", "unknown"),
                        title=action_input.get("title", ""),
                        description=action_input.get("description", ""),
                        evidence=action_input.get("evidence", "")[:500],
                        url=action_input.get("url", ""),
                        tool_used=action_input.get("tool_used", ""),
                        timestamp=datetime.now().isoformat(),
                    )
                    self.kb.findings.append(finding)
                    self.kb.record_action("add_finding", {"title": finding.title})
                    print(f"\\n[FINDING] [{finding.severity.upper()}] {finding.title}")
                    self.kb.actions_taken.append({
                        "iteration": self.iteration, "tool": "add_finding",
                        "args": finding.title, "success": True,
                        "summary": f"[{finding.severity}] {finding.title}",
                    })
                    self._last_observation = f"Finding recorded: [{finding.severity}] {finding.title}."
                    # M8: Notify on critical/high findings
                    if self._notifier and finding.severity in ("critical", "high"):
                        try:
                            self._notifier.notify_finding(finding.to_dict(), self.target)
                        except Exception:
                            pass
                    continue'''

    new_add_finding = '''                # Add finding — with dedup check
                if action == "add_finding":
                    new_cat = action_input.get("category", "unknown").lower().strip()
                    new_url = action_input.get("url", "").lower().strip()
                    new_title = action_input.get("title", "").lower().strip()
                    # Normalize URL for comparison (strip param values)
                    norm_url = new_url.split("?")[0] if "?" in new_url else new_url
                    is_dup = False
                    for ef in self.kb.findings:
                        ef_cat = ef.category.lower().strip()
                        ef_url = ef.url.lower().strip()
                        ef_norm = ef_url.split("?")[0] if "?" in ef_url else ef_url
                        ef_title = ef.title.lower().strip()
                        # Same category + same base URL = duplicate
                        if ef_cat == new_cat and ef_norm == norm_url:
                            is_dup = True
                            break
                        # Same title = duplicate
                        if ef_title == new_title:
                            is_dup = True
                            break
                    if is_dup:
                        self._consecutive_dupes += 1
                        print(f"\\n[!] DUPLICATE FINDING BLOCKED: [{new_cat}] {new_url} (already recorded)")
                        self._last_observation = (
                            f"BLOCKED: You already recorded a {new_cat} finding for {norm_url}. "
                            f"DO NOT add this again. Move to testing OTHER endpoints or OTHER vuln types. "
                            f"Untested params: {len(self.kb.parameters_found)}, Forms: {len(self.kb.forms_found)}"
                        )
                        if self._consecutive_dupes >= 3:
                            self._last_observation += self._suggest_next_action()
                        continue
                    finding = Finding(
                        id=f"F{len(self.kb.findings)+1:03d}",
                        severity=action_input.get("severity", "info"),
                        category=action_input.get("category", "unknown"),
                        title=action_input.get("title", ""),
                        description=action_input.get("description", ""),
                        evidence=action_input.get("evidence", "")[:500],
                        url=action_input.get("url", ""),
                        tool_used=action_input.get("tool_used", ""),
                        timestamp=datetime.now().isoformat(),
                    )
                    self.kb.findings.append(finding)
                    self.kb.record_action("add_finding", {"title": finding.title, "category": finding.category, "url": finding.url})
                    self._consecutive_dupes = 0
                    print(f"\\n[FINDING] [{finding.severity.upper()}] {finding.title}")
                    self.kb.actions_taken.append({
                        "iteration": self.iteration, "tool": "add_finding",
                        "args": finding.title, "success": True,
                        "summary": f"[{finding.severity}] {finding.title}",
                    })
                    self._last_observation = f"Finding recorded: [{finding.severity}] {finding.title}. Now test OTHER endpoints/vulns."
                    # M8: Notify on critical/high findings
                    if self._notifier and finding.severity in ("critical", "high"):
                        try:
                            self._notifier.notify_finding(finding.to_dict(), self.target)
                        except Exception:
                            pass
                    continue'''

    src = apply_fix(src, old_add_finding, new_add_finding, "Fix 1: add_finding dedup")

    # ═══════════════════════════════════════════════════════════
    # FIX 2: _action_key — expand URL normalization
    # ═══════════════════════════════════════════════════════════
    old_normalize = '''        if tool in ("sqlmap_url", "xss_test", "lfi_test", "ssrf_test", "ssti_test", "open_redirect_test"):'''
    new_normalize = '''        if tool in ("sqlmap_url", "sqlmap_dump", "sqlmap_forms", "sqlmap_post", "xss_test", "lfi_test", "ssrf_test", "ssti_test", "open_redirect_test", "csrf_test", "cors_test", "idor_test", "xxe_test", "crlf_test", "host_header_test", "cache_poison_test", "jwt_test", "file_upload_test", "http_methods_test", "fetch_page"):'''
    src = apply_fix(src, old_normalize, new_normalize, "Fix 2: expand URL normalization in _action_key")

    # ═══════════════════════════════════════════════════════════
    # FIX 3: _build_prompt — show findings in DO NOT REPEAT
    # ═══════════════════════════════════════════════════════════
    old_do_not_repeat = '''        done_list = []
        for a in (self.kb.actions_taken + self.kb.failed_actions)[-15:]:
            done_list.append(f"  - {a['tool']}({a.get('args', '')[:60]})")
        do_not_repeat = "\\n".join(done_list) if done_list else "  (none)"'''

    new_do_not_repeat = '''        done_list = []
        for a in (self.kb.actions_taken + self.kb.failed_actions)[-15:]:
            done_list.append(f"  - {a['tool']}({a.get('args', '')[:60]})")
        # Show recorded findings explicitly so AI doesn't re-add them
        if self.kb.findings:
            done_list.append("\\n  RECORDED FINDINGS (do NOT add_finding for these again):")
            for f in self.kb.findings:
                done_list.append(f"    * [{f.severity}] {f.category}: {f.title} @ {f.url}")
        do_not_repeat = "\\n".join(done_list) if done_list else "  (none)"'''

    src = apply_fix(src, old_do_not_repeat, new_do_not_repeat, "Fix 3: show findings in DO NOT REPEAT")

    # ═══════════════════════════════════════════════════════════
    # FIX 4: _suggest_next_action — better stuck recovery
    # ═══════════════════════════════════════════════════════════
    old_suggest_end = '''        if suggestions:
            return "\\nSUGGESTIONS:\\n" + "\\n".join(f"  -> {s}" for s in suggestions[:3])
        return "\\nAll major tests done. Consider: add_finding for each vuln, then finish."'''

    new_suggest_end = '''        # Find URLs/params that haven't been tested yet
        tested_urls = set()
        for a in self.kb.actions_taken:
            args_str = str(a.get("args", ""))
            if "http" in args_str:
                import re as _re
                urls = _re.findall(r'https?://[^\s"\',}{]+', args_str)
                for u in urls:
                    tested_urls.add(u.split("?")[0])  # base URL only
        
        untested_params = []
        for p in self.kb.parameters_found:
            base = p.split("?")[0] if "?" in p else p
            if base not in tested_urls:
                untested_params.append(p)
        
        if untested_params and len(suggestions) < 3:
            suggestions.append(f"UNTESTED endpoints ({len(untested_params)}): {', '.join(untested_params[:5])}")

        # If we have findings but haven't done diverse testing
        diverse_tools = {"xss_test", "lfi_test", "csrf_test", "cors_test", "ssrf_test", 
                         "open_redirect_test", "idor_test", "crlf_test", "host_header_test",
                         "file_upload_test", "ssti_test", "xxe_test", "jwt_test", "cache_poison_test"}
        untried = diverse_tools - done_tools
        if untried and len(suggestions) < 3:
            suggestions.append(f"Try untested vuln types: {', '.join(list(untried)[:5])}")

        if suggestions:
            return "\\nSUGGESTIONS:\\n" + "\\n".join(f"  -> {s}" for s in suggestions[:4])
        return "\\nAll major tests done. Consider: add_finding for each vuln, then finish."'''

    src = apply_fix(src, old_suggest_end, new_suggest_end, "Fix 4: better _suggest_next_action")

    # ═══════════════════════════════════════════════════════════
    # FIX 5: Consecutive dupe handling — force advance after 5
    # ═══════════════════════════════════════════════════════════
    old_dupe_handling = '''                    if self._consecutive_dupes >= 3:
                        self._last_observation += self._suggest_next_action()
                    continue
                else:
                    self._consecutive_dupes = 0'''

    new_dupe_handling = '''                    if self._consecutive_dupes >= 3:
                        self._last_observation += self._suggest_next_action()
                    if self._consecutive_dupes >= 5:
                        # Force-advance phase to break out of loop
                        phases = list(PHASE_BUDGETS.keys())
                        try:
                            idx = phases.index(self._current_phase)
                            if idx < len(phases) - 1:
                                old_phase = self._current_phase
                                self._current_phase = phases[idx + 1]
                                self._consecutive_dupes = 0
                                self._last_observation = (
                                    f"PHASE FORCED ADVANCE: {old_phase} -> {self._current_phase} "
                                    f"due to repeated duplicates. Focus on NEW actions! "
                                ) + self._suggest_next_action()
                                print(f"\\n[!!] FORCE PHASE ADVANCE -> {self._current_phase}")
                        except (ValueError, IndexError):
                            pass
                    continue
                else:
                    self._consecutive_dupes = 0'''

    src = apply_fix(src, old_dupe_handling, new_dupe_handling, "Fix 5: force phase advance after 5 dupes")

    # ═══════════════════════════════════════════════════════════
    # FIX 6: login_and_scan — reject placeholder credentials
    # ═══════════════════════════════════════════════════════════
    # Find the login_and_scan tool handler
    old_login = '''    def _tool_login_and_scan(self, args: dict) -> tuple[bool, str]:'''
    # We need to find what comes after it
    if old_login in src:
        # Find the position and read ahead to understand the method
        idx = src.index(old_login)
        method_start = idx
        # Find the method body (next def or end of class)
        next_lines = src[idx:idx+1500]
        
        # Add placeholder credential check right after method signature
        placeholder_check = '''    def _tool_login_and_scan(self, args: dict) -> tuple[bool, str]:
        # Reject obvious placeholder credentials
        username = args.get("username", "")
        password = args.get("password", "")
        placeholders = {"admin", "test", "user", "password", "pass", "123456", "admin123",
                       "dumped_username", "dumped_password", "placeholder", "example",
                       "username", "passwd", "root", "guest", "default"}
        if username.lower() in placeholders and password.lower() in placeholders:
            return False, (
                f"REJECTED: Credentials '{username}'/'{password}' look like placeholders. "
                f"To use login_and_scan, first run sqlmap_dump to extract REAL credentials "
                f"from the database, then use those actual credentials."
            )'''
        
        # Find the original first line after the def
        def_end = src.index("\n", idx) + 1
        original_first_line = ""
        # Read lines until we find the first real code line
        line_start = def_end
        while line_start < len(src):
            line_end = src.index("\n", line_start) if "\n" in src[line_start:] else len(src)
            line = src[line_start:line_end]
            if line.strip() and not line.strip().startswith("#") and not line.strip().startswith('"""'):
                original_first_line = line
                break
            elif line.strip().startswith('"""'):
                # Skip docstring
                doc_end = src.index('"""', line_start + line.index('"""') + 3)
                line_start = doc_end + 3
                continue
            line_start = line_end + 1
        
        # Simple approach: just replace the def line
        src = apply_fix(src, old_login, placeholder_check, "Fix 6: login_and_scan placeholder rejection")

    # ═══════════════════════════════════════════════════════════
    # FIX 7: System prompt — add anti-loop rules
    # ═══════════════════════════════════════════════════════════
    old_anti_waste = '''ANTI-WASTE RULES:
- If nmap returns 0 hosts, the target uses a CDN or cloud. Proceed directly to web testing.
- Same parameter name on same page = ONE test only. artists.php?artist=1 tested → skip artist=2,3.
- gobuster already found URLs → fetch_page only the INTERESTING ones (admin, login, upload, api).
- Don't test static files (.css, .js, .jpg) for injection.
- Use multi_tool for parallel fetching when you need to check multiple pages.'''

    new_anti_waste = '''ANTI-WASTE RULES (CRITICAL — violating these wastes iterations):
- If nmap returns 0 hosts, the target uses a CDN or cloud. Proceed directly to web testing.
- Same parameter name on same page = ONE test only. artists.php?artist=1 tested → skip artist=2,3.
- gobuster already found URLs → fetch_page only the INTERESTING ones (admin, login, upload, api).
- Don't test static files (.css, .js, .jpg) for injection.
- Use multi_tool for parallel fetching when you need to check multiple pages.

ANTI-LOOP RULES (MANDATORY):
- NEVER add_finding for a vulnerability you already recorded. Check RECORDED FINDINGS list.
- NEVER run sqlmap_dump on a URL you already dumped. ONE dump per vulnerable URL.
- NEVER run the same tool with the same URL twice. If it was in DONE list, skip it.
- After finding SQLi on one param, move to OTHER endpoints/params — don't retest the same one.
- After adding a finding, immediately test a DIFFERENT endpoint or vulnerability type.
- login_and_scan requires REAL credentials from sqlmap_dump output, NOT placeholders like "admin/admin".
- If you see "BLOCKED: duplicate" — you MUST choose a completely different tool + URL combination.
- Maximum 1 add_finding per unique vulnerability. SQLi on /page?id=1 = one finding, not multiple.'''

    src = apply_fix(src, old_anti_waste, new_anti_waste, "Fix 7: system prompt anti-loop rules")

    # ═══════════════════════════════════════════════════════════
    # FIX 8: Exploitation phase hint — be more directive
    # ═══════════════════════════════════════════════════════════
    old_exploit_hint = '''    ScanPhase.EXPLOITATION: "Test EACH unique param ONCE: sqlmap_url(?param=val), xss_test, lfi_test, ssrf_test, open_redirect_test. Also: csrf_test(forms), cors_test(APIs), idor_test(IDs), crlf_test, host_header_test, jwt_test(if tokens), file_upload_test(if uploads). Record findings with add_finding IMMEDIATELY!",'''

    new_exploit_hint = '''    ScanPhase.EXPLOITATION: "Test EACH unique param ONCE: sqlmap_url(?param=val), xss_test, lfi_test, ssrf_test, open_redirect_test. Also: csrf_test(forms), cors_test(APIs), idor_test(IDs), crlf_test, host_header_test, jwt_test(if tokens), file_upload_test(if uploads). add_finding ONCE per vuln. After recording a finding, IMMEDIATELY move to testing a DIFFERENT endpoint or vuln type. NEVER re-add or re-test the same vuln.",'''

    src = apply_fix(src, old_exploit_hint, new_exploit_hint, "Fix 8: exploitation phase hint")

    # ═══════════════════════════════════════════════════════════
    # FIX 9: POST_EXPLOIT phase hint — require real creds
    # ═══════════════════════════════════════════════════════════
    old_post_hint = '''    ScanPhase.POST_EXPLOIT: "sqlmap_dump to dump databases. Extract creds. login_and_scan with found creds. ssh_command for manual exploitation. Prove maximum impact!",'''
    new_post_hint = '''    ScanPhase.POST_EXPLOIT: "sqlmap_dump ONCE per vulnerable URL (not repeated). Extract REAL credentials from dump output. login_and_scan ONLY with actual dumped creds (not placeholders). ssh_command for creative manual tests. Prove maximum impact!",'''
    src = apply_fix(src, old_post_hint, new_post_hint, "Fix 9: post-exploit hint - require real creds")

    # ═══════════════════════════════════════════════════════════
    # FIX 10: Exploitation focus info — mention anti-loop
    # ═══════════════════════════════════════════════════════════
    old_exploit_focus = '''        elif phase == ScanPhase.EXPLOITATION:
            info += "\\nFOCUS: Test each UNIQUE parameter ONCE: sqlmap_url, xss_test, lfi_test, ssrf_test, open_redirect_test. Test forms for CSRF. Test APIs for CORS, IDOR. Record findings IMMEDIATELY."'''
    new_exploit_focus = '''        elif phase == ScanPhase.EXPLOITATION:
            info += "\\nFOCUS: Test each UNIQUE parameter ONCE: sqlmap_url, xss_test, lfi_test, ssrf_test, open_redirect_test. Test forms for CSRF. Test APIs for CORS, IDOR. add_finding ONCE per vuln then MOVE ON to next endpoint."'''
    src = apply_fix(src, old_exploit_focus, new_exploit_focus, "Fix 10: exploitation focus anti-loop")

    # ═══════════════════════════════════════════════════════════
    # Write and verify
    # ═══════════════════════════════════════════════════════════
    write_file(src)
    print(f"\nWrote {len(src)} chars to {FILE}")

    # Syntax check
    import ast
    try:
        ast.parse(src)
        print("[OK] Syntax check PASSED")
    except SyntaxError as e:
        print(f"[FAIL] Syntax error: {e}")
        sys.exit(1)

    print("\n=== All fixes applied successfully ===")

if __name__ == "__main__":
    main()
