"""Tool policy profiles for execution control.

This module defines tool categorization for policy-based execution control.
REVIEWED_TOOLS: Tools that have been reviewed and approved for use.
EXTERNAL_TOOLS: Tools that require external SSH transport (deprecated - kept for compatibility).
BROWSER_TOOLS: Tools that require browser automation.
"""
from __future__ import annotations

# Tools that have been reviewed and are approved for use in policy mode
REVIEWED_TOOLS: set[str] = {
    # Core scanning tools
    "web_audit",
    "api_audit",
    "api_discover",
    "api_spec",
    "api_full_scan",
    "api_ratelimit",
    "api_bfla",
    "api_bola",
    "api_mass_assign",
    # Authentication
    "login",
    "login_and_scan",
    "set_auth",
    "auth_session_fix",
    "auth_pwd_reset",
    "auth_jwt_alg",
    "auth_jwt_none",
    "auth_oauth_state",
    "auth_2fa_bypass",
    # Web vulnerability testing
    "xss_test",
    "sqli_test",
    "sqli_probe",
    "lfi_test",
    "ssti_test",
    "cmdi_test",
    "ssrf_test",
    "open_redirect_test",
    "crlf_test",
    "xxe_test",
    "nosqli_test",
    "host_header_test",
    "rate_limit_test",
    "csrf_test",
    "idor_test",
    "access_control_test",
    "file_upload_test",
    "clickjacking_test",
    "cors_test",
    "cache_poison_test",
    "smuggling_test",
    "http2_check",
    "http_methods_test",
    "security_headers",
    "ssl_test",
    "websocket_test",
    "graphql_test",
    "grpc_test",
    "stored_xss_test",
    "race_condition_test",
    "deserialization_test",
    # Recon & Discovery
    "recon_async",
    "net_discover",
    "nmap_scan",
    "nikto_scan",
    "gobuster_dir",
    "dirsearch",
    "subfinder",
    "whatweb",
    "wafw00f",
    "dns_recon",
    "theharvester",
    "shodan_search",
    "subdomain_takeover_test",
    "wayback_urls",
    # Exploitation
    "execute_exploit_chain",
    "searchsploit",
    "sqlmap_url",
    "sqlmap_post",
    "sqlmap_forms",
    "sqlmap_dump",
    "dalfox_xss",
    "commix_test",
    "nuclei_scan",
    "hydra_brute",
    # Metasploit - now reviewed and approved
    "metasploit_search",
    "metasploit_execute",
    # Browser
    "browser_scan",
    "browser_crawl",
    "browser_xss",
    # Proxy/Scanner integration
    "zap_scan",
    "zap_spider",
    "zap_alerts",
    "burp_scan",
    # Active Directory
    "ad_enum",
    "ldap_enum",
    "kerberoast",
    "dcsync",
    "bloodhound",
    "crackmapexec",
    "ntlm_relay",
    "certipy",
    "smb_enum",
    "privesc_enum",
    # Post-exploitation
    "pivot",
    "solve_captcha",
    # Misc
    "fetch_page",
    "curl_get",
    "curl_post",
    "js_analyze",
    "jwt_test",
}

# Tools that require browser automation
BROWSER_TOOLS: set[str] = {
    "browser_scan",
    "browser_crawl",
    "browser_xss",
}

# Legacy: External tools that require SSH transport (deprecated - all tools now use direct execution)
# Kept for backward compatibility with tests
EXTERNAL_TOOLS: set[str] = set()


def profile_error(tool: str, policy_mode: str | None) -> str | None:
    """Return error message if tool is not allowed in current policy mode, else None."""
    if policy_mode is None:
        return None
    if tool in EXTERNAL_TOOLS:
        return f"Tool '{tool}' requires external SSH transport which is disabled in policy mode '{policy_mode}'"
    if tool in BROWSER_TOOLS and policy_mode != "observe":
        return f"Browser tool '{tool}' not allowed in policy mode '{policy_mode}'"
    return None