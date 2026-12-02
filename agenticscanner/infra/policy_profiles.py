"""Reviewed application profiles. Unreviewed target transports fail before handlers."""

HTTP_TOOLS = frozenset({
    "curl_get", "curl_post", "fetch_page", "security_headers", "js_analyze", "sqli_probe",
    "sqli_test", "nosqli_test", "cmdi_test", "stored_xss_test", "access_control_test",
    "crawl_and_extract_params", "xss_test", "lfi_test", "ssrf_test", "ssti_test",
    "csrf_test", "cors_test", "open_redirect_test", "idor_test", "jwt_test", "xxe_test",
    "crlf_test", "host_header_test", "cache_poison_test", "web_audit",
})
WRAPPER_TOOLS = frozenset({
    "api_discover", "api_bola", "api_bfla", "api_ratelimit", "api_mass_assign", "api_full_scan",
    "auth_jwt_none", "auth_jwt_alg", "auth_oauth_state", "auth_pwd_reset", "auth_2fa_bypass",
    "auth_session_fix",
})
LOCAL_TOOLS = frozenset({"add_finding", "add_note", "finish", "set_auth", "execute_exploit_chain"})
BROWSER_TOOLS = frozenset({"browser_scan", "browser_crawl", "browser_xss"})
EXTERNAL_TOOLS = frozenset({
    "nmap_scan", "whatweb", "wafw00f", "gobuster_dir", "dirsearch", "subfinder", "nikto_scan",
    "nuclei_scan", "api_spec", "recon_async", "solve_captcha", "sqlmap_url", "sqlmap_forms",
    "sqlmap_post", "sqlmap_dump", "dalfox_xss", "commix_test", "searchsploit", "ssh_command",
    "zap_scan", "zap_spider", "zap_alerts", "burp_scan", "ssl_test", "hydra_brute", "smb_enum",
    "snmp_enum", "ldap_enum", "ad_enum", "grpc_test", "net_discover", "privesc_enum",
    "http_methods_test", "http2_check", "smuggling_test", "subdomain_takeover_test", "cloud_enum",
    "websocket_test", "race_condition_test", "deserialization_test", "rate_limit_test",
    "clickjacking_test", "shodan_search", "wayback_urls", "theharvester", "login_and_scan", "dns_recon",
    "graphql_test", "file_upload_test", "login",
})
REVIEWED_TOOLS = HTTP_TOOLS | WRAPPER_TOOLS | LOCAL_TOOLS
CLASSIFIED_TOOLS = REVIEWED_TOOLS | BROWSER_TOOLS | EXTERNAL_TOOLS


def profile_error(executor, tool):
    if not getattr(executor, "_enforce_policy_profiles", False):
        return None
    if tool in BROWSER_TOOLS:
        return "isolated_browser_runner_required"
    if tool not in REVIEWED_TOOLS:
        return "tool_transport_profile_unreviewed"
    return None
