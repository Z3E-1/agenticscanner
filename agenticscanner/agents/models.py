"""
Shared data models for the agentic pentest system.

Extracted from agentic_pentest.py to reduce God Object complexity.
Contains: Evidence, Finding, KnowledgeBase, ScanPhase, phase configs.
"""
import json
import re
from dataclasses import dataclass, field
from typing import Optional

from agenticscanner.intel.vuln_db import VULN_DB


def cvss_severity(score: float) -> str:
    """Return the CVSS v3.1 qualitative rating for a numeric base score."""
    value = float(score or 0)
    if value >= 9.0:
        return "critical"
    if value >= 7.0:
        return "high"
    if value >= 4.0:
        return "medium"
    if value > 0.0:
        return "low"
    return "none"


# ═══════════════════════════════════════════════════════════════
# DATA MODELS
# ═══════════════════════════════════════════════════════════════

ACTIVE_FINDING_CATEGORIES = {
    "sqli", "sql_injection", "nosqli", "nosql_injection", "xss", "lfi",
    "command_injection", "cmdi", "rce", "ssti", "ssrf", "xxe", "idor",
    "open_redirect", "crlf", "csrf", "file_upload", "auth_bypass",
    "jwt", "cors", "access_control", "http_methods", "cache_poison",
    "host_header", "request_smuggling", "smuggling", "deserialization",
    "mass_assignment", "graphql", "websocket",
}


@dataclass
class Evidence:
    """Full evidence for a finding (C11)."""
    request: str = ""
    response: str = ""
    poc_command: str = ""
    screenshot_path: str = ""
    raw_output: str = ""

    def to_dict(self) -> dict:
        return {
            "request": self.request[:2000],
            "response": self.response[:2000],
            "poc_command": self.poc_command,
            "screenshot_path": self.screenshot_path,
            "raw_output": self.raw_output[:1000],
        }


@dataclass
class Finding:
    """A single security finding with CVSS/CWE/OWASP enrichment."""
    id: str
    severity: str
    category: str
    title: str
    description: str
    evidence: str
    url: str = ""
    tool_used: str = ""
    timestamp: str = ""
    exploitable: bool = False
    verified: bool = False
    confirmed: bool = False
    # C8: CVSS
    cvss_score: float = 0.0
    cvss_vector: str = ""
    # C9: CWE/OWASP
    cwe_id: str = ""
    cwe_name: str = ""
    owasp_category: str = ""
    owasp_id: str = ""
    # Remediation
    remediation: str = ""
    # C11: Evidence
    full_evidence: Optional[Evidence] = None
    # Compliance (M10)
    pci_dss: str = ""
    iso27001: str = ""
    nist: str = ""
    param: str = ""
    technique: str = ""
    confidence: float = 0.0

    def __post_init__(self):
        """Auto-enrich from vuln_db if fields are empty."""
        if not self.cvss_score and self.category:
            info = VULN_DB.get(self.category.lower())
            if info:
                self.cvss_score = info.cvss_score
                self.cvss_vector = info.cvss_vector
                self.cwe_id = info.cwe_id
                self.cwe_name = info.cwe_name
                self.owasp_category = info.owasp_category
                self.owasp_id = info.owasp_id
                self.remediation = info.remediation
                self.pci_dss = info.pci_dss
                self.iso27001 = info.iso27001
                self.nist = info.nist

    def to_dict(self) -> dict:
        # A tool's unverified confirmation claim is not a confirmed exploit. Keep
        # such records active-unconfirmed until verification actually succeeds.
        if self.exploitable and self.verified:
            finding_class = "confirmed-exploit"
        elif self.category.lower() in ACTIVE_FINDING_CATEGORIES:
            finding_class = "active-unconfirmed"
        else:
            finding_class = "passive"
        d = {
            "id": self.id, "severity": self.severity, "category": self.category,
            "title": self.title, "description": self.description,
            "evidence": self.evidence[:500], "url": self.url,
            "tool_used": self.tool_used, "exploitable": self.exploitable,
            "verified": self.verified, "confirmed": self.confirmed,
            "timestamp": self.timestamp,
            "cvss_score": self.cvss_score, "cvss_vector": self.cvss_vector,
            "cwe_id": self.cwe_id, "cwe_name": self.cwe_name,
            "owasp_category": self.owasp_category, "owasp_id": self.owasp_id,
            "remediation": self.remediation,
            "pci_dss": self.pci_dss, "iso27001": self.iso27001, "nist": self.nist,
            "finding_class": finding_class,
        }
        for name in ("param", "technique"):
            value = getattr(self, name, "")
            if value:
                d[name] = value
        if self.confidence:
            d["confidence"] = self.confidence
        if self.full_evidence:
            d["full_evidence"] = self.full_evidence.to_dict()
        return d


@dataclass
class KnowledgeBase:
    """AI's accumulated knowledge about the target."""
    target: str = ""
    technologies: list[str] = field(default_factory=list)
    open_ports: list[int] = field(default_factory=list)
    services: dict = field(default_factory=dict)
    hosts_discovered: list[str] = field(default_factory=list)
    urls_discovered: list[str] = field(default_factory=list)
    parameters_found: list[str] = field(default_factory=list)
    forms_found: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    actions_taken: list[dict] = field(default_factory=list)
    failed_actions: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    _action_hashes: set = field(default_factory=set)

    def __post_init__(self):
        if self.target:
            from urllib.parse import urlparse
            parsed = urlparse(self.target if "://" in self.target else "//" + self.target)
            if parsed.hostname:
                self.add_host(parsed.hostname)

    def add_host(self, host: str) -> bool:
        """Add one validated hostname/IP to the bounded asset inventory."""
        import ipaddress
        import re
        if not isinstance(host, str):
            return False
        value = host.strip().rstrip(".").lower()
        if not value or len(value) > 253 or any(char in value for char in "/\\@?#"):
            return False
        try:
            value = ipaddress.ip_address(value).compressed
        except ValueError:
            try:
                value = value.encode("idna").decode("ascii")
            except (UnicodeError, ValueError):
                return False
            if not re.fullmatch(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,62})?\.)*[a-z0-9_](?:[a-z0-9_-]{0,62})?", value):
                return False
        if value not in self.hosts_discovered:
            self.hosts_discovered.append(value)
            self._enforce_limits()
            return True
        return False

    def _action_key(self, tool: str, args: dict) -> str:
        # Normalize to prevent testing same parameter with different values
        normalized_args = dict(args)
        if tool in ("sqlmap_url", "sqlmap_dump", "sqlmap_forms", "sqlmap_post", "xss_test", "lfi_test", "ssrf_test", "ssti_test", "open_redirect_test", "csrf_test", "cors_test", "idor_test", "xxe_test", "crlf_test", "host_header_test", "cache_poison_test", "jwt_test", "file_upload_test", "http_methods_test", "fetch_page"):
            url = normalized_args.get("url", "")
            if "?" in url:
                # Normalize: keep base URL + param names only (strip values)
                base, query = url.split("?", 1)
                params = []
                for part in query.split("&"):
                    if "=" in part:
                        params.append(part.split("=")[0] + "=*")
                    else:
                        params.append(part)
                normalized_args["url"] = base + "?" + "&".join(sorted(params))
        normalized = json.dumps(normalized_args, sort_keys=True).lower()
        return f"{tool}::{normalized}"

    def is_duplicate_action(self, tool: str, args: dict) -> bool:
        return self._action_key(tool, args) in self._action_hashes

    def record_action(self, tool: str, args: dict):
        self._action_hashes.add(self._action_key(tool, args))
        self._enforce_limits()

    # --- Memory bounds to prevent unbounded growth ---
    _MAX_ACTIONS = 500
    _MAX_HOSTS = 1000
    _MAX_URLS = 2000
    _MAX_PARAMS = 500
    _MAX_NOTES = 200
    _MAX_FAILED = 100

    def _enforce_limits(self):
        """Trim lists to prevent unbounded memory growth during long scans."""
        if len(self.actions_taken) > self._MAX_ACTIONS:
            self.actions_taken = self.actions_taken[-self._MAX_ACTIONS:]
        if len(self.hosts_discovered) > self._MAX_HOSTS:
            self.hosts_discovered = self.hosts_discovered[-self._MAX_HOSTS:]
        if len(self.urls_discovered) > self._MAX_URLS:
            self.urls_discovered = self.urls_discovered[-self._MAX_URLS:]
        if len(self.parameters_found) > self._MAX_PARAMS:
            self.parameters_found = self.parameters_found[-self._MAX_PARAMS:]
        if len(self.notes) > self._MAX_NOTES:
            self.notes = self.notes[-self._MAX_NOTES:]
        if len(self.failed_actions) > self._MAX_FAILED:
            self.failed_actions = self.failed_actions[-self._MAX_FAILED:]

    def summary(self) -> str:
        """Concise summary for AI context."""
        lines = [
            f"TARGET: {self.target}",
            f"TECH: {', '.join(self.technologies[:8]) if self.technologies else 'Unknown'}",
            f"PORTS: {', '.join(map(str, self.open_ports[:10])) if self.open_ports else 'N/A'}",
        ]
        if self.hosts_discovered:
            lines.append(f"HOSTS ({len(self.hosts_discovered)}): {', '.join(self.hosts_discovered[:12])}")
        if self.urls_discovered:
            # Skip Apache/Nginx auto-index directory sorting links (e.g. ?C=N;O=D, ?C=M&O=A)
            # so the agent doesn't burn iterations fuzzing static sorting controls.
            def _is_autoindex_query(u: str) -> bool:
                if "?" not in u:
                    return False
                q = u.split("?", 1)[1].split("#", 1)[0]
                return bool(re.fullmatch(r"[CNMSD]=[NMDAS](?:[;&][OC]=[AD])?", q, re.IGNORECASE))

            param_urls = [u for u in self.urls_discovered if '?' in u and not _is_autoindex_query(u)]
            # Collect URLs already fetched so we stop re-advertising them to the LLM.
            _fetched_urls = set()
            for _a in self.actions_taken + self.failed_actions:
                if _a.get("tool") in ("fetch_page", "curl_get"):
                    _raw_args = str(_a.get("args", ""))
                    for _u in self.urls_discovered:
                        if _u and _u in _raw_args:
                            _fetched_urls.add(_u.split("#", 1)[0].rstrip("/").lower())
            # Also show interesting dynamic pages WITHOUT params (PHP, ASP, JSP files)
            dynamic_pages = []
            for u in self.urls_discovered:
                if '?' not in u and any(u.lower().endswith(ext) for ext in 
                    ('.php', '.asp', '.aspx', '.jsp', '.do', '.action')):
                    # Exclude known static/irrelevant or already-fetched pages
                    base = u.split('/')[-1].lower()
                    if base in ('index.php', '404.php', 'favicon.ico'):
                        continue
                    if u.split("#", 1)[0].rstrip("/").lower() in _fetched_urls:
                        continue
                    dynamic_pages.append(u)
            
            lines.append(f"URLs: {len(self.urls_discovered)} ({len(param_urls)} with params, {len(dynamic_pages)} dynamic pages)")
            if param_urls:
                lines.append("  PARAMETERIZED URLs (test with sqlmap_url, xss_test):")
                for u in param_urls[:10]:
                    lines.append(f"    -> {u}")
            if dynamic_pages:
                lines.append("  DYNAMIC PAGES (fetch_page to find params, then test):")
                for u in dynamic_pages[:10]:
                    lines.append(f"    -> {u}")
        if self.parameters_found:
            lines.append(f"PARAMS ({len(self.parameters_found)}, test with sqlmap_url!):")
            for p in self.parameters_found[:10]:
                lines.append(f"  -> {p}")
        if self.forms_found:
            lines.append(f"FORMS: {', '.join(self.forms_found[:5])}")
        if self.findings:
            lines.append(f"FINDINGS ({len(self.findings)}):")
            for f in self.findings:
                v = " [VERIFIED]" if f.verified else ""
                lines.append(f"  [{f.severity.upper()}] {f.title}{v}")
        else:
            lines.append("FINDINGS: None yet")
        if self.notes:
            for n in self.notes[-3:]:
                lines.append(f"NOTE: {n}")
        return "\n".join(lines)

    def actions_history(self, last_n: int = 15) -> str:
        """Compact history with sliding window."""
        combined = list(self.actions_taken) + list(self.failed_actions)
        combined.sort(key=lambda action: action.get("iteration", 0))
        recent = combined[-last_n:]
        if not recent:
            return "No actions yet."
        lines = []
        for a in recent:
            status = "OK" if a.get("success") else "FAIL"
            lines.append(f"  {a.get('iteration', '?')}. [{status}] {a['tool']} -> {a.get('summary', '')[:80]}")
        if len(combined) > last_n:
            lines.insert(0, f"  ... ({len(combined) - last_n} earlier actions omitted)")
        return "\n".join(lines)

    def failed_history(self) -> str:
        if not self.failed_actions:
            return ""
        lines = ["FAILED (DO NOT REPEAT):"]
        for a in self.failed_actions[-10:]:
            iter_num = a.get('iteration', '?')
            lines.append(f"  X [iter {iter_num}] {a['tool']}({a.get('args', '')[:60]})")
        return "\n".join(lines)


# ═══════════════════════════════════════════════════════════════
# SCAN PHASES & BUDGETING (P12/P13)
# ═══════════════════════════════════════════════════════════════

class ScanPhase:
    RECON = "recon"
    DISCOVERY = "discovery"
    EXPLOITATION = "exploitation"
    POST_EXPLOIT = "post-exploit"
    REPORTING = "reporting"


PHASE_BUDGETS = {
    ScanPhase.RECON: 0.12,
    ScanPhase.DISCOVERY: 0.15,
    ScanPhase.EXPLOITATION: 0.45,
    ScanPhase.POST_EXPLOIT: 0.18,
    ScanPhase.REPORTING: 0.10,
}

PHASE_TOOLS = {
    ScanPhase.RECON: ["recon_async", "nmap_scan", "whatweb", "curl_get", "security_headers", "wafw00f",
                      "ssl_test", "dns_recon", "cloud_enum", "js_analyze", "subfinder",
                      "nikto_scan", "nuclei_scan", "metasploit_search",
                      "smb_enum", "snmp_enum", "ldap_enum", "ad_enum"],
    ScanPhase.DISCOVERY: ["ffuf", "gobuster_dir", "katana", "arjun", "nikto_scan", "nuclei_scan", "fetch_page", "dirsearch",
                          "subfinder", "curl_get", "login", "http_methods_test", "graphql_test", "api_spec",
                          "subdomain_takeover_test", "clickjacking_test",
                          "browser_scan", "browser_crawl", "browser_xss",
                          "net_discover", "crackmapexec", "kerberoast", "smb_enum", "snmp_enum", "ldap_enum", "ad_enum"],
    ScanPhase.EXPLOITATION: ["web_audit", "sqli_probe", "sqlmap_url", "sqlmap_forms", "sqlmap_post",
                              "nosqli_test", "cmdi_test", "stored_xss_test",
                              "xss_test", "xsstrike", "lfi_test", "ssrf_test", "ssti_test", "ssh_command",
                              "commix_test", "dalfox_xss", "metasploit_search", "metasploit_execute",
                              "csrf_test", "cors_test", "open_redirect_test", "idor_test",
                              "jwt_test", "xxe_test", "file_upload_test", "crlf_test",
                              "host_header_test", "smuggling_test", "deserialization_test",
                              "websocket_test", "race_condition_test", "cache_poison_test",
                              "rate_limit_test", "hydra_brute",
                              "api_discover", "api_audit", "api_bola", "api_bfla", "api_ratelimit",
                              "api_mass_assign", "api_full_scan",
                              "auth_jwt_none", "auth_jwt_alg", "auth_oauth_state",
                              "auth_pwd_reset", "auth_2fa_bypass", "auth_session_fix",
                              "crackmapexec", "kerberoast", "dcsync", "bloodhound", "pivot", "ntlm_relay", "certipy"],
    ScanPhase.POST_EXPLOIT: ["sqlmap_dump", "ssh_command", "curl_get", "curl_post",
                              "login_and_scan", "set_auth", "metasploit_execute",
                              "crackmapexec", "kerberoast", "dcsync", "bloodhound", "pivot", "ntlm_relay", "certipy", "execute_exploit_chain", "privesc_enum"],
    ScanPhase.REPORTING: ["add_finding", "add_note", "finish"],
}
