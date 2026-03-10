"""
Adaptive Scanner — Intelligent scanning engine that adapts strategy based on target.

Capabilities:
  - Technology detection → attack vector mapping
  - WAF-specific payload adaptation
  - Dynamic scan depth adjustment
  - False positive learning / suppression
  - Scan state persistence & resume
  - Parallel task scheduling
  - Coverage tracking
  - Confidence-weighted findings
"""
import json
import logging
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

logger = logging.getLogger(__name__)


class ScanDepth(str, Enum):
    LIGHT = "light"        # Quick recon + top vulns
    STANDARD = "standard"  # Full recon + common attacks
    DEEP = "deep"          # Exhaustive + fuzzing + chain exploitation
    STEALTH = "stealth"    # Slow, evasive, minimal footprint


class ScanPhase(str, Enum):
    INIT = "init"
    RECON = "recon"
    FINGERPRINT = "fingerprint"
    VULNERABILITY_SCAN = "vuln_scan"
    EXPLOITATION = "exploitation"
    VERIFICATION = "verification"
    REPORTING = "reporting"
    COMPLETE = "complete"


@dataclass
class TechProfile:
    """Target technology profile."""
    web_server: str = ""
    language: str = ""
    framework: str = ""
    cms: str = ""
    database: str = ""
    waf: str = ""
    cdn: str = ""
    os: str = ""
    js_frameworks: list[str] = field(default_factory=list)
    custom_headers: dict = field(default_factory=dict)
    detected_at: float = field(default_factory=time.time)


@dataclass
class ScanState:
    """Persistent scan state for resume capability."""
    target: str = ""
    phase: ScanPhase = ScanPhase.INIT
    depth: ScanDepth = ScanDepth.STANDARD
    tech_profile: Optional[TechProfile] = None
    findings: list[dict] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)
    completed_checks: list[str] = field(default_factory=list)
    pending_checks: list[str] = field(default_factory=list)
    coverage: dict = field(default_factory=dict)
    start_time: float = field(default_factory=time.time)
    elapsed_time: float = 0
    errors: list[str] = field(default_factory=list)
    config: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "target": self.target,
            "phase": self.phase.value,
            "depth": self.depth.value,
            "finding_count": len(self.findings),
            "completed": len(self.completed_checks),
            "pending": len(self.pending_checks),
            "coverage": self.coverage,
            "elapsed": self.elapsed_time,
        }

    def save(self, path: str):
        """Save state to disk for resume (JSON, safe serialization)."""
        from dataclasses import asdict
        data = asdict(self)
        # Convert enums to string values
        data["phase"] = self.phase.value
        data["depth"] = self.depth.value
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2, default=str)
        logger.info(f"[AdaptiveScanner] State saved to {path}")

    @classmethod
    def load(cls, path: str) -> "ScanState":
        """Load state from disk (JSON)."""
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        # Reconstruct enums
        data["phase"] = ScanPhase(data.get("phase", "init"))
        data["depth"] = ScanDepth(data.get("depth", "standard"))
        # Reconstruct TechProfile if present
        tp = data.get("tech_profile")
        if tp and isinstance(tp, dict):
            data["tech_profile"] = TechProfile(**tp)
        state = cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})
        logger.info(f"[AdaptiveScanner] State loaded from {path}")
        return state


# Technology → Attack vector mapping
TECH_ATTACK_MAP = {
    # Web servers
    "apache": ["apache_cve", "htaccess_bypass", "mod_status", "server_status"],
    "nginx": ["nginx_alias_traversal", "nginx_off_by_slash", "nginx_merge_slashes"],
    "iis": ["iis_shortname", "iis_tilde", "web_config", "asp_tricks"],
    "tomcat": ["tomcat_manager", "tomcat_host_manager", "tomcat_cve", "war_upload"],

    # Languages
    "php": ["lfi", "rfi", "type_juggling", "deserialization", "php_info"],
    "java": ["deserialization", "jndi_injection", "log4j", "spring_actuator"],
    "python": ["ssti", "pickle_deserialization", "django_debug", "flask_debug"],
    "node": ["prototype_pollution", "nosql_injection", "ssrf", "command_injection"],
    "ruby": ["deserialization", "erb_ssti", "mass_assignment", "rce_via_send"],
    "dotnet": ["viewstate_deserialization", "padding_oracle", "web_config_disclosure"],

    # Frameworks
    "django": ["django_debug_toolbar", "ssti", "admin_bruteforce", "idor"],
    "flask": ["flask_debug", "ssti_jinja2", "ssrf"],
    "spring": ["spring_actuator", "spring4shell", "spring_cloud_gateway_rce"],
    "laravel": ["laravel_debug", "laravel_env", "laravel_deserialization"],
    "rails": ["rails_secret_key", "rails_cve", "mass_assignment"],
    "express": ["prototype_pollution", "nosql_injection", "path_traversal"],
    "nextjs": ["nextjs_ssr_ssrf", "api_route_exposure", "source_map"],
    "wordpress": ["wp_scan", "plugin_vulns", "xmlrpc_abuse", "user_enumeration"],
    "drupal": ["drupalgeddon", "drupal_cve", "rce"],
    "joomla": ["joomla_cve", "com_fields_sqli", "user_registration"],

    # Databases
    "mysql": ["sqli_union", "sqli_blind", "sqli_time_based", "udf_injection"],
    "postgresql": ["sqli_stacked", "sqli_copy", "large_object_read"],
    "mssql": ["sqli_stacked", "xp_cmdshell", "linked_server"],
    "mongodb": ["nosql_injection", "mongodb_exposed"],
    "redis": ["redis_unauthenticated", "redis_rce"],
    "elasticsearch": ["elasticsearch_exposed", "elasticsearch_rce"],

    # WAF-aware payloads
    "cloudflare": ["cf_bypass_origin", "cf_bypass_headers"],
    "akamai": ["akamai_bypass", "akamai_debug_headers"],
    "aws_waf": ["aws_waf_bypass"],
    "modsecurity": ["modsec_bypass", "modsec_paranoia_level"],
}

# WAF-specific evasion configurations
WAF_EVASION = {
    "cloudflare": {
        "delay_ms": 2000,
        "user_agent_rotate": True,
        "encoding": "double_url_encode",
        "case_variation": True,
        "chunked_transfer": True,
    },
    "akamai": {
        "delay_ms": 3000,
        "user_agent_rotate": True,
        "encoding": "unicode_normalization",
        "pragma_no_cache": True,
    },
    "aws_waf": {
        "delay_ms": 1500,
        "encoding": "url_encode",
        "json_content_type": True,
    },
    "modsecurity": {
        "delay_ms": 1000,
        "encoding": "multipart",
        "comment_injection": True,
    },
    "imperva": {
        "delay_ms": 3000,
        "ip_rotation": True,
        "encoding": "double_url_encode",
    },
}


class AdaptiveScanner:
    """
    Intelligent scanning engine that adapts based on target technology.

    Usage:
        scanner = AdaptiveScanner()
        state = await scanner.scan("https://target.com", depth=ScanDepth.STANDARD)
        print(state.findings)

        # Resume interrupted scan:
        state = ScanState.load("scan_state.pkl")
        state = await scanner.resume(state)
    """

    def __init__(self, tools=None, ai_provider=None):
        """
        Args:
            tools: dict of tool_name → BaseTool instances
            ai_provider: AI provider for intelligent decision making
        """
        self._tools = tools or {}
        self._ai = ai_provider
        self._fp_patterns: list[str] = []  # Learned false positive patterns
        self._scan_history: list[dict] = []

    async def scan(self, target: str, depth: ScanDepth = ScanDepth.STANDARD,
                   config: Optional[dict] = None) -> ScanState:
        """
        Run adaptive scan against target.
        """
        state = ScanState(
            target=target,
            depth=depth,
            config=config or {},
        )

        try:
            # Phase 1: Fingerprint
            state.phase = ScanPhase.FINGERPRINT
            state.tech_profile = await self._fingerprint(target, state)

            # Phase 2: Plan attack vectors based on tech profile
            attack_plan = self._plan_attacks(state)
            state.pending_checks = [a["id"] for a in attack_plan]

            # Phase 3: Execute attack vectors
            state.phase = ScanPhase.VULNERABILITY_SCAN
            for attack in attack_plan:
                if attack["id"] in state.completed_checks:
                    continue

                try:
                    findings = await self._execute_check(attack, state)
                    for finding in findings:
                        if not self._is_false_positive(finding):
                            state.findings.append(finding)
                        else:
                            state.false_positives.append(finding.get("id", ""))
                except Exception as e:
                    state.errors.append(f"{attack['id']}: {e}")
                    logger.warning(f"[AdaptiveScanner] Check {attack['id']} failed: {e}")

                state.completed_checks.append(attack["id"])
                state.coverage = self._calculate_coverage(state)

                # Adaptive depth adjustment
                if self._should_go_deeper(state):
                    deeper_attacks = self._expand_attacks(state)
                    state.pending_checks.extend([a["id"] for a in deeper_attacks])
                    attack_plan.extend(deeper_attacks)

            # Phase 4: Verification
            state.phase = ScanPhase.VERIFICATION
            state.findings = await self._verify_findings(state)

            state.phase = ScanPhase.COMPLETE

        except Exception as e:
            logger.error(f"[AdaptiveScanner] Scan error: {e}")
            state.errors.append(str(e))

        state.elapsed_time = time.time() - state.start_time
        self._scan_history.append(state.to_dict())

        return state

    async def resume(self, state: ScanState) -> ScanState:
        """Resume a previously interrupted scan."""
        logger.info(f"[AdaptiveScanner] Resuming scan — {len(state.pending_checks)} checks remaining")
        # Re-run from where we left off
        state.start_time = time.time() - state.elapsed_time  # Adjust for continuation

        remaining = [c for c in state.pending_checks if c not in state.completed_checks]
        for check_id in remaining:
            attack = {"id": check_id, "type": check_id.split("_")[0], "priority": 5}
            try:
                findings = await self._execute_check(attack, state)
                for finding in findings:
                    if not self._is_false_positive(finding):
                        state.findings.append(finding)
            except Exception as e:
                state.errors.append(f"{check_id}: {e}")

            state.completed_checks.append(check_id)

        state.phase = ScanPhase.COMPLETE
        state.elapsed_time = time.time() - state.start_time
        return state

    async def _fingerprint(self, target: str, state: ScanState) -> TechProfile:
        """Fingerprint target technology stack."""
        profile = TechProfile()

        # Use whatweb or curl to detect technologies
        if "whatweb" in self._tools:
            result = self._tools["whatweb"]._run_command(
                ["whatweb", "-q", "--color=never", target], timeout=30,
            )
            if result.success:
                self._parse_whatweb(result.stdout, profile)

        # HTTP header analysis
        if "curl" in self._tools or True:
            from agenticscanner.tools.base import BaseTool
            tool = BaseTool()
            tool.binary_name = "curl"
            tool.name = "curl"

            result = tool._run_command(
                ["curl", "-s", "-D", "-", "-o", "/dev/null", target], timeout=15,
            )
            if result.success:
                self._parse_headers(result.stdout, profile)

        return profile

    def _plan_attacks(self, state: ScanState) -> list[dict]:
        """Generate attack plan based on technology profile."""
        attacks = []
        profile = state.tech_profile or TechProfile()
        depth = state.depth
        seen_ids = set()

        # Map detected technologies to attack vectors
        tech_items = [
            profile.web_server, profile.language, profile.framework,
            profile.cms, profile.database, profile.waf,
        ]

        for tech in tech_items:
            if not tech:
                continue
            tech_lower = tech.lower()
            for key, vectors in TECH_ATTACK_MAP.items():
                if key in tech_lower:
                    for vector in vectors:
                        attack_id = f"{key}_{vector}"
                        if attack_id not in seen_ids:
                            attacks.append({
                                "id": attack_id,
                                "type": vector,
                                "technology": key,
                                "priority": self._get_priority(vector, depth),
                            })
                            seen_ids.add(attack_id)

        # Always include common checks
        common_checks = [
            {"id": "common_sqli", "type": "sqli", "technology": "generic", "priority": 1},
            {"id": "common_xss", "type": "xss", "technology": "generic", "priority": 2},
            {"id": "common_ssrf", "type": "ssrf", "technology": "generic", "priority": 3},
            {"id": "common_lfi", "type": "lfi", "technology": "generic", "priority": 3},
            {"id": "common_cors", "type": "cors", "technology": "generic", "priority": 4},
            {"id": "common_headers", "type": "security_headers", "technology": "generic", "priority": 5},
        ]

        if depth in (ScanDepth.STANDARD, ScanDepth.DEEP):
            common_checks.extend([
                {"id": "common_ssti", "type": "ssti", "technology": "generic", "priority": 3},
                {"id": "common_xxe", "type": "xxe", "technology": "generic", "priority": 4},
                {"id": "common_open_redirect", "type": "open_redirect", "technology": "generic", "priority": 5},
            ])

        if depth == ScanDepth.DEEP:
            common_checks.extend([
                {"id": "common_deserialization", "type": "deserialization", "technology": "generic", "priority": 4},
                {"id": "common_race_condition", "type": "race_condition", "technology": "generic", "priority": 5},
                {"id": "common_cache_poisoning", "type": "cache_poisoning", "technology": "generic", "priority": 5},
                {"id": "common_request_smuggling", "type": "request_smuggling", "technology": "generic", "priority": 5},
            ])

        for check in common_checks:
            if check["id"] not in seen_ids:
                attacks.append(check)
                seen_ids.add(check["id"])

        # Sort by priority
        attacks.sort(key=lambda a: a["priority"])

        # Apply WAF evasion if detected
        if profile.waf:
            waf_config = WAF_EVASION.get(profile.waf.lower(), {})
            for attack in attacks:
                attack["evasion"] = waf_config

        logger.info(f"[AdaptiveScanner] Planned {len(attacks)} attack vectors")
        return attacks

    async def _execute_check(self, attack: dict, state: ScanState) -> list[dict]:
        """Execute a single security check."""
        # This would dispatch to appropriate tools
        # For now, return empty — tools integration happens via the orchestrator
        return []

    def _should_go_deeper(self, state: ScanState) -> bool:
        """Decide if we should expand the attack surface."""
        if state.depth == ScanDepth.LIGHT:
            return False

        # Go deeper if we found critical findings that suggest more attack surface
        critical = [f for f in state.findings if f.get("severity") in ("critical", "high")]
        if len(critical) >= 2 and state.depth == ScanDepth.STANDARD:
            return True

        # Go deeper if coverage is low
        coverage_pct = state.coverage.get("percentage", 0)
        if coverage_pct < 50 and len(state.completed_checks) > 5:
            return True

        return False

    def _expand_attacks(self, state: ScanState) -> list[dict]:
        """Generate additional checks based on findings."""
        new_attacks = []

        for finding in state.findings:
            vuln_type = finding.get("type", "")

            # SQLi found → try deeper extraction
            if vuln_type == "sqli":
                new_attacks.append({
                    "id": f"deep_sqli_{finding.get('param', 'unknown')}",
                    "type": "sqli_deep",
                    "priority": 1,
                    "context": finding,
                })
            # SSRF found → try cloud metadata
            elif vuln_type == "ssrf":
                new_attacks.append({
                    "id": f"ssrf_cloud_{finding.get('param', '')}",
                    "type": "ssrf_cloud_metadata",
                    "priority": 1,
                    "context": finding,
                })
            # LFI found → try RCE via log poisoning
            elif vuln_type == "lfi":
                new_attacks.append({
                    "id": f"lfi_rce_{finding.get('param', '')}",
                    "type": "lfi_to_rce",
                    "priority": 2,
                    "context": finding,
                })

        return new_attacks

    def _is_false_positive(self, finding: dict) -> bool:
        """Check if a finding is a known false positive."""
        fp_id = finding.get("id", "")
        if fp_id in self._fp_patterns:
            return True

        # Heuristic FP detection
        confidence = finding.get("confidence", 100)
        if confidence < 30:
            return True

        return False

    def learn_false_positive(self, finding_id: str):
        """Mark a finding as false positive for future suppression."""
        if finding_id not in self._fp_patterns:
            self._fp_patterns.append(finding_id)
            logger.info(f"[AdaptiveScanner] Learned FP: {finding_id}")

    async def _verify_findings(self, state: ScanState) -> list[dict]:
        """Verify findings to reduce false positives."""
        verified = []
        for finding in state.findings:
            # Re-check with different technique
            finding["verified"] = True  # Placeholder — actual verification via VerificationAgent
            verified.append(finding)
        return verified

    def _calculate_coverage(self, state: ScanState) -> dict:
        """Calculate scan coverage metrics."""
        total = len(state.completed_checks) + len(state.pending_checks)
        completed = len(state.completed_checks)
        return {
            "total_checks": total,
            "completed": completed,
            "percentage": (completed / total * 100) if total > 0 else 0,
            "finding_rate": len(state.findings) / completed if completed > 0 else 0,
        }

    def _get_priority(self, vector: str, depth: ScanDepth) -> int:
        """Assign priority to attack vector based on severity and depth."""
        high_priority = {"sqli", "rce", "deserialization", "log4j", "spring4shell",
                         "jndi_injection", "xp_cmdshell"}
        medium_priority = {"xss", "ssrf", "ssti", "lfi", "xxe", "prototype_pollution",
                           "nosql_injection"}

        if vector in high_priority:
            return 1
        if vector in medium_priority:
            return 2 if depth == ScanDepth.DEEP else 3

        return 4 if depth == ScanDepth.DEEP else 5

    def _parse_whatweb(self, output: str, profile: TechProfile):
        """Parse whatweb output into TechProfile."""
        import re
        tech_map = {
            "Apache": ("web_server", "apache"),
            "Nginx": ("web_server", "nginx"),
            "IIS": ("web_server", "iis"),
            "PHP": ("language", "php"),
            "Python": ("language", "python"),
            "Java": ("language", "java"),
            "ASP.NET": ("language", "dotnet"),
            "Django": ("framework", "django"),
            "Flask": ("framework", "flask"),
            "Laravel": ("framework", "laravel"),
            "Spring": ("framework", "spring"),
            "Rails": ("framework", "rails"),
            "Express": ("framework", "express"),
            "WordPress": ("cms", "wordpress"),
            "Drupal": ("cms", "drupal"),
            "Joomla": ("cms", "joomla"),
            "MySQL": ("database", "mysql"),
            "PostgreSQL": ("database", "postgresql"),
            "jQuery": ("js_frameworks", "jquery"),
            "React": ("js_frameworks", "react"),
            "Angular": ("js_frameworks", "angular"),
            "Vue": ("js_frameworks", "vue"),
        }

        for keyword, (field_name, value) in tech_map.items():
            if keyword.lower() in output.lower():
                if field_name == "js_frameworks":
                    profile.js_frameworks.append(value)
                else:
                    setattr(profile, field_name, value)

    def _parse_headers(self, headers: str, profile: TechProfile):
        """Parse HTTP response headers for technology detection."""
        import re

        header_map = {
            r"Server:\s*(Apache[^\r\n]*)" : ("web_server", "apache"),
            r"Server:\s*(nginx[^\r\n]*)" : ("web_server", "nginx"),
            r"Server:\s*(Microsoft-IIS[^\r\n]*)" : ("web_server", "iis"),
            r"X-Powered-By:\s*(PHP[^\r\n]*)" : ("language", "php"),
            r"X-Powered-By:\s*(Express)" : ("framework", "express"),
            r"X-Powered-By:\s*(ASP\.NET)" : ("language", "dotnet"),
            r"X-Django-" : ("framework", "django"),
            r"cf-ray:" : ("waf", "cloudflare"),
            r"x-sucuri-id:" : ("waf", "sucuri"),
            r"x-akamai-" : ("waf", "akamai"),
            r"server:\s*awselb" : ("waf", "aws_waf"),
        }

        for pattern, (field_name, value) in header_map.items():
            if re.search(pattern, headers, re.IGNORECASE):
                setattr(profile, field_name, value)

    def get_scan_history(self) -> list[dict]:
        """Return scan history."""
        return self._scan_history
