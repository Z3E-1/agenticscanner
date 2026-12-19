"""
Session Persistence & Episodic Memory System.
Saves/restores scan state for resume capability and cross-scan learning.
"""
import json
import logging
import os
import time
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Optional
from dataclasses import dataclass, field, asdict

logger = logging.getLogger(__name__)

SESSIONS_DIR = Path("./sessions")


@dataclass
class ScanSession:
    """Serializable scan session state."""
    session_id: str = ""
    target: str = ""
    started_at: str = ""
    last_updated: str = ""
    iteration: int = 0
    max_iterations: int = 50
    status: str = "running"  # running, paused, completed, error
    
    # Knowledge base state
    technologies: list = field(default_factory=list)
    open_ports: list = field(default_factory=list)
    services: dict = field(default_factory=dict)
    hosts_discovered: list = field(default_factory=list)
    urls_discovered: list = field(default_factory=list)
    parameters_found: list = field(default_factory=list)
    forms_found: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    actions_taken: list = field(default_factory=list)
    failed_actions: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    action_hashes: list = field(default_factory=list)  # set → list for JSON
    
    # WAF state
    waf_detected: bool = False
    waf_name: str = ""
    waf_evasion_mode: str = "normal"
    
    # Stats
    total_tokens_used: int = 0
    ai_calls: int = 0
    elapsed_seconds: float = 0
    identity_coverage: Optional[dict] = None
    web_audit_coverage: list = field(default_factory=list)
    api_coverage_history: list = field(default_factory=list)
    # Tool deduplication state (persisted across sessions)
    tested_targets: list = field(default_factory=list)
    tool_run_history: dict = field(default_factory=dict)


class SessionManager:
    """Manages scan session persistence."""

    def __init__(self, sessions_dir: Optional[str] = None):
        self.sessions_dir = Path(sessions_dir or SESSIONS_DIR)
        self.sessions_dir.mkdir(parents=True, exist_ok=True)

    def _session_path(self, session_id: str) -> Path:
        if (not isinstance(session_id, str) or not session_id
                or any(c in session_id for c in '/\\<>:"|?*')
                or any(ord(c) < 32 for c in session_id)):
            raise ValueError("Invalid session identifier")
        path = self.sessions_dir / f"{session_id}.json"
        if path.resolve().parent != self.sessions_dir.resolve():
            raise ValueError("Session path outside storage directory")
        return path

    def save(self, session: ScanSession) -> str:
        """Save session to disk. Returns session file path."""
        session.last_updated = datetime.now().isoformat()
        path = self._session_path(session.session_id)
        fd, temporary = tempfile.mkstemp(prefix=".session-", suffix=".tmp", dir=self.sessions_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(asdict(session), f, indent=2, ensure_ascii=False, allow_nan=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, path)
        finally:
            Path(temporary).unlink(missing_ok=True)
        logger.info(f"[Session] Saved: {path}")
        return str(path)

    def load(self, session_id: str) -> Optional[ScanSession]:
        """Load session from disk."""
        path = self._session_path(session_id)
        if not path.exists():
            logger.warning(f"[Session] Not found: {path}")
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                data = json.load(f)
            session = ScanSession(**{
                k: v for k, v in data.items() 
                if k in ScanSession.__dataclass_fields__
            })
            logger.info(f"[Session] Loaded: {session_id} (iter {session.iteration})")
            return session
        except Exception as e:
            logger.error(f"[Session] Load error: {e}")
            return None

    def list_sessions(self, target: Optional[str] = None) -> list[dict]:
        """List all saved sessions, optionally filtered by target."""
        sessions = []
        for f in sorted(self.sessions_dir.glob("*.json"), reverse=True):
            try:
                with open(f, "r", encoding="utf-8") as fp:
                    data = json.load(fp)
                if target and target not in data.get("target", ""):
                    continue
                sessions.append({
                    "session_id": data.get("session_id", f.stem),
                    "target": data.get("target", ""),
                    "status": data.get("status", "unknown"),
                    "iteration": data.get("iteration", 0),
                    "findings": len(data.get("findings", [])),
                    "last_updated": data.get("last_updated", ""),
                })
            except Exception:
                continue
        return sorted(sessions, key=lambda s: s["last_updated"], reverse=True)

    def delete(self, session_id: str) -> bool:
        """Delete a session."""
        path = self._session_path(session_id)
        if path.exists():
            path.unlink()
            return True
        return False

    def auto_save_checkpoint(self, session: ScanSession, interval: int = 5):
        """Save checkpoint if enough iterations have passed."""
        if session.iteration % interval == 0:
            session.status = "running"
            self.save(session)


class EpisodicMemory:
    """Cross-scan episodic memory - learns from past scans.
    
    Stores successful attack patterns, discovered tech→vuln mappings,
    and useful techniques per target domain.
    """

    def __init__(self, memory_dir: Optional[str] = None):
        self.memory_dir = Path(memory_dir or "./memory")
        self.memory_dir.mkdir(parents=True, exist_ok=True)
        self._episodes_file = self.memory_dir / "episodes.json"
        self._episodes: list[dict] = self._load_episodes()
        self.seed_knowledge()  # A.5: pre-load curated real-world knowledge so learning starts smart

    def _load_episodes(self) -> list[dict]:
        """Load episodes from disk."""
        if self._episodes_file.exists():
            try:
                with open(self._episodes_file, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                return []
        return []

    def _save_episodes(self):
        """Persist episodes to disk."""
        with open(self._episodes_file, "w", encoding="utf-8") as f:
            json.dump(self._episodes, f, indent=2, ensure_ascii=False)

    def seed_knowledge(self):
        """A.5 'training': pre-load curated REAL-WORLD pentest knowledge (tech stack ->
        effective attacks, best tools, and common false positives) so the learning loop
        starts SMART instead of empty. Idempotent — runs once (seed episodes are marked)."""
        if any(ep.get("seed") for ep in self._episodes):
            return
        seed = [
            {"tech": ["php", "apache", "nginx", "mysql"],
             "finds": [("critical", "sqli", "SQLi in numeric id/cat param"), ("high", "xss", "Reflected XSS in search"),
                       ("high", "lfi", "LFI via page/file param")],
             "tools": ["sqlmap_url", "dalfox_xss", "lfi_test"], "fp": ["ssti", "xxe"],
             "notes": "PHP: SQLi in ?id=/?cat=/?artist= ; LFI in ?page=/?file= ; PHP type-juggling on '==' ; login then re-crawl the authed area."},
            {"tech": ["dotnet", "asp.net", "iis", "mssql"],
             "finds": [("critical", "sqli", "SQLi in .aspx?id"), ("high", "deserialization", "ViewState deserialization"),
                       ("medium", "headers", "Missing security headers")],
             "tools": ["sqlmap_url", "curl_get"], "fp": ["lfi"],
             "notes": "ASP.NET: SQLi in ReadNews.aspx?id / Comments.aspx ; __VIEWSTATE deserialization ; Windows paths (win.ini, NOT /etc/passwd)."},
            {"tech": ["node", "express", "mongodb", "javascript"],
             "finds": [("critical", "nosql_injection", "NoSQL injection"), ("high", "prototype_pollution", "Prototype pollution"),
                       ("high", "ssrf", "SSRF in url/proxy param")],
             "tools": ["curl_post", "ssrf_test"], "fp": ["lfi", "xxe"],
             "notes": "Node: NoSQL ({'$ne':1}) ; prototype pollution (__proto__[x]) ; SSRF in fetch/redirect params."},
            {"tech": ["java", "spring", "tomcat"],
             "finds": [("critical", "deserialization", "Java deserialization"), ("critical", "rce", "Spring/actuator RCE")],
             "tools": ["nuclei_scan", "curl_get"], "fp": ["ssti"],
             "notes": "Java: /actuator/* , Spring4Shell, Log4Shell (${jndi:ldap://}) , deserialization gadgets."},
            {"tech": ["python", "django", "flask"],
             "finds": [("critical", "ssti", "SSTI (Jinja2 {{7*7}})"), ("high", "deserialization", "Pickle deserialization")],
             "tools": ["ssti_test", "curl_get"], "fp": ["xxe"],
             "notes": "Python: SSTI {{7*7}}/${7*7} ; Django DEBUG leak ; Flask debug PIN ; pickle."},
            {"tech": ["wordpress", "php"],
             "finds": [("high", "plugin_vuln", "Vulnerable WP plugin"), ("medium", "info", "User enumeration")],
             "tools": ["wpscan", "nuclei_scan"], "fp": [],
             "notes": "WordPress: wpscan plugins/users ; xmlrpc.php abuse ; /wp-json/ user enumeration."},
            {"tech": ["graphql", "api", "rest"],
             "finds": [("medium", "graphql", "Introspection enabled"), ("high", "idor", "BOLA on object IDs")],
             "tools": ["api_spec", "graphql_test"], "fp": [],
             "notes": "GraphQL: introspection/batching/field-suggestion ; API: BOLA/IDOR by changing object IDs, test as 2 users."},
        ]
        for s in seed:
            self._episodes.append({
                "seed": True, "evidence_type": "curated_playbook",
                "timestamp": "seed", "target_domain": "knowledge-base",
                "technologies": s["tech"],
                "findings_summary": [{"severity": sv, "category": c, "title": t} for sv, c, t in s["finds"]],
                "successful_tools": s["tools"], "failed_tools": [],
                "attack_patterns": [c for _, c, _ in s["finds"]],
                "false_positives": s["fp"], "notes": s["notes"],
            })
        self._save_episodes()
        logger.info(f"[Memory] Seeded {len(seed)} curated real-world knowledge episodes")

    def record_episode(
        self,
        target: str,
        technologies: list[str],
        findings: list[dict],
        successful_tools: list[str],
        failed_tools: list[str],
        notes: str = "",
        false_positives: list[str] = None,
    ):
        """Record a scan episode for future reference."""
        episode = {
            "evidence_type": "observed_scan",
            "timestamp": datetime.now().isoformat(),
            "target_domain": self._extract_domain(target),
            "technologies": technologies,
            "findings_summary": [
                {"severity": f["severity"], "category": f["category"], "title": f["title"]}
                for f in findings
            ],
            "successful_tools": successful_tools,
            "failed_tools": failed_tools,
            "attack_patterns": self._extract_patterns(findings),
            "false_positives": false_positives or [],  # A.5: FP categories to warn about next time
            "notes": notes,
        }
        self._episodes.append(episode)
        # Keep last 100 episodes
        self._episodes = self._episodes[-100:]
        self._save_episodes()
        logger.info(f"[Memory] Episode recorded for {target}")

    def get_relevant_episodes(self, target: str, technologies: list[str], limit: int = 5) -> list[dict]:
        """Retrieve relevant past episodes for a target.
        
        Matches on:
        1. Same domain
        2. Similar technology stack
        3. Similar target type
        """
        domain = self._extract_domain(target)
        tech_set = set(t.lower().split()[0] for t in technologies)  # First word of each tech
        
        scored = []
        for ep in self._episodes:
            score = 0
            # Same/similar domain
            if ep.get("target_domain", "") == domain:
                score += 10
            # Technology overlap
            ep_techs = set(t.lower().split()[0] for t in ep.get("technologies", []))
            overlap = len(tech_set & ep_techs)
            score += overlap * 3
            # Has findings (more useful)
            if ep.get("findings_summary"):
                score += 2
            
            if score > 0:
                scored.append((score, ep))
        
        scored.sort(key=lambda x: x[0], reverse=True)
        return [ep for _, ep in scored[:limit]]

    def get_tips_for_ai(self, target: str, technologies: list[str]) -> str:
        """Generate tips from past episodes for the AI agent."""
        episodes = self.get_relevant_episodes(target, technologies)
        if not episodes:
            return ""
        
        observed = [ep for ep in episodes if not ep.get("seed")]
        curated = [ep for ep in episodes if ep.get("seed")]
        lines = []
        if observed:
            lines.append("OBSERVED SCAN HISTORY (evidence from previous scans, not current-target proof):")
            for ep in observed[:3]:
                domain = ep.get("target_domain", "unknown")
                findings = ep.get("findings_summary", [])
                patterns = ep.get("attack_patterns", [])
                good_tools = ep.get("successful_tools", [])
                if findings:
                    finding_str = ", ".join(f"[{f['severity']}] {f['category']}" for f in findings[:5])
                    lines.append(f"  {domain}: Previously recorded {finding_str}")
                if patterns:
                    lines.append(f"  Previously useful techniques: {', '.join(patterns[:5])}")
                if good_tools:
                    lines.append(f"  Previously useful tools: {', '.join(good_tools[:5])}")
        if curated:
            lines.append("CURATED PLAYBOOK (hypotheses to test, NOT observed vulnerabilities):")
            for ep in curated[:2]:
                patterns = ep.get("attack_patterns", [])
                good_tools = ep.get("successful_tools", [])
                technologies = ep.get("technologies", [])
                if technologies:
                    lines.append(f"  Stack hints: {', '.join(technologies[:5])}")
                if patterns:
                    lines.append(f"  Candidate checks: {', '.join(patterns[:5])}")
                if good_tools:
                    lines.append(f"  Candidate tools: {', '.join(good_tools[:5])}")

        # A.5: aggregate false-positive categories seen on similar targets and WARN the AI,
        # so it stops re-reporting the same false positives (learning from rejections).
        fps: dict = {}
        for ep in episodes:
            for c in ep.get("false_positives", []):
                fps[c] = fps.get(c, 0) + 1
        if fps:
            top_fp = sorted(fps, key=fps.get, reverse=True)[:5]
            lines.append(f"  [!] Frequent FALSE POSITIVES on similar targets: {', '.join(top_fp)} "
                         f"- verify these EXTRA carefully (or skip) before add_finding.")

        return "\n".join(lines)

    def _extract_domain(self, target: str) -> str:
        """Extract base domain from target URL."""
        from urllib.parse import urlparse
        parsed = urlparse(target)
        host = parsed.hostname or target
        parts = host.split(".")
        if len(parts) >= 2:
            return ".".join(parts[-2:])
        return host

    def _extract_patterns(self, findings: list[dict]) -> list[str]:
        """Extract attack patterns from findings."""
        patterns = set()
        for f in findings:
            cat = f.get("category", "").lower()
            if cat == "sqli":
                patterns.add("SQL Injection")
            elif cat == "xss":
                patterns.add("Cross-Site Scripting")
            elif cat == "lfi":
                patterns.add("Local File Inclusion")
            elif cat == "headers":
                patterns.add("Security Headers")
            elif cat == "info":
                patterns.add("Information Disclosure")
            elif cat:
                patterns.add(cat.upper())
        return list(patterns)
