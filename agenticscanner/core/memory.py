"""
Session Persistence & Episodic Memory System.
Saves/restores scan state for resume capability and cross-scan learning.
"""
import json
import logging
import os
import time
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


class SessionManager:
    """Manages scan session persistence."""

    def __init__(self, sessions_dir: Optional[str] = None):
        self.sessions_dir = Path(sessions_dir or SESSIONS_DIR)
        self.sessions_dir.mkdir(parents=True, exist_ok=True)

    def _session_path(self, session_id: str) -> Path:
        return self.sessions_dir / f"{session_id}.json"

    def save(self, session: ScanSession) -> str:
        """Save session to disk. Returns session file path."""
        session.last_updated = datetime.now().isoformat()
        path = self._session_path(session.session_id)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(asdict(session), f, indent=2, ensure_ascii=False)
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
        return sessions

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

    def record_episode(
        self,
        target: str,
        technologies: list[str],
        findings: list[dict],
        successful_tools: list[str],
        failed_tools: list[str],
        notes: str = "",
    ):
        """Record a scan episode for future reference."""
        episode = {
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
        
        lines = ["PAST EXPERIENCE (from similar targets):"]
        for ep in episodes[:3]:
            domain = ep.get("target_domain", "unknown")
            findings = ep.get("findings_summary", [])
            patterns = ep.get("attack_patterns", [])
            good_tools = ep.get("successful_tools", [])
            
            if findings:
                finding_str = ", ".join(f"[{f['severity']}] {f['category']}" for f in findings[:5])
                lines.append(f"  {domain}: Found {finding_str}")
            if patterns:
                lines.append(f"  Effective attacks: {', '.join(patterns[:5])}")
            if good_tools:
                lines.append(f"  Best tools: {', '.join(good_tools[:5])}")
        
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
