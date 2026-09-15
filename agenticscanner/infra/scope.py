"""
Scope Manager - Bug bounty scope handling, wildcard expansion, asset discovery.

Handles:
  - Wildcard domains (*.example.com)
  - IP ranges (CIDR)
  - Target lists from files
  - In-scope / Out-of-scope filtering
  - Automatic asset discovery (subfinder → httpx)
"""
import asyncio
import ipaddress
import json
import logging
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)


def _get_ssh():
    """Lazy import SSH executor — returns None if not configured."""
    try:
        from agenticscanner.tools.ssh_executor import ssh_executor
        if ssh_executor.is_configured:
            return ssh_executor
    except Exception:
        pass
    return None


def _local_execute(command: str, timeout: int = 120) -> tuple[str, str, int]:
    """Execute a command locally via subprocess."""
    try:
        proc = subprocess.run(
            command, shell=True, capture_output=True, text=True, timeout=timeout,
        )
        return (proc.stdout, proc.stderr, proc.returncode)
    except subprocess.TimeoutExpired:
        return ("", f"Command timed out after {timeout}s", -1)
    except FileNotFoundError:
        return ("", "Command not found", -1)
    except Exception as e:
        return ("", str(e), -1)


def _execute(command: str, timeout: int = 120) -> tuple[str, str, int]:
    """Execute command via SSH if configured, otherwise locally."""
    ssh = _get_ssh()
    if ssh:
        return ssh.execute(command, timeout=timeout)
    return _local_execute(command, timeout=timeout)


@dataclass
class ScopeTarget:
    """A single resolved target."""
    original: str          # What user entered
    resolved: str         # Actual URL/IP to test
    target_type: str      # domain, subdomain, ip, url, wildcard
    alive: bool = True    # httpx confirmed alive
    technologies: list[str] = field(default_factory=list)
    status_code: int = 0
    title: str = ""
    priority: int = 5     # 1=highest, 10=lowest


@dataclass
class BountyScope:
    """Complete bug bounty scope definition."""
    name: str = ""
    includes: list[str] = field(default_factory=list)  # Wildcard domains, IPs, URLs
    excludes: list[str] = field(default_factory=list)  # Out-of-scope patterns
    resolved_targets: list[ScopeTarget] = field(default_factory=list)
    max_subdomains_per_domain: int = 500
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "includes": self.includes,
            "excludes": self.excludes,
            "resolved_count": len(self.resolved_targets),
            "alive_count": sum(1 for t in self.resolved_targets if t.alive),
        }


class ScopeManager:
    """Manages bug bounty scope with auto asset discovery."""

    def __init__(self):
        self.scope = BountyScope()

    def load_from_file(self, filepath: str) -> list[str]:
        """Load targets from a text file (one per line, # for comments)."""
        targets = []
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"Target file not found: {filepath}")
        
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                # Support: domain, URL, IP, CIDR, wildcard
                if line.startswith("!") or line.startswith("-"):
                    # Exclusion
                    self.scope.excludes.append(line.lstrip("!-").strip())
                else:
                    targets.append(line)
        
        self.scope.includes = targets
        return targets

    def load_from_args(self, targets: list[str]) -> list[str]:
        """Load targets from CLI arguments."""
        includes = []
        for t in targets:
            t = t.strip()
            if t.startswith("!") or t.startswith("-"):
                self.scope.excludes.append(t.lstrip("!-").strip())
            else:
                includes.append(t)
        self.scope.includes = includes
        return includes

    def is_in_scope(self, target: str) -> bool:
        """Check if a target is within scope."""
        target_lower = target.lower()
        
        # Check excludes first
        for exc in self.scope.excludes:
            exc_lower = exc.lower()
            if exc_lower.startswith("*."):
                if target_lower.endswith(exc_lower[1:]) or target_lower == exc_lower[2:]:
                    return False
            elif exc_lower in target_lower:
                return False
        
        # Check includes
        for inc in self.scope.includes:
            inc_lower = inc.lower()
            if inc_lower.startswith("*."):
                base = inc_lower[2:]
                if target_lower.endswith(base) or target_lower == base:
                    return True
            elif inc_lower in target_lower or target_lower in inc_lower:
                return True
        
        return False

    def classify_target(self, target: str) -> str:
        """Classify target type."""
        target = target.strip()
        
        if target.startswith("*."):
            return "wildcard"
        
        # IP/CIDR
        try:
            ipaddress.ip_address(target)
            return "ip"
        except ValueError:
            pass
        try:
            ipaddress.ip_network(target, strict=False)
            return "cidr"
        except ValueError:
            pass
        
        # URL
        if target.startswith("http://") or target.startswith("https://"):
            return "url"
        
        # Domain
        if re.match(r'^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*\.[a-zA-Z]{2,}$', target):
            return "domain"
        
        return "unknown"

    async def resolve_all(self, callback=None) -> list[ScopeTarget]:
        """Resolve all scope includes into actual testable targets."""
        all_targets = []
        
        for raw_target in self.scope.includes:
            target_type = self.classify_target(raw_target)
            
            if callback:
                callback(f"Resolving {raw_target} (type: {target_type})...")
            
            if target_type == "wildcard":
                subs = await self._discover_subdomains(raw_target)
                all_targets.extend(subs)
            elif target_type == "cidr":
                ips = self._expand_cidr(raw_target)
                for ip in ips:
                    all_targets.append(ScopeTarget(
                        original=raw_target, resolved=ip,
                        target_type="ip", alive=False,
                    ))
            elif target_type == "url":
                all_targets.append(ScopeTarget(
                    original=raw_target, resolved=raw_target,
                    target_type="url", alive=True,
                ))
            elif target_type == "domain":
                # Single domain → also try to discover subdomains
                all_targets.append(ScopeTarget(
                    original=raw_target, resolved=f"http://{raw_target}",
                    target_type="domain", alive=False,
                ))
                # Quick subdomain discovery
                subs = await self._discover_subdomains(f"*.{raw_target}")
                all_targets.extend(subs)
            elif target_type == "ip":
                all_targets.append(ScopeTarget(
                    original=raw_target, resolved=raw_target,
                    target_type="ip", alive=False,
                ))
            else:
                all_targets.append(ScopeTarget(
                    original=raw_target, resolved=raw_target,
                    target_type="unknown", alive=False,
                ))
        
        # Filter out-of-scope
        all_targets = [t for t in all_targets if self.is_in_scope(t.resolved)]
        
        if callback:
            callback(f"Running httpx probe on {len(all_targets)} targets...")
        
        # Probe alive targets
        alive_targets = await self._probe_alive(all_targets)
        
        # Sort by priority (URLs first, then domains, then IPs)
        alive_targets.sort(key=lambda t: (
            0 if t.target_type == "url" else
            1 if t.target_type == "domain" else
            2 if t.target_type == "subdomain" else 3
        ))
        
        self.scope.resolved_targets = alive_targets
        return alive_targets

    async def _discover_subdomains(self, wildcard: str) -> list[ScopeTarget]:
        """Discover subdomains for a wildcard domain."""
        domain = wildcard.lstrip("*.")
        targets = []
        
        try:
            # subfinder
            out, err, code = _execute(
                f"subfinder -d {domain} -silent -t 20 -timeout 3 2>/dev/null | head -{self.scope.max_subdomains_per_domain}",
                timeout=120
            )
            if out:
                for line in out.strip().split("\n"):
                    sub = line.strip()
                    if sub and sub not in [t.resolved for t in targets]:
                        targets.append(ScopeTarget(
                            original=wildcard, resolved=sub,
                            target_type="subdomain", alive=False,
                        ))
            
            logger.info(f"[Scope] subfinder found {len(targets)} subdomains for {domain}")
        except Exception as e:
            logger.warning(f"[Scope] subfinder failed for {domain}: {e}")
        
        return targets

    async def _probe_alive(self, targets: list[ScopeTarget]) -> list[ScopeTarget]:
        """Use httpx to probe which targets are alive."""
        if not targets:
            return targets
        
        # Build target list for httpx
        target_list = []
        for t in targets:
            resolved = t.resolved
            if not resolved.startswith("http"):
                target_list.append(resolved)
            else:
                target_list.append(resolved)
        
        target_str = "\\n".join(target_list)
        
        try:
            out, err, code = _execute(
                f"echo -e '{target_str}' | httpx -silent -status-code -title -tech-detect -no-color -threads 30 -timeout 5 2>/dev/null",
                timeout=300
            )
            
            if out:
                alive_set = {}
                for line in out.strip().split("\n"):
                    line = line.strip()
                    if not line:
                        continue
                    # httpx output: url [status] [title] [tech]
                    parts = line.split(" ")
                    url = parts[0] if parts else ""
                    status = 0
                    title = ""
                    techs = []
                    
                    # Parse bracketed values
                    bracket_vals = re.findall(r'\[([^\]]+)\]', line)
                    for val in bracket_vals:
                        if val.isdigit():
                            status = int(val)
                        elif ',' in val and any(c.isupper() for c in val):
                            techs = [t.strip() for t in val.split(',')]
                        else:
                            title = val
                    
                    if url:
                        alive_set[url] = {"status": status, "title": title, "techs": techs}
                
                # Update targets
                for t in targets:
                    check_urls = [t.resolved]
                    if not t.resolved.startswith("http"):
                        check_urls.extend([f"http://{t.resolved}", f"https://{t.resolved}"])
                    
                    for url in check_urls:
                        if url in alive_set:
                            t.alive = True
                            t.resolved = url
                            t.status_code = alive_set[url]["status"]
                            t.title = alive_set[url]["title"]
                            t.technologies = alive_set[url]["techs"]
                            break
                
                logger.info(f"[Scope] httpx: {sum(1 for t in targets if t.alive)}/{len(targets)} alive")
        except Exception as e:
            logger.warning(f"[Scope] httpx probe failed: {e}")
            # Fallback: mark URL types as alive
            for t in targets:
                if t.target_type == "url":
                    t.alive = True
        
        return [t for t in targets if t.alive]

    def _expand_cidr(self, cidr: str) -> list[str]:
        """Expand CIDR to individual IPs (max 256)."""
        try:
            network = ipaddress.ip_network(cidr, strict=False)
            hosts = list(network.hosts())
            if len(hosts) > 256:
                logger.warning(f"[Scope] CIDR {cidr} has {len(hosts)} hosts, limiting to 256")
                hosts = hosts[:256]
            return [str(h) for h in hosts]
        except ValueError:
            return [cidr]

    def prioritize_targets(self, targets: list[ScopeTarget]) -> list[ScopeTarget]:
        """AI-friendly target prioritization for bug bounty."""
        for t in targets:
            score = 5  # default
            
            # High-value indicators
            url_lower = t.resolved.lower()
            title_lower = t.title.lower()
            techs_lower = " ".join(t.technologies).lower()
            
            # Admin/login panels = high priority
            if any(kw in url_lower for kw in ["admin", "login", "dashboard", "portal", "manage", "cms"]):
                score = 1
            # API endpoints
            elif any(kw in url_lower for kw in ["api", "graphql", "rest", "v1", "v2", "swagger"]):
                score = 2
            # Dynamic content (PHP, ASP, JSP)
            elif any(ext in url_lower for ext in [".php", ".asp", ".jsp", ".do", ".action"]):
                score = 3
            # Interesting technologies
            elif any(tech in techs_lower for tech in ["wordpress", "joomla", "drupal", "tomcat", "jenkins"]):
                score = 2
            
            # Status codes
            if t.status_code in [403, 401]:
                score = min(score, 3)  # Worth trying bypass
            elif t.status_code >= 500:
                score = min(score, 2)  # Server errors = interesting
            
            t.priority = score
        
        return sorted(targets, key=lambda t: t.priority)

    def get_summary(self) -> str:
        """Human-readable scope summary."""
        alive = [t for t in self.scope.resolved_targets if t.alive]
        lines = [
            f"=== SCOPE: {self.scope.name or 'unnamed'} ===",
            f"Includes: {len(self.scope.includes)} entries",
            f"Excludes: {len(self.scope.excludes)} entries",
            f"Resolved: {len(self.scope.resolved_targets)} targets",
            f"Alive: {len(alive)} targets",
        ]
        
        # By type
        types = {}
        for t in alive:
            types[t.target_type] = types.get(t.target_type, 0) + 1
        for ttype, count in sorted(types.items()):
            lines.append(f"  {ttype}: {count}")
        
        return "\n".join(lines)
