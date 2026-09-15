"""
Bounty Scope Resolver — Resolves platform scope into scannable targets.

Pipeline:
  1. Fetch scope from HackerOne/BugCrowd API
  2. Expand wildcards → subdomains (subfinder)
  3. Probe alive targets (httpx)
  4. Feed into AgenticScanner pipeline

Uses existing ScopeManager + BountyPipeline under the hood.
"""
import asyncio
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Optional, Callable, Union

from agenticscanner.infra.scope import ScopeManager, ScopeTarget, BountyScope

logger = logging.getLogger(__name__)


class BountyScopeResolver:
    """
    Resolves bug bounty platform scope into scannable targets.

    Usage:
        from agenticscanner.platforms.hackerone import HackerOneAPI
        from agenticscanner.platforms.scope_resolver import BountyScopeResolver

        api = HackerOneAPI(username="user", api_token="token")
        resolver = BountyScopeResolver(api)
        result = asyncio.run(resolver.resolve_and_scan(
            "paypal", iterations=50, concurrent=3
        ))
    """

    def __init__(
        self,
        platform_api,  # HackerOneAPI or BugCrowdAPI
        on_status: Optional[Callable[[str], None]] = None,
    ):
        self.api = platform_api
        self.on_status = on_status or (lambda msg: logger.info(msg))
        self._platform_name = self._detect_platform()

    def _detect_platform(self) -> str:
        """Detect which platform API we're using."""
        cls_name = type(self.api).__name__
        if "HackerOne" in cls_name:
            return "hackerone"
        elif "BugCrowd" in cls_name:
            return "bugcrowd"
        return "unknown"

    def fetch_scope(self, program_id: str) -> dict:
        """
        Fetch the program scope from the platform API.

        Returns:
            {
                "in_scope": ["*.example.com", "api.example.com"],
                "out_of_scope": ["blog.example.com"],
                "bounty_range": {...},
                "program": <platform-specific program object>
            }
        """
        self.on_status(f"[{self._platform_name}] Fetching scope for '{program_id}'...")
        scope_data = self.api.get_scope_summary(program_id)

        in_scope = scope_data.get("in_scope", [])
        out_of_scope = scope_data.get("out_of_scope", [])

        self.on_status(f"  In-scope: {len(in_scope)} targets")
        self.on_status(f"  Out-of-scope: {len(out_of_scope)} exclusions")

        for target in in_scope[:10]:
            self.on_status(f"    + {target}")
        if len(in_scope) > 10:
            self.on_status(f"    ... and {len(in_scope) - 10} more")

        if out_of_scope:
            self.on_status(f"  Exclusions:")
            for target in out_of_scope[:5]:
                self.on_status(f"    - {target}")

        return scope_data

    def build_scope_manager(self, scope_data: dict) -> ScopeManager:
        """
        Build a ScopeManager from platform scope data.

        Converts API scope into ScopeManager format with proper
        include/exclude rules.
        """
        mgr = ScopeManager()

        in_scope = scope_data.get("in_scope", [])
        out_of_scope = scope_data.get("out_of_scope", [])

        # Load includes
        mgr.load_from_args(in_scope)

        # Add exclusions
        for exc in out_of_scope:
            if exc not in mgr.scope.excludes:
                mgr.scope.excludes.append(exc)

        # Set program name
        program = scope_data.get("program")
        if program:
            name = getattr(program, "name", None) or getattr(program, "code", "")
            mgr.scope.name = name

        return mgr

    async def resolve_targets(self, scope_data: dict) -> list[ScopeTarget]:
        """
        Resolve scope into alive, scannable targets.

        Steps:
          1. Build ScopeManager from platform scope
          2. Expand wildcards via subfinder
          3. Probe with httpx
          4. Prioritize targets
        """
        mgr = self.build_scope_manager(scope_data)
        self.on_status(f"\nResolving {len(mgr.scope.includes)} scope entries...")

        # Resolve all (wildcard expansion + httpx probing)
        alive = await mgr.resolve_all(callback=self.on_status)

        # Prioritize
        prioritized = mgr.prioritize_targets(alive)

        self.on_status(f"\nResolved {len(prioritized)} alive targets")
        for i, t in enumerate(prioritized[:15], 1):
            self.on_status(
                f"  {i}. [P{t.priority}] {t.resolved} "
                f"[{t.status_code}] {t.title[:30]} "
                f"{','.join(t.technologies[:3])}"
            )

        return prioritized

    async def resolve_and_scan(
        self,
        program_id: str,
        *,
        output_dir: str = "./reports",
        iterations: int = 30,
        concurrent: int = 2,
        on_finding: Optional[Callable] = None,
    ) -> dict:
        """
        Full pipeline: fetch scope → resolve → scan all targets.

        Args:
            program_id: HackerOne handle or BugCrowd UUID/code
            output_dir: Report output directory
            iterations: Max iterations per target for the agentic engine
            concurrent: Max concurrent scans
            on_finding: Callback for each finding (used for auto-submit)

        Returns:
            Aggregate scan result dict from BountyPipeline
        """
        # 1. Fetch scope from platform
        scope_data = self.fetch_scope(program_id)

        in_scope = scope_data.get("in_scope", [])
        if not in_scope:
            self.on_status("[!] No in-scope targets found. Nothing to scan.")
            return {"success": False, "error": "No in-scope targets"}

        # 2. Build output directory
        program = scope_data.get("program")
        program_name = (
            getattr(program, "handle", None)
            or getattr(program, "code", None)
            or program_id
        )
        scan_dir = f"{output_dir}/{self._platform_name}/{program_name}"

        # 3. Save scope data for reference
        scope_file = Path(scan_dir) / "platform_scope.json"
        scope_file.parent.mkdir(parents=True, exist_ok=True)
        with open(scope_file, "w", encoding="utf-8") as f:
            # Serialize program separately
            scope_export = {
                "platform": self._platform_name,
                "program_id": program_id,
                "fetched_at": datetime.now().isoformat(),
                "in_scope": scope_data.get("in_scope", []),
                "out_of_scope": scope_data.get("out_of_scope", []),
                "bounty_range": scope_data.get("bounty_range", {}),
            }
            if program and hasattr(program, "to_dict"):
                scope_export["program_details"] = program.to_dict()
            json.dump(scope_export, f, indent=2, ensure_ascii=False, default=str)
        self.on_status(f"Scope saved to {scope_file}")

        # 4. Run through BountyPipeline
        from agenticscanner.infra.pipeline import BountyPipeline

        # Prepare targets with out-of-scope exclusions
        targets_for_pipeline = []
        for target in in_scope:
            targets_for_pipeline.append(target)
        for exc in scope_data.get("out_of_scope", []):
            targets_for_pipeline.append(f"!{exc}")

        pipeline = BountyPipeline(
            name=program_name,
            max_concurrent=concurrent,
            iterations_per_target=iterations,
            output_dir=scan_dir,
            on_status=self.on_status,
        )

        self.on_status(f"\nStarting scan pipeline: {len(in_scope)} targets, "
                       f"concurrent={concurrent}, iterations={iterations}")

        result = await pipeline.run_from_targets(targets_for_pipeline)

        # 5. Attach platform metadata to result
        result["platform"] = self._platform_name
        result["program"] = program_name
        result["bounty_range"] = scope_data.get("bounty_range", {})

        # 6. Call on_finding callback for each finding
        if on_finding and result.get("findings"):
            for finding in result["findings"]:
                try:
                    on_finding(finding)
                except Exception as e:
                    logger.warning(f"on_finding callback error: {e}")

        return result

    def list_programs(self) -> list:
        """
        List all accessible programs on the platform.
        Returns a list of platform-specific program objects.
        """
        self.on_status(f"[{self._platform_name}] Listing programs...")
        programs = self.api.get_programs()
        self.on_status(f"Found {len(programs)} programs")
        return programs
