"""
Bug Bounty Pipeline - Orchestrates multi-target agentic scanning.

Pipeline:
  1. Scope Resolution (wildcard → subdomains → httpx alive)
  2. Target Prioritization (AI scores targets)
  3. Parallel Agentic Scans (N concurrent)
  4. Finding Aggregation & Dedup
  5. Report Generation
"""
import asyncio
import json
import logging
import os
import time
from datetime import datetime
from pathlib import Path
from typing import Optional, Callable

from agenticscanner.ai.provider import AIProvider, ai_provider
from agenticscanner.agents.agentic_pentest import AgenticPentestEngine
from agenticscanner.infra.scope import ScopeManager, ScopeTarget, BountyScope
from agenticscanner.tools.ssh_executor import ssh_executor, SSHConfig
from agenticscanner.config import config

logger = logging.getLogger(__name__)


class BountyPipeline:
    """
    Full bug bounty pipeline:
    Targets → Scope Resolution → Prioritize → Agentic Scan → Aggregate → Report
    """

    def __init__(
        self,
        name: str = "",
        max_concurrent: int = 2,
        iterations_per_target: int = 30,
        output_dir: str = "reports",
        ai: Optional[AIProvider] = None,
        on_status: Optional[Callable] = None,
    ):
        self.name = name or f"bounty_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        self.max_concurrent = max_concurrent
        self.iterations_per_target = iterations_per_target
        self.output_dir = Path(output_dir) / self.name
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.ai = ai or ai_provider
        self.scope_mgr = ScopeManager()
        self.on_status = on_status or (lambda msg: print(f"  [*] {msg}"))
        
        # Results
        self.all_findings = []
        self.scan_results = {}
        self.start_time = None
        self.errors = []

    def _ensure_ssh(self):
        """Ensure SSH connection to Kali VM."""
        if not ssh_executor.is_configured:
            ssh_cfg = SSHConfig(
                enabled=config.ssh.enabled, host=config.ssh.host,
                port=config.ssh.port, username=config.ssh.username,
                password=config.ssh.password, key_file=config.ssh.key_file,
                timeout=config.ssh.timeout,
                runner_profile=config.ssh.runner_profile,
            )
            ssh_executor.configure(ssh_cfg)
        ssh_executor.connect()

    async def run_from_targets(self, targets: list[str]) -> dict:
        """Run full pipeline from a list of target strings."""
        self.start_time = time.time()
        self._ensure_ssh()
        
        self.on_status(f"Loading {len(targets)} targets...")
        self.scope_mgr.load_from_args(targets)
        self.scope_mgr.scope.name = self.name
        
        return await self._execute_pipeline()

    async def run_from_file(self, filepath: str) -> dict:
        """Run full pipeline from a targets file."""
        self.start_time = time.time()
        self._ensure_ssh()
        
        raw = self.scope_mgr.load_from_file(filepath)
        self.on_status(f"Loaded {len(raw)} targets from {filepath}")
        self.scope_mgr.scope.name = self.name
        
        return await self._execute_pipeline()

    async def _execute_pipeline(self) -> dict:
        """Execute the full pipeline."""
        
        # ═══ PHASE 1: SCOPE RESOLUTION ═══
        self.on_status("=" * 50)
        self.on_status("PHASE 1: SCOPE RESOLUTION")
        self.on_status("=" * 50)
        
        alive_targets = await self.scope_mgr.resolve_all(
            callback=self.on_status
        )
        
        self.on_status(f"\nResolved {len(alive_targets)} alive targets")
        
        if not alive_targets:
            self.on_status("No alive targets found! Check your scope.")
            return {"success": False, "error": "No alive targets"}
        
        # ═══ PHASE 2: PRIORITIZATION ═══
        self.on_status("=" * 50)
        self.on_status("PHASE 2: TARGET PRIORITIZATION")
        self.on_status("=" * 50)
        
        prioritized = self.scope_mgr.prioritize_targets(alive_targets)
        
        for i, t in enumerate(prioritized[:20], 1):
            self.on_status(f"  {i}. [P{t.priority}] {t.resolved} "
                          f"[{t.status_code}] {t.title[:40]} "
                          f"{','.join(t.technologies[:3])}")
        
        if len(prioritized) > 20:
            self.on_status(f"  ... and {len(prioritized) - 20} more targets")
        
        # Save scope info
        scope_file = self.output_dir / "scope.json"
        with open(scope_file, "w", encoding="utf-8") as f:
            json.dump({
                "scope": self.scope_mgr.scope.to_dict(),
                "targets": [
                    {
                        "original": t.original, "resolved": t.resolved,
                        "type": t.target_type, "status": t.status_code,
                        "title": t.title, "technologies": t.technologies,
                        "priority": t.priority,
                    }
                    for t in prioritized
                ],
            }, f, indent=2, ensure_ascii=False)
        
        # ═══ PHASE 3: AGENTIC SCANNING ═══
        self.on_status("=" * 50)
        self.on_status(f"PHASE 3: AGENTIC SCANNING ({len(prioritized)} targets, "
                      f"{self.max_concurrent} concurrent)")
        self.on_status("=" * 50)
        
        # Run scans with concurrency limit
        semaphore = asyncio.Semaphore(self.max_concurrent)
        tasks = []
        
        for i, target in enumerate(prioritized):
            task = asyncio.create_task(
                self._scan_target(semaphore, i + 1, len(prioritized), target)
            )
            tasks.append(task)
        
        await asyncio.gather(*tasks, return_exceptions=True)
        
        # ═══ PHASE 4: AGGREGATION & DEDUP ═══
        self.on_status("=" * 50)
        self.on_status("PHASE 4: FINDING AGGREGATION")
        self.on_status("=" * 50)
        
        deduped = self._dedup_findings()
        
        # ═══ PHASE 5: REPORT ═══
        elapsed = time.time() - self.start_time
        report = await self._generate_aggregate_report(prioritized, deduped, elapsed)
        
        return report

    async def _scan_target(
        self, semaphore: asyncio.Semaphore,
        index: int, total: int, target: ScopeTarget
    ):
        """Scan a single target with concurrency control."""
        async with semaphore:
            target_url = target.resolved
            if not target_url.startswith("http"):
                target_url = f"http://{target_url}"
            
            self.on_status(f"\n{'─'*50}")
            self.on_status(f"[{index}/{total}] Starting: {target_url}")
            self.on_status(f"  Type: {target.target_type} | Priority: P{target.priority}")
            self.on_status(f"{'─'*50}")
            
            target_dir = self.output_dir / target_url.replace("://", "_").replace("/", "_").replace(":", "_")[:80]
            target_dir.mkdir(parents=True, exist_ok=True)
            
            try:
                engine = AgenticPentestEngine(
                    target=target_url,
                    max_iterations=self.iterations_per_target,
                    ai=self.ai,
                    output_dir=str(target_dir),
                )
                
                result = await engine.run()
                
                # Collect findings
                findings = result.get("findings", [])
                for f in findings:
                    f["source_target"] = target_url
                    f["original_scope"] = target.original
                self.all_findings.extend(findings)
                self.scan_results[target_url] = result
                
                finding_count = len(findings)
                self.on_status(f"[{index}/{total}] Completed: {target_url} → {finding_count} findings")
                
            except Exception as e:
                self.on_status(f"[{index}/{total}] ERROR on {target_url}: {e}")
                self.errors.append({"target": target_url, "error": str(e)})
                logger.error(f"[Pipeline] Error scanning {target_url}: {e}", exc_info=True)

    def _dedup_findings(self) -> list[dict]:
        """Deduplicate findings across targets."""
        seen = set()
        deduped = []
        
        for f in self.all_findings:
            # Key: category + title normalized
            key = f"{f.get('category', '')}::{f.get('title', '').lower().strip()}"
            if key not in seen:
                seen.add(key)
                deduped.append(f)
            else:
                # Add as duplicate reference
                for existing in deduped:
                    existing_key = f"{existing.get('category', '')}::{existing.get('title', '').lower().strip()}"
                    if existing_key == key:
                        if "also_found_on" not in existing:
                            existing["also_found_on"] = []
                        existing["also_found_on"].append(f.get("source_target", ""))
                        break
        
        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        deduped.sort(key=lambda f: severity_order.get(f.get("severity", "info"), 5))
        
        self.on_status(f"Total findings: {len(self.all_findings)} → Deduped: {len(deduped)}")
        return deduped

    async def _generate_aggregate_report(
        self, targets: list[ScopeTarget],
        findings: list[dict], elapsed: float
    ) -> dict:
        """Generate aggregate report across all targets."""
        
        report = {
            "pipeline": self.name,
            "timestamp": datetime.now().isoformat(),
            "duration": f"{elapsed:.0f}s ({elapsed/60:.1f}min)",
            "scope": self.scope_mgr.scope.to_dict(),
            "targets_scanned": len(self.scan_results),
            "targets_failed": len(self.errors),
            "findings_total": len(self.all_findings),
            "findings_unique": len(findings),
            "severity_summary": {
                "critical": sum(1 for f in findings if f.get("severity") == "critical"),
                "high": sum(1 for f in findings if f.get("severity") == "high"),
                "medium": sum(1 for f in findings if f.get("severity") == "medium"),
                "low": sum(1 for f in findings if f.get("severity") == "low"),
                "info": sum(1 for f in findings if f.get("severity") == "info"),
            },
            "findings": findings,
            "errors": self.errors,
        }
        
        # AI executive summary
        try:
            findings_text = ""
            for f in findings[:20]:
                findings_text += f"\n  [{f.get('severity','?').upper()}] {f.get('title','')} on {f.get('source_target','')}"
            
            summary_prompt = f"""Write a bug bounty hunting summary report in Turkish:

PROGRAM: {self.name}
TARGETS SCANNED: {len(self.scan_results)}
DURATION: {elapsed:.0f}s
UNIQUE FINDINGS: {len(findings)}

TOP FINDINGS:{findings_text}

Include: 1) Genel Ozet 2) Kritik Bulgular 3) Her hedef icin kisa ozet 4) Oncelikli aksiyonlar"""

            ai_summary = await self.ai.chat(
                prompt=summary_prompt,
                system_prompt="Bug bounty report writer. Be specific, include finding details. Write in Turkish.",
            )
            report["ai_summary"] = ai_summary
        except Exception as e:
            report["ai_summary"] = f"Generation failed: {e}"
        
        # Save report
        report_file = self.output_dir / "aggregate_report.json"
        with open(report_file, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        
        # Print summary
        self.on_status("\n" + "=" * 60)
        self.on_status("  BUG BOUNTY SCAN COMPLETE")
        self.on_status("=" * 60)
        self.on_status(f"  Program: {self.name}")
        self.on_status(f"  Duration: {elapsed:.0f}s ({elapsed/60:.1f} min)")
        self.on_status(f"  Targets: {len(self.scan_results)} scanned, {len(self.errors)} failed")
        self.on_status(f"  Findings: {len(findings)} unique / {len(self.all_findings)} total")
        for sev in ["critical", "high", "medium", "low", "info"]:
            count = report["severity_summary"][sev]
            if count:
                self.on_status(f"    {sev.upper()}: {count}")
        self.on_status(f"  Report: {report_file}")
        
        if report.get("ai_summary"):
            self.on_status(f"\n{report['ai_summary']}")
        
        self.on_status("=" * 60)
        
        return report
