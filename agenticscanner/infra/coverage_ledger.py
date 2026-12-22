"""Unified Coverage Ledger, Source-to-Live Correlator, and YAML Scan Recipes.

Addresses three core enterprise scanning gaps:
1. Unified cell-level coverage (`endpoint x method x param x detector`) with
   explicit states so "completed call" is never confused with "tested cleanly".
2. Source-to-Live correlation linking StaticAnalyzer (SAST/Secrets) findings
   with DAST (web_audit) findings on matching categories and route hints.
3. Versioned YAML scan recipes (OWASP ZAP Automation Framework style) so
   scans are repeatable across local runs, CI/CD gates, and runner profiles.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit


CELL_STATES = frozenset({
    "planned",
    "inapplicable",
    "attempted",
    "finding",
    "no_finding",
    "error",
    "not_attempted",
})

_ACTIVE_STATES = frozenset({"attempted", "finding", "no_finding", "error"})
_TERMINAL_STATES = frozenset({"finding", "no_finding", "inapplicable", "error"})
_DEFAULT_RECIPE_STAGES = (
    "discover",
    "crawl",
    "api_contract",
    "passive",
    "active",
    "verify",
    "report",
)


@dataclass
class CoverageCell:
    """Single unit of test coverage: endpoint x method x param x detector."""

    endpoint: str
    method: str
    param: str
    detector: str
    state: str = "planned"
    reason: str = ""
    evidence_ref: str = ""

    def __post_init__(self) -> None:
        self.method = (self.method or "GET").upper()
        if self.state not in CELL_STATES:
            raise ValueError(f"Invalid coverage cell state: {self.state!r}")

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.endpoint, self.method, self.param, self.detector)

    def to_dict(self) -> dict:
        return asdict(self)


class CoverageLedger:
    """Authoritative cell-level coverage ledger across scanners."""

    def __init__(self) -> None:
        self._cells: dict[tuple[str, str, str, str], CoverageCell] = {}

    def record(
        self,
        endpoint: str,
        method: str,
        param: str,
        detector: str,
        state: str,
        *,
        reason: str = "",
        evidence_ref: str = "",
    ) -> CoverageCell:
        norm_method = (method or "GET").upper()
        cell = CoverageCell(
            endpoint=str(endpoint or ""),
            method=norm_method,
            param=str(param or ""),
            detector=str(detector or ""),
            state=state,
            reason=str(reason or ""),
            evidence_ref=str(evidence_ref or ""),
        )
        existing = self._cells.get(cell.key)
        # Do not downgrade a confirmed finding back to planned/not_attempted/no_finding.
        if existing and existing.state == "finding" and state != "finding":
            return existing
        self._cells[cell.key] = cell
        return cell

    def ingest_web_audit_coverage(self, coverage: dict) -> int:
        """Import `web_audit` coverage dict into unified cells.

        Returns the number of cells imported or updated.
        """
        if not isinstance(coverage, dict):
            return 0
        count = 0
        active = coverage.get("active") or {}
        for point in active.get("points", []):
            if not isinstance(point, dict):
                continue
            endpoint = str(point.get("operation_id") or point.get("request_id") or "")
            method = str(point.get("method") or "GET").upper()
            param = str(point.get("param") or "")
            status = str(point.get("status") or "not_attempted")
            reason = str(point.get("reason") or "")

            if status == "findings":
                state = "finding"
            elif status == "error":
                state = "error"
            elif status == "skipped":
                state = "inapplicable"
            elif status == "blocked":
                state = "not_attempted"
            elif status == "completed_calls":
                state = "no_finding"
            else:
                state = "not_attempted"

            self.record(endpoint, method, param, "web_audit_active", state, reason=reason)
            count += 1

        for stage in coverage.get("stages", []):
            if not isinstance(stage, dict):
                continue
            stage_name = str(stage.get("stage") or "unknown")
            stage_status = str(stage.get("status") or "not_attempted")
            if stage_status == "error":
                st = "error"
            elif stage_status == "completed":
                st = "finding" if int(stage.get("findings") or 0) > 0 else "no_finding"
            else:
                st = "not_attempted"
            self.record("*", "ALL", "*", stage_name, st, reason=str(stage.get("reason") or ""))
            count += 1

        return count

    def ingest_detector_cells(self, cells: Iterable[dict]) -> int:
        """Import per-detector cell records (`endpoint`, `method`, `param`, `detector`, `state`)."""
        count = 0
        for item in cells or ():
            if not isinstance(item, dict):
                continue
            state = str(item.get("state") or "not_attempted")
            if state not in CELL_STATES:
                continue
            self.record(
                str(item.get("endpoint") or ""),
                str(item.get("method") or "GET"),
                str(item.get("param") or ""),
                str(item.get("detector") or "unknown"),
                state,
                reason=str(item.get("reason") or ""),
                evidence_ref=str(item.get("evidence_ref") or ""),
            )
            count += 1
        return count

    def open_cells(self) -> list[CoverageCell]:
        """Return cells that are still planned or not_attempted."""
        return [c for c in self._cells.values() if c.state in {"planned", "not_attempted"}]

    def summary(self) -> dict:
        by_state: dict[str, int] = {}
        by_detector: dict[str, dict[str, int]] = {}
        for cell in self._cells.values():
            by_state[cell.state] = by_state.get(cell.state, 0) + 1
            det = by_detector.setdefault(cell.detector, {})
            det[cell.state] = det.get(cell.state, 0) + 1

        total = len(self._cells)
        terminal = sum(by_state.get(s, 0) for s in _TERMINAL_STATES)
        attempted = sum(by_state.get(s, 0) for s in _ACTIVE_STATES)
        ratio = round(terminal / total, 4) if total else 0.0
        return {
            "total_cells": total,
            "attempted_cells": attempted,
            "terminal_cells": terminal,
            "open_cells": len(self.open_cells()),
            "completion_ratio": ratio,
            "by_state": by_state,
            "by_detector": by_detector,
        }

    def to_dict(self) -> dict:
        return {
            "summary": self.summary(),
            "cells": [c.to_dict() for c in self._cells.values()],
        }


def _route_tokens(value: str) -> set[str]:
    """Extract normalized path/filename stem tokens for source-to-live matching."""
    text = str(value or "")
    try:
        parsed = urlsplit(text)
        if parsed.scheme and parsed.path:
            text = parsed.path
    except ValueError:
        pass
    text = text.replace("\\", "/").lower()
    raw_parts = [p for p in text.split("/") if p and p not in {".", ".."}]
    tokens: set[str] = set()
    for part in raw_parts:
        stem = part.split(".", 1)[0].strip()
        if len(stem) >= 3 and stem not in {"src", "app", "api", "index", "main", "views", "routes", "controllers"}:
            tokens.add(stem)
    return tokens


def correlate_static_and_dynamic(
    static_result: dict,
    dynamic_findings: Iterable[dict],
) -> list[dict]:
    """Link static analysis findings to live DAST findings.

    Returns correlation records where a SAST finding and DAST finding share the
    same vulnerability category (or close alias) and matching route/module hint.
    """
    cat_aliases = {
        "code_injection": {"rce", "cmdi", "ssti", "code_injection"},
        "cmdi": {"rce", "cmdi"},
        "lfi": {"lfi", "path_traversal"},
    }
    static_items = static_result.get("findings", []) if isinstance(static_result, dict) else []
    dyn_list = list(dynamic_findings)
    correlations: list[dict] = []

    for sf in static_items:
        scat = str(sf.get("category") or "").lower()
        match_cats = cat_aliases.get(scat, {scat})
        s_tokens = _route_tokens(sf.get("file_path") or "")
        for df in dyn_list:
            dcat = str(df.get("category") or "").lower()
            if dcat not in match_cats:
                continue
            d_tokens = _route_tokens(df.get("url") or "")
            shared = sorted(s_tokens & d_tokens)
            if not shared:
                continue
            correlations.append({
                "category": dcat,
                "static_rule_id": sf.get("rule_id"),
                "static_file": sf.get("file_path"),
                "static_line": sf.get("line"),
                "dynamic_url": df.get("url"),
                "dynamic_param": df.get("param", ""),
                "matched_tokens": shared,
                "combined_confidence": round(
                    min(0.99, max(float(sf.get("confidence") or 0.7), float(df.get("confidence") or 0.7)) + 0.15),
                    2,
                ),
            })
    return correlations


def load_scan_recipe(source: str | Path) -> dict:
    """Load and validate a versioned YAML/JSON scan recipe (ZAP-style plan)."""
    import json

    import yaml

    path = Path(source)
    raw = path.read_text(encoding="utf-8") if path.is_file() else str(source)
    if path.suffix.lower() == ".json":
        data = json.loads(raw)
    else:
        data = yaml.safe_load(raw)

    if not isinstance(data, dict):
        raise ValueError("Scan recipe must be a mapping")
    name = str(data.get("name") or "").strip()
    if not name:
        raise ValueError("Scan recipe requires a non-empty 'name'")
    target = str(data.get("target") or "").strip()
    if not target:
        raise ValueError("Scan recipe requires a non-empty 'target'")

    stages = data.get("stages") or list(_DEFAULT_RECIPE_STAGES)
    if not isinstance(stages, list) or not all(isinstance(s, str) and s.strip() for s in stages):
        raise ValueError("Scan recipe 'stages' must be a list of non-empty strings")

    return {
        "version": str(data.get("version") or "1.0"),
        "name": name,
        "target": target,
        "stages": [s.strip().lower() for s in stages],
        "limits": dict(data.get("limits") or {}),
        "static_path": str(data.get("static_path") or ""),
        "api_spec": str(data.get("api_spec") or ""),
    }
