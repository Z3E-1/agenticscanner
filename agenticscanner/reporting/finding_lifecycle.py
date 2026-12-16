"""Durable, bounded, append-only lifecycle for security findings.

The SQLite journal contains only signatures, severities, opaque evidence
references, and transition metadata. Finding evidence and location values are
never persisted by this module.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


MAX_FINDINGS = 1_000
MAX_EVENTS = 100_000
MAX_EVIDENCE_REFS = 20
_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_RETEST_OUTCOMES = frozenset(
    {"resolved", "still_vulnerable", "inconclusive", "blocked", "error"}
)


def _utc_timestamp(value: str | None) -> str:
    if value is None:
        return datetime.now(timezone.utc).isoformat()
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        raise ValueError("Invalid lifecycle timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Invalid lifecycle timestamp") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).isoformat()


def _canonical_location(value: str) -> str:
    value = str(value or "").strip()
    try:
        parts = urlsplit(value)
        if parts.scheme and parts.hostname:
            scheme = parts.scheme.casefold()
            hostname = parts.hostname.casefold()
            if ":" in parts.hostname and not parts.hostname.startswith("["):
                hostname = f"[{hostname}]"
            port = parts.port
            if port is not None and not (
                (scheme == "http" and port == 80)
                or (scheme == "https" and port == 443)
            ):
                hostname = f"{hostname}:{port}"
            query = urlencode(
                sorted((name, "") for name, _ in parse_qsl(parts.query, keep_blank_values=True))
            )
            return urlunsplit((scheme, hostname, parts.path or "/", query, ""))
    except (ValueError, UnicodeError):
        pass
    return value


def finding_signature(finding: dict) -> str:
    """Return a stable, opaque signature excluding evidence and mutable severity."""
    if type(finding) is not dict:
        raise ValueError("Finding must be an object")
    category = str(
        finding.get("category") or finding.get("type") or "unknown"
    ).strip().casefold()
    location = _canonical_location(finding.get("url") or finding.get("target") or "")
    parameter = str(finding.get("parameter") or finding.get("param") or "").strip().casefold()
    title = " ".join(str(finding.get("title") or "").split()).casefold()
    identity = json.dumps(
        [category, location, parameter, title if not location else ""],
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()


def _target_id(target: str) -> str:
    return hashlib.sha256(_canonical_location(target).encode("utf-8")).hexdigest()


def _severity(finding: dict) -> str:
    severity = str(finding.get("severity") or "info").strip().casefold()
    return severity if severity in _SEVERITIES else "info"


def _evidence_refs(finding: dict) -> list[str]:
    refs: list[str] = []
    for key in ("evidence_ref", "evidence_references", "evidence_refs", "evidence_ids"):
        value = finding.get(key)
        values = value if isinstance(value, list) else [value] if value else []
        for item in values:
            if not isinstance(item, str):
                raise ValueError("Evidence references must be strings")
            ref = item.strip()
            if not ref or len(ref) > 200 or any(ord(c) < 32 for c in ref):
                raise ValueError("Invalid evidence reference")
            refs.append(f"ref:{hashlib.sha256(ref.encode('utf-8')).hexdigest()}")
    evidence = finding.get("evidence")
    if evidence not in (None, ""):
        refs.append(f"evidence-sha256:{hashlib.sha256(str(evidence).encode('utf-8')).hexdigest()}")
    return list(dict.fromkeys(refs))[:MAX_EVIDENCE_REFS]


def _scan_complete(report: dict) -> bool:
    """Fail closed on explicit blocked/incomplete status metadata."""
    status_values = [
        report.get("status"),
        report.get("scan_status"),
        report.get("completion_status"),
    ]
    # Historical report fields are read only to preserve incomplete-status
    # semantics; they do not install or execute an execution policy.
    for section in ("execution_policy", "coverage", "scan_coverage"):
        value = report.get(section)
        if isinstance(value, dict):
            status_values.append(value.get("status"))
    coverage_sections = [
        report.get("web_audit_coverage"),
        report.get("identity_coverage"),
        report.get("api_coverage"),
    ]
    def incomplete(value, depth=0):
        if depth > 5:
            return True
        if isinstance(value, dict):
            status = str(value.get("status", "")).strip().casefold()
            if status in {
                "incomplete", "blocked", "partial", "error", "failed",
                "cancelled", "canceled",
            }:
                return True
            if value.get("blocked") is True:
                return True
            return any(incomplete(item, depth + 1) for item in value.values())
        if isinstance(value, list):
            return len(value) > 1_000 or any(
                incomplete(item, depth + 1) for item in value
            )
        return False
    if any(section is not None and incomplete(section) for section in coverage_sections):
        return False
    statuses = {str(value).strip().casefold() for value in status_values if value is not None}
    return not statuses.intersection(
        {"incomplete", "blocked", "partial", "error", "failed", "cancelled", "canceled"}
    )


class FindingLifecycleStore:
    """A bounded SQLite event store; replay is the only source of state."""

    def __init__(self, path: str | Path, *, max_events: int = MAX_EVENTS):
        self.path = Path(path)
        self.max_events = max_events
        if type(max_events) is not int or not 1 <= max_events <= MAX_EVENTS:
            raise ValueError("Invalid lifecycle event bound")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(self.path))
        self._db.execute("PRAGMA synchronous=FULL")
        self._db.execute("PRAGMA journal_mode=DELETE")
        self._db.execute(
            """
            CREATE TABLE IF NOT EXISTS lifecycle_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_key TEXT NOT NULL UNIQUE,
                target_id TEXT NOT NULL,
                signature TEXT NOT NULL,
                event_type TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                scan_id TEXT NOT NULL,
                severity TEXT,
                previous_severity TEXT,
                status TEXT,
                retest_outcome TEXT,
                evidence_refs TEXT NOT NULL
            )
            """
        )
        self._db.execute(
            """
            CREATE TRIGGER IF NOT EXISTS lifecycle_events_no_update
            BEFORE UPDATE ON lifecycle_events BEGIN
              SELECT RAISE(ABORT, 'finding lifecycle is append-only');
            END
            """
        )
        self._db.execute(
            """
            CREATE TRIGGER IF NOT EXISTS lifecycle_events_no_delete
            BEFORE DELETE ON lifecycle_events BEGIN
              SELECT RAISE(ABORT, 'finding lifecycle is append-only');
            END
            """
        )
        self._db.commit()

    def close(self) -> None:
        self._db.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _events(self, target_id: str | None = None) -> list[dict]:
        sql = (
            "SELECT target_id, signature, event_type, recorded_at, severity, "
            "previous_severity, status, retest_outcome, evidence_refs, scan_id "
            "FROM lifecycle_events"
        )
        params: tuple[str, ...] = ()
        if target_id is not None:
            sql += " WHERE target_id = ?"
            params = (target_id,)
        sql += " ORDER BY sequence"
        rows = self._db.execute(sql, params).fetchall()
        return [
            {
                "target_id": row[0],
                "signature": row[1],
                "event_type": row[2],
                "recorded_at": row[3],
                "severity": row[4],
                "previous_severity": row[5],
                "status": row[6],
                "retest_outcome": row[7],
                "evidence_refs": json.loads(row[8]),
                "scan_id": row[9],
            }
            for row in rows
        ]

    def snapshot(self, target: str | None = None) -> list[dict]:
        target_id = _target_id(target) if target is not None else None
        states: dict[tuple[str, str], dict] = {}
        for event in self._events(target_id):
            key = (event["target_id"], event["signature"])
            state = states.setdefault(
                key,
                {
                    "signature": event["signature"],
                    "status": "open",
                    "severity": event["severity"] or "info",
                    "first_seen": event["recorded_at"],
                    "last_seen": event["recorded_at"],
                    "resolved_at": None,
                    "reopened_at": None,
                    "last_retest_outcome": None,
                    "evidence_refs": [],
                },
            )
            if event["event_type"] == "observation":
                state["last_seen"] = event["recorded_at"]
            state["severity"] = event["severity"] or state["severity"]
            if event["status"]:
                state["status"] = event["status"]
            if event["status"] == "resolved":
                state["resolved_at"] = event["recorded_at"]
            elif event["status"] == "reopened":
                state["reopened_at"] = event["recorded_at"]
                state["resolved_at"] = None
            if event["retest_outcome"]:
                state["last_retest_outcome"] = event["retest_outcome"]
            state["evidence_refs"] = list(
                dict.fromkeys(state["evidence_refs"] + event["evidence_refs"])
            )[-MAX_EVIDENCE_REFS:]
        return sorted(states.values(), key=lambda item: item["signature"])

    def history(self, signature: str, target: str | None = None) -> list[dict]:
        target_id = _target_id(target) if target is not None else None
        return [
            event
            for event in self._events(target_id)
            if event["signature"] == signature
        ]

    def _append(
        self,
        *,
        target_id: str,
        signature: str,
        event_type: str,
        recorded_at: str,
        scan_id: str,
        severity: str | None = None,
        previous_severity: str | None = None,
        status: str | None = None,
        retest_outcome: str | None = None,
        evidence_refs: Iterable[str] = (),
        event_suffix: str = "",
    ) -> bool:
        count = self._db.execute("SELECT COUNT(*) FROM lifecycle_events").fetchone()[0]
        if count >= self.max_events:
            raise ValueError("Finding lifecycle event bound reached")
        event_key = hashlib.sha256(
            "|".join(
                [target_id, scan_id, signature, event_type, event_suffix]
            ).encode("utf-8")
        ).hexdigest()
        cursor = self._db.execute(
            """
            INSERT OR IGNORE INTO lifecycle_events
              (event_key, target_id, signature, event_type, recorded_at, scan_id,
               severity, previous_severity, status, retest_outcome, evidence_refs)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_key,
                target_id,
                signature,
                event_type,
                recorded_at,
                scan_id,
                severity,
                previous_severity,
                status,
                retest_outcome,
                json.dumps(list(evidence_refs)[:MAX_EVIDENCE_REFS], separators=(",", ":")),
            ),
        )
        return cursor.rowcount == 1

    def record_retest(
        self,
        finding: dict,
        outcome: str,
        *,
        target: str | None = None,
        scan_id: str | None = None,
        observed_at: str | None = None,
    ) -> dict:
        outcome = str(outcome or "").strip().casefold()
        if outcome not in _RETEST_OUTCOMES:
            raise ValueError("Invalid retest outcome")
        target_value = target or finding.get("target") or finding.get("url") or ""
        target_id = _target_id(target_value)
        signature = finding_signature(finding)
        states = {item["signature"]: item for item in self.snapshot(target_value)}
        state = states.get(signature)
        if state is None:
            raise ValueError("Cannot retest an unknown finding")
        timestamp = _utc_timestamp(observed_at)
        scan_value = str(scan_id or f"retest:{timestamp}")[:200]
        if outcome == "resolved":
            status = "resolved"
        elif outcome == "still_vulnerable":
            status = "reopened" if state["status"] == "resolved" else "persistent"
        else:
            status = None
        severity = _severity(finding) if finding.get("severity") else state["severity"]
        with self._db:
            self._append(
                target_id=target_id,
                signature=signature,
                event_type="retest",
                recorded_at=timestamp,
                scan_id=scan_value,
                severity=severity,
                status=status,
                retest_outcome=outcome,
                evidence_refs=_evidence_refs(finding),
            )
        return next(
            item for item in self.snapshot(target_value) if item["signature"] == signature
        )

    def reconcile(
        self,
        report: dict,
        *,
        scan_complete: bool | None = None,
        scan_id: str | None = None,
        observed_at: str | None = None,
        retests: Iterable[dict] = (),
    ) -> dict:
        if type(report) is not dict:
            raise ValueError("Lifecycle report must be an object")
        target = str(report.get("target") or "")
        if not target:
            raise ValueError("Lifecycle report requires a target")
        target_id = _target_id(target)
        findings = report.get("findings") or []
        if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
            raise ValueError("Lifecycle finding bound exceeded")
        complete = _scan_complete(report) if scan_complete is None else bool(scan_complete)
        timestamp = _utc_timestamp(observed_at or report.get("scan_time"))
        scan_value = str(scan_id or report.get("scan_id") or report.get("session_id") or timestamp)
        scan_value = scan_value[:200]
        unique: dict[str, dict] = {}
        for finding in findings:
            unique.setdefault(finding_signature(finding), finding)
        states = {item["signature"]: item for item in self.snapshot(target)}
        result = {
            "opened": [],
            "persistent": [],
            "resolved": [],
            "reopened": [],
            "severity_changes": [],
            "uncertain_absences": [],
        }
        with self._db:
            for signature, finding in unique.items():
                previous = states.get(signature)
                if previous is None:
                    status = "open"
                    result["opened"].append(signature)
                elif previous["status"] == "resolved":
                    status = "reopened"
                    result["reopened"].append(signature)
                else:
                    status = "persistent"
                    result["persistent"].append(signature)
                severity = _severity(finding)
                self._append(
                    target_id=target_id,
                    signature=signature,
                    event_type="observation",
                    recorded_at=timestamp,
                    scan_id=scan_value,
                    severity=severity,
                    status=status,
                    evidence_refs=_evidence_refs(finding),
                )
                if previous and previous["severity"] != severity:
                    self._append(
                        target_id=target_id,
                        signature=signature,
                        event_type="severity_changed",
                        recorded_at=timestamp,
                        scan_id=scan_value,
                        severity=severity,
                        previous_severity=previous["severity"],
                        evidence_refs=_evidence_refs(finding),
                        event_suffix="severity",
                    )
                    result["severity_changes"].append(
                        {
                            "signature": signature,
                            "previous_severity": previous["severity"],
                            "current_severity": severity,
                        }
                    )
            for signature, previous in states.items():
                if signature in unique or previous["status"] == "resolved":
                    continue
                if complete:
                    self._append(
                        target_id=target_id,
                        signature=signature,
                        event_type="resolved",
                        recorded_at=timestamp,
                        scan_id=scan_value,
                        severity=previous["severity"],
                        status="resolved",
                    )
                    result["resolved"].append(signature)
                else:
                    result["uncertain_absences"].append(signature)
        retests = list(retests)
        if len(retests) > MAX_FINDINGS:
            raise ValueError("Lifecycle retest bound exceeded")
        for retest in retests:
            if type(retest) is not dict or "finding" not in retest or "outcome" not in retest:
                raise ValueError("Each retest requires finding and outcome")
            if str(retest["outcome"]).strip().casefold() not in _RETEST_OUTCOMES:
                raise ValueError("Invalid retest outcome")
            if type(retest["finding"]) is not dict:
                raise ValueError("Retest finding must be an object")
            _evidence_refs(retest["finding"])
            finding_signature(retest["finding"])
        for retest in retests:
            self.record_retest(
                retest["finding"],
                retest["outcome"],
                target=target,
                scan_id=scan_value,
                observed_at=timestamp,
            )
        result["findings"] = self.snapshot(target)
        result["scan_complete"] = complete
        return result


def update_finding_lifecycle(
    report: dict,
    store_path: str | Path,
    *,
    scan_complete: bool | None = None,
    scan_id: str | None = None,
    observed_at: str | None = None,
    retests: Iterable[dict] = (),
) -> dict:
    """Update a lifecycle journal and return the reconciliation result."""
    with FindingLifecycleStore(store_path) as store:
        return store.reconcile(
            report,
            scan_complete=scan_complete,
            scan_id=scan_id,
            observed_at=observed_at,
            retests=retests,
        )
