"""
Scan State Manager — Checkpoint, Resume & Graceful Shutdown.

Features:
  - SQLite-backed scan state persistence
  - Checkpoint save/load for crash recovery
  - Resume scan from last checkpoint
  - Graceful shutdown on SIGINT/SIGTERM
  - Progress tracking percentage
"""
import json
import logging
import os
import signal
import sqlite3
import threading
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

DB_FILE = "scan_state.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_checkpoints (
    scan_id         TEXT PRIMARY KEY,
    target          TEXT NOT NULL,
    phase           TEXT NOT NULL DEFAULT 'RECON',
    progress_pct    REAL NOT NULL DEFAULT 0.0,
    findings_json   TEXT NOT NULL DEFAULT '[]',
    tools_run_json  TEXT NOT NULL DEFAULT '[]',
    metadata_json   TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'running'
);
"""


@dataclass
class ScanCheckpoint:
    """Represents a snapshot of scan state at a point in time."""
    scan_id: str
    target: str
    phase: str = "RECON"
    progress_pct: float = 0.0
    findings: list[dict] = field(default_factory=list)
    tools_run: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now().isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    status: str = "running"  # running | paused | completed | failed


class StateManager:
    """SQLite-backed scan state persistence with checkpoint/resume support.

    Usage:
        sm = StateManager(db_dir="./data")
        sm.save_checkpoint(ScanCheckpoint(scan_id="s1", target="example.com"))
        cp = sm.load_checkpoint("s1")
        sm.register_shutdown_handler(on_shutdown_callback)
    """

    def __init__(self, db_dir: str = "./data"):
        self._db_dir = Path(db_dir)
        self._db_dir.mkdir(parents=True, exist_ok=True)
        self._db_path = self._db_dir / DB_FILE
        self._lock = threading.Lock()
        self._shutdown_callbacks: list[Callable] = []
        self._shutting_down = False
        self._init_db()

    def _init_db(self):
        """Initialize SQLite database and create tables."""
        with self._lock:
            conn = sqlite3.connect(str(self._db_path))
            conn.execute(_SCHEMA)
            conn.commit()
            conn.close()

    def _get_conn(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self._db_path))

    # ── Checkpoint Operations ──

    def save_checkpoint(self, checkpoint: ScanCheckpoint):
        """Save or update a scan checkpoint."""
        checkpoint.updated_at = datetime.now().isoformat()
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute(
                    """INSERT OR REPLACE INTO scan_checkpoints
                       (scan_id, target, phase, progress_pct, findings_json,
                        tools_run_json, metadata_json, created_at, updated_at, status)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        checkpoint.scan_id,
                        checkpoint.target,
                        checkpoint.phase,
                        checkpoint.progress_pct,
                        json.dumps(checkpoint.findings, ensure_ascii=False),
                        json.dumps(checkpoint.tools_run),
                        json.dumps(checkpoint.metadata, ensure_ascii=False),
                        checkpoint.created_at,
                        checkpoint.updated_at,
                        checkpoint.status,
                    ),
                )
                conn.commit()
            finally:
                conn.close()
        logger.debug(f"[State] Checkpoint saved: {checkpoint.scan_id} phase={checkpoint.phase} "
                     f"progress={checkpoint.progress_pct:.0f}%")

    def load_checkpoint(self, scan_id: str) -> Optional[ScanCheckpoint]:
        """Load a scan checkpoint by scan_id."""
        with self._lock:
            conn = self._get_conn()
            try:
                row = conn.execute(
                    "SELECT * FROM scan_checkpoints WHERE scan_id = ?", (scan_id,)
                ).fetchone()
            finally:
                conn.close()
        if not row:
            return None
        return ScanCheckpoint(
            scan_id=row[0],
            target=row[1],
            phase=row[2],
            progress_pct=row[3],
            findings=json.loads(row[4]),
            tools_run=json.loads(row[5]),
            metadata=json.loads(row[6]),
            created_at=row[7],
            updated_at=row[8],
            status=row[9],
        )

    def list_checkpoints(self, status: Optional[str] = None) -> list[ScanCheckpoint]:
        """List all saved checkpoints, optionally filtered by status."""
        with self._lock:
            conn = self._get_conn()
            try:
                if status:
                    rows = conn.execute(
                        "SELECT * FROM scan_checkpoints WHERE status = ? ORDER BY updated_at DESC",
                        (status,)
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM scan_checkpoints ORDER BY updated_at DESC"
                    ).fetchall()
            finally:
                conn.close()
        return [
            ScanCheckpoint(
                scan_id=r[0], target=r[1], phase=r[2], progress_pct=r[3],
                findings=json.loads(r[4]), tools_run=json.loads(r[5]),
                metadata=json.loads(r[6]), created_at=r[7], updated_at=r[8], status=r[9],
            )
            for r in rows
        ]

    def delete_checkpoint(self, scan_id: str):
        """Delete a checkpoint."""
        with self._lock:
            conn = self._get_conn()
            try:
                conn.execute("DELETE FROM scan_checkpoints WHERE scan_id = ?", (scan_id,))
                conn.commit()
            finally:
                conn.close()

    def update_progress(self, scan_id: str, phase: str, progress_pct: float,
                        new_findings: Optional[list[dict]] = None,
                        new_tools: Optional[list[str]] = None):
        """Update scan progress incrementally without loading full state."""
        cp = self.load_checkpoint(scan_id)
        if not cp:
            logger.warning(f"[State] No checkpoint found for {scan_id}")
            return
        cp.phase = phase
        cp.progress_pct = min(100.0, progress_pct)
        if new_findings:
            cp.findings.extend(new_findings)
        if new_tools:
            cp.tools_run.extend(t for t in new_tools if t not in cp.tools_run)
        self.save_checkpoint(cp)

    def mark_completed(self, scan_id: str):
        """Mark a scan as completed."""
        cp = self.load_checkpoint(scan_id)
        if cp:
            cp.status = "completed"
            cp.progress_pct = 100.0
            self.save_checkpoint(cp)

    def mark_failed(self, scan_id: str, error: str = ""):
        """Mark a scan as failed."""
        cp = self.load_checkpoint(scan_id)
        if cp:
            cp.status = "failed"
            cp.metadata["error"] = error
            self.save_checkpoint(cp)

    # ── Graceful Shutdown ──

    def register_shutdown_handler(self, callback: Callable):
        """Register a callback to be called on graceful shutdown (SIGINT/SIGTERM)."""
        self._shutdown_callbacks.append(callback)

    def install_signal_handlers(self):
        """Install SIGINT/SIGTERM handlers for graceful shutdown."""
        def _handle_signal(signum, frame):
            if self._shutting_down:
                return
            self._shutting_down = True
            sig_name = signal.Signals(signum).name
            logger.warning(f"[State] Received {sig_name} — initiating graceful shutdown...")
            for cb in self._shutdown_callbacks:
                try:
                    cb()
                except Exception as e:
                    logger.error(f"[State] Shutdown callback error: {e}")
            logger.info("[State] Graceful shutdown complete.")

        try:
            signal.signal(signal.SIGINT, _handle_signal)
            signal.signal(signal.SIGTERM, _handle_signal)
        except (OSError, ValueError):
            # signal handlers can only be set in main thread
            logger.debug("[State] Could not install signal handlers (not main thread)")

    @property
    def is_shutting_down(self) -> bool:
        return self._shutting_down
