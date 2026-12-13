"""Exclusive session ownership for CLI target locking."""

import json
import os
import sqlite3
import time
from pathlib import Path


class SessionJournal:
    """Simple session lock and event journal for CLI target locking."""
    
    def __init__(self, manager, session_id):
        base = manager._session_path(session_id)
        self.path = base.with_suffix(".lock.sqlite3")
        self._lock_file = open(base.with_suffix(".lock"), "a+b")
        self._connection = None
        try:
            if os.name == "nt":
                import msvcrt
                self._lock_file.seek(0)
                if not self._lock_file.read(1):
                    self._lock_file.write(b"\0")
                    self._lock_file.flush()
                self._lock_file.seek(0)
                msvcrt.locking(self._lock_file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self._lock_file.close()
            raise RuntimeError("Session is already in use or cannot be locked") from exc

    def initialize(self, state, *, required):
        """Initialize the journal. State is ignored for non-policy sessions."""
        self._connection = sqlite3.connect(str(self.path), check_same_thread=False)
        self._connection.execute("PRAGMA synchronous=FULL")
        with self._connection:
            self._connection.execute("CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY, recorded_at REAL NOT NULL, event TEXT NOT NULL)")
        return state or {}

    def record_event(self, event):
        if self._connection is None:
            raise RuntimeError("Session journal is closed")
        with self._connection:
            self._connection.execute("INSERT INTO audit_events(recorded_at,event) VALUES (?,?)",
                                     (time.time(), json.dumps(event, allow_nan=False)))

    def result_counts(self):
        results = [json.loads(row[0]) for row in self._connection.execute("SELECT event FROM audit_events")]
        completed = [event for event in results if event.get("kind") == "tool_result"]
        return len(completed), sum(event.get("success") is False for event in completed)

    def append(self, state):
        # No-op for non-policy sessions
        pass

    def close(self):
        try:
            if self._connection is not None:
                self._connection.close()
                self._connection = None
        finally:
            self._lock_file.close()
