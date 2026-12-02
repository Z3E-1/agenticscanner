"""Exclusive session ownership and durable policy admission records."""

import json
import os
import sqlite3
import time

from agenticscanner.infra.execution_policy import ExecutionPolicy


class SessionJournal:
    def __init__(self, manager, session_id):
        base = manager._session_path(session_id)
        self.path = base.with_suffix(".policy.sqlite3")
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
        exists = self.path.exists()
        if required and not exists:
            raise ValueError("Required policy journal is missing")
        self._connection = sqlite3.connect(str(self.path), check_same_thread=False)
        self._connection.execute("PRAGMA synchronous=FULL")
        if not exists:
            with self._connection:
                self._connection.execute("CREATE TABLE admissions (id INTEGER PRIMARY KEY, state TEXT NOT NULL)")
                self._connection.execute("INSERT INTO admissions(state) VALUES (?)", (json.dumps(state, allow_nan=False),))
        else:
            row = self._connection.execute("SELECT state FROM admissions ORDER BY id DESC LIMIT 1").fetchone()
            if row is None:
                raise ValueError("Empty policy journal")
            latest = json.loads(row[0])
            # Validate both checkpoints, including their wall clocks and budget limits.
            ExecutionPolicy.from_state(state)
            ExecutionPolicy.from_state(latest)
            changing = {"calls", "requests", "elapsed_seconds", "saved_at", "stopped"}
            if any(state[key] != latest[key] for key in state.keys() - changing):
                raise ValueError("Policy journal does not match checkpoint")
            now = time.time()
            if now < state["saved_at"] or now < latest["saved_at"]:
                raise ValueError("Policy journal wall clock moved backwards")
            checkpoint = state
            state = dict(latest)
            state["calls"] = max(checkpoint["calls"], latest["calls"])
            state["requests"] = max(checkpoint["requests"], latest["requests"])
            state["stopped"] = checkpoint["stopped"] or latest["stopped"]
            state["elapsed_seconds"] = max(
                checkpoint["elapsed_seconds"] + now - checkpoint["saved_at"],
                latest["elapsed_seconds"] + now - latest["saved_at"],
            )
            state["saved_at"] = now
        with self._connection:
            self._connection.execute("CREATE TABLE IF NOT EXISTS audit_events (id INTEGER PRIMARY KEY, recorded_at REAL NOT NULL, event TEXT NOT NULL)")
        return state

    def record_event(self, event):
        if self._connection is None:
            raise RuntimeError("Policy journal is closed")
        with self._connection:
            self._connection.execute("INSERT INTO audit_events(recorded_at,event) VALUES (?,?)",
                                     (time.time(), json.dumps(event, allow_nan=False)))

    def result_counts(self):
        results = [json.loads(row[0]) for row in self._connection.execute("SELECT event FROM audit_events")]
        completed = [event for event in results if event.get("kind") == "tool_result"]
        return len(completed), sum(event.get("success") is False for event in completed)

    def append(self, state):
        if self._connection is None:
            raise RuntimeError("Policy journal is closed")
        with self._connection:
            self._connection.execute("INSERT INTO admissions(state) VALUES (?)", (json.dumps(state, allow_nan=False),))

    def close(self):
        try:
            if self._connection is not None:
                self._connection.close()
                self._connection = None
        finally:
            self._lock_file.close()
