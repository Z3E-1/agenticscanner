"""
Live Scan Control (K1/K6) — human-in-the-loop steering of a running scan.

The AgenticPentestEngine drives the LLM + Kali autonomously. While a scan is
running the operator often wants to:

  * PAUSE / RESUME the scan,
  * STOP it early (gracefully, after the current step),
  * STEER the LLM — feed it a natural-language instruction or a piece of data it
    needs, to redirect it toward the goal ("focus on /admin", "the login is
    admin:admin", "stop testing XSS, go for the SQLi in cat.php").

This module provides a small thread-safe control object plus an optional stdin
listener. The control object is polled by the engine's main loop *between
iterations*. Policy-integrated transports can also react to stop while an
operation is running; other tools still finish their current step. Steering
messages are injected into the LLM prompt on the next iteration.

The design is intentionally dependency-free and cross-platform (Windows/Linux):
the engine's async loop checks the flags cooperatively, so nothing blocks the
event loop and there is no signal/keypress magic to break on Windows.
"""

from __future__ import annotations

import logging
import sys
import threading

logger = logging.getLogger(__name__)


class ScanControl:
    """Thread-safe control channel between an operator and a running scan.

    Producers (a stdin listener thread, a GUI, a test) call pause()/resume()/
    stop()/steer(). The consumer (the engine's async loop) reads is_paused,
    is_stopped and drains steer() messages between iterations.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._paused = False
        self._stopped = False
        self._steer: list[str] = []

    # -- Operator-side commands -------------------------------------------------

    def pause(self) -> None:
        with self._lock:
            self._paused = True

    def resume(self) -> None:
        with self._lock:
            self._paused = False

    def stop(self) -> None:
        with self._lock:
            self._stopped = True
            self._paused = False  # never leave the loop wedged in a paused wait

    def steer(self, text: str) -> bool:
        """Queue a natural-language guidance message for the LLM. Returns True if
        a non-empty message was queued."""
        text = (text or "").strip()
        if not text:
            return False
        with self._lock:
            self._steer.append(text)
        return True

    # -- Engine-side reads ------------------------------------------------------

    @property
    def is_paused(self) -> bool:
        with self._lock:
            return self._paused

    @property
    def is_stopped(self) -> bool:
        with self._lock:
            return self._stopped

    def drain_steer(self) -> list[str]:
        """Return and clear all pending guidance messages."""
        with self._lock:
            out = self._steer[:]
            self._steer.clear()
        return out


# Commands recognised by the stdin listener.
_HELP = (
    "[CONTROL] Live commands: 'pause' (p) | 'resume' (r) | 'stop' (s/q) | "
    "'steer <text>' or just type an instruction to guide the AI | 'help' (h)"
)


def start_stdin_listener(control: ScanControl) -> "threading.Thread | None":
    """Start a background daemon thread that turns typed lines into control
    commands. No-op (returns None) when stdin is not an interactive TTY, so
    piped/headless/CI runs are unaffected.

    Any line that is not a recognised command is treated as steering guidance,
    so the operator can simply type an instruction and press Enter.
    """
    try:
        if not sys.stdin or not sys.stdin.isatty():
            return None
    except Exception:
        return None

    print(_HELP)

    def _loop() -> None:
        try:
            for line in sys.stdin:
                cmd = line.strip()
                if not cmd:
                    continue
                low = cmd.lower()
                if low in ("p", "pause"):
                    control.pause()
                    print("[CONTROL] Paused — the scan will hold after the current step. Type 'resume' to continue.")
                elif low in ("r", "resume"):
                    control.resume()
                    print("[CONTROL] Resumed.")
                elif low in ("s", "stop", "q", "quit"):
                    control.stop()
                    print("[CONTROL] Stop requested — guarded transports will be cancelled where supported; other work may finish first.")
                    return  # nothing more to read; let the engine wind down
                elif low in ("h", "help", "?"):
                    print(_HELP)
                elif low.startswith("steer "):
                    if control.steer(cmd[len("steer "):]):
                        print("[CONTROL] Guidance queued — the AI will see it on the next iteration.")
                else:
                    # Bare text = steering guidance.
                    if control.steer(cmd):
                        print("[CONTROL] Guidance queued — the AI will see it on the next iteration.")
        except Exception as e:  # stdin closed, etc. — listener just ends.
            logger.debug(f"[ScanControl] stdin listener ended: {e}")

    t = threading.Thread(target=_loop, name="scan-control-stdin", daemon=True)
    t.start()
    return t
