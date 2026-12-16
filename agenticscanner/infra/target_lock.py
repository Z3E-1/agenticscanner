"""Exclusive local ownership for sessions and target scans."""

import os


class TargetLock:
    """Hold one OS file lock until close; lock files are never unlinked."""

    def __init__(self, manager, lock_id):
        base = manager._session_path(lock_id)
        self.path = base.with_suffix(".lock")
        self._lock_file = open(self.path, "a+b")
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

    def close(self):
        self._lock_file.close()
