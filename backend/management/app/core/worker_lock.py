"""
Sentinel Gateway — Process Lock Utility

Provides a file-based inter-process lock so that only one uvicorn worker
(among --workers N) runs singleton background tasks (VPN/TOR schedulers).

Uses fcntl.flock (Linux) which is automatically released when the process
exits — no stale lock cleanup needed.
"""
from __future__ import annotations

import fcntl
import os
import tempfile

_lock_fd = None


def try_acquire_worker_lock(name: str = "sentinel-worker") -> bool:
    """
    Try to acquire an exclusive process lock.

    Returns True if this worker won the lock (and should start singletons),
    False if another worker already holds it.
    """
    global _lock_fd

    lock_dir = os.environ.get("SENTINEL_LOCK_DIR", tempfile.gettempdir())
    lock_path = os.path.join(lock_dir, f".{name}.lock")

    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o644)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        return False

    _lock_fd = fd
    return True


def release_worker_lock() -> None:
    """Release the lock. Called during shutdown."""
    global _lock_fd
    if _lock_fd is not None:
        try:
            fcntl.flock(_lock_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        try:
            os.close(_lock_fd)
        except Exception:
            pass
        _lock_fd = None
