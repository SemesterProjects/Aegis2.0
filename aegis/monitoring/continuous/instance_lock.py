"""Duplicate-instance prevention via an OS-backed exclusive lock file."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Self, TextIO

if os.name == "nt":
    import msvcrt
else:  # pragma: no cover - non-Windows fallback
    import fcntl


class InstanceAlreadyRunningError(RuntimeError):
    """Raised when another AEGIS monitoring instance already holds the lock."""


class InstanceLock:
    """Exclusive non-blocking file lock to prevent duplicate monitoring instances."""

    def __init__(self, lock_path: str | Path) -> None:
        self.lock_path = Path(lock_path)
        self._handle: TextIO | None = None
        self._locked = False

    @property
    def is_locked(self) -> bool:
        return self._locked

    def acquire(self) -> None:
        """Acquire the exclusive lock or raise `InstanceAlreadyRunningError`."""
        if self._locked:
            return
        self.lock_path.parent.mkdir(parents=True, exist_ok=True)
        handle = open(self.lock_path, "a+", encoding="utf-8")  # noqa: SIM115 - lock held across methods
        try:
            handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:  # pragma: no cover
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)  # type: ignore[attr-defined]
        except OSError as exc:
            handle.close()
            raise InstanceAlreadyRunningError(
                f"Another AEGIS monitor instance holds lock: {self.lock_path}"
            ) from exc

        handle.seek(0)
        handle.truncate()
        handle.write(f"{os.getpid()}\n")
        handle.flush()
        self._handle = handle
        self._locked = True

    def release(self) -> None:
        """Release the lock and close the underlying handle safely."""
        if not self._handle:
            self._locked = False
            return
        try:
            self._handle.seek(0)
            if os.name == "nt":
                msvcrt.locking(self._handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:  # pragma: no cover
                fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)  # type: ignore[attr-defined]
        except OSError:
            pass
        finally:
            try:
                self._handle.close()
            except OSError:
                pass
            self._handle = None
            self._locked = False

    def __enter__(self) -> Self:
        self.acquire()
        return self

    def __exit__(self, *_: object) -> None:
        self.release()
