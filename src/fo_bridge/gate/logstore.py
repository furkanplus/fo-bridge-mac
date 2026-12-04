"""Bounded, durable capture of child stdout/stderr.

Design goals, in order:

1. **Never deadlock.** A dedicated reader thread per stream copies into the file
   descriptor as fast as the child writes, so a child that fills the 64 KiB pipe
   buffer keeps running.
2. **Never grow without bound.** Each stream is a size-capped file, not memory.
   Once the cap is reached the capture is *truncated in place* (dropping the
   oldest bytes) and ``truncated_bytes`` is recorded, so a job that prints 10 GB
   costs 1 MB of disk rather than filling the volume.
3. **Survive restarts.** Tails can be read back after the manager is recreated.
"""

from __future__ import annotations

import contextlib
import errno
import os
import threading
from dataclasses import dataclass
from pathlib import Path

from .storage import ensure_private_dir


@dataclass(slots=True)
class StreamCapture:
    """One capped output stream."""

    path: Path
    handle: int = -1
    written: int = 0
    dropped: int = 0

    def open(self, truncate: bool = True) -> None:
        ensure_private_dir(self.path.parent)
        flags = os.O_RDWR | os.O_CREAT | (os.O_TRUNC if truncate else 0)
        fd = os.open(self.path, flags, 0o600)
        self.handle = fd

    def write(self, data: bytes) -> None:
        if not data or self.handle < 0:
            return
        try:
            os.write(self.handle, data)
        except OSError as exc:  # pragma: no cover - disk full / closed
            if exc.errno not in (errno.EBADF, errno.ENOSPC, errno.EIO):
                raise
            return
        self.written += len(data)

    def enforce_cap(self, cap: int) -> None:
        """Keep the file at or below ``cap`` bytes, dropping the oldest bytes."""
        if self.handle < 0:
            return
        size = os.fstat(self.handle).st_size
        if size <= cap:
            return
        excess = size - cap
        try:
            os.lseek(self.handle, excess, os.SEEK_SET)
            tail = os.read(self.handle, cap)
            os.lseek(self.handle, 0, os.SEEK_SET)
            os.write(self.handle, tail[:cap])
            os.ftruncate(self.handle, cap)
        except OSError:  # pragma: no cover
            return
        self.dropped += excess

    def close(self) -> None:
        if self.handle >= 0:
            with contextlib.suppress(OSError):  # pragma: no cover
                os.close(self.handle)
            self.handle = -1


class OutputStore:
    """Owns the stdout/stderr files for a single job."""

    def __init__(self, job_dir: Path, max_bytes: int, tail_max_bytes: int) -> None:
        self.job_dir = ensure_private_dir(job_dir)
        self.stdout_path = self.job_dir / "stdout.log"
        self.stderr_path = self.job_dir / "stderr.log"
        self.max_bytes = max_bytes
        self.tail_max_bytes = min(tail_max_bytes, max_bytes)
        # Reentrant: close_all() calls cap_all() while already holding this lock.
        self._lock = threading.RLock()

    # -- writing ---------------------------------------------------------
    def attach(self, truncate: bool = True) -> tuple[StreamCapture, StreamCapture]:
        """Open both streams (called by the job manager). ``truncate=False`` re-attaches
        to the files of a job that survived a server restart without wiping its output."""
        out = StreamCapture(self.stdout_path)
        err = StreamCapture(self.stderr_path)
        out.open(truncate)
        err.open(truncate)
        return out, err

    def cap_all(self, streams: tuple[StreamCapture, StreamCapture]) -> None:
        with self._lock:
            for stream in streams:
                stream.enforce_cap(self.max_bytes)

    def close_all(self, streams: tuple[StreamCapture, StreamCapture]) -> None:
        with self._lock:
            self.cap_all(streams)
            for stream in streams:
                stream.close()

    # -- reading ---------------------------------------------------------
    def tail(
        self, stream: str, max_lines: int, tail_max_bytes: int | None = None
    ) -> dict[str, object]:
        """Return the last ``max_lines`` lines, bounded in bytes, plus truncation info."""
        path = self.stdout_path if stream == "stdout" else self.stderr_path
        limit = min(tail_max_bytes or self.tail_max_bytes, self.max_bytes)
        try:
            size = path.stat().st_size
        except FileNotFoundError:
            return {
                "path": str(path),
                "text": "",
                "bytes": 0,
                "file_bytes": 0,
                "truncated": False,
                "truncated_bytes": 0,
                "lines": 0,
            }
        read_bytes = min(size, limit)
        with path.open("rb") as handle:
            handle.seek(size - read_bytes)
            raw = handle.read(read_bytes)
        text = raw.decode("utf-8", errors="replace")
        lines = text.splitlines()
        if max_lines >= 0:
            lines = lines[-max_lines:] if max_lines else []
        kept = "\n".join(lines)
        return {
            "path": str(path),
            "text": kept,
            "bytes": len(kept.encode("utf-8")),
            "file_bytes": size,
            "truncated": size > limit,
            "truncated_bytes": max(0, size - limit),
            "lines": len(lines),
        }

    def totals(self) -> dict[str, int]:
        def size(p: Path) -> int:
            try:
                return p.stat().st_size
            except FileNotFoundError:
                return 0

        return {"stdout_bytes": size(self.stdout_path), "stderr_bytes": size(self.stderr_path)}

    def unlink(self) -> None:
        for path in (self.stdout_path, self.stderr_path):
            path.unlink(missing_ok=True)
