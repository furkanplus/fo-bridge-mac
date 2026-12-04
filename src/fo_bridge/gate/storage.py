"""Job metadata store: atomic, permission-hardened JSON on disk.

One file per job (``<jobs_dir>/<job_id>.json``) written via tmp-file +
``os.replace`` so a crash mid-write can never leave a truncated record. Files and
directories are created mode 0700/0600 because command lines, prompts and output
tails are sensitive.
"""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Any

from .logging_setup import get_logger

log = get_logger(__name__)

JOB_ID_ALPHABET = "abcdefghijkmnopqrstuvwxyz23456789"
JOB_ID_LENGTH = 22  # ~104 bits of entropy from a CSPRNG


def new_job_id() -> str:
    """URL-safe, unguessable identifier from :mod:`secrets`."""
    import secrets

    return "job_" + "".join(secrets.choice(JOB_ID_ALPHABET) for _ in range(JOB_ID_LENGTH))


def is_valid_job_id(job_id: str) -> bool:
    """Structural check performed before any filesystem access (no traversal)."""
    if not isinstance(job_id, str) or not job_id.startswith("job_"):
        return False
    body = job_id[4:]
    if len(body) != JOB_ID_LENGTH:
        return False
    return all(ch in JOB_ID_ALPHABET for ch in body)


def ensure_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:  # pragma: no cover - non-POSIX or permission denied
        log.warning("could not chmod %s", path)
    return path


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON durably: tmp file in the same dir, fsync, then rename."""
    ensure_private_dir(path.parent)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    data = json.dumps(payload, ensure_ascii=True, default=str)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


class JobStore:
    """Thread-safe, file-backed job metadata store."""

    def __init__(self, jobs_dir: Path) -> None:
        self.jobs_dir = ensure_private_dir(jobs_dir)
        self._lock = threading.RLock()

    def path_for(self, job_id: str) -> Path:
        # job_id is validated before reaching here; the assert is a belt-and-braces guard.
        if not is_valid_job_id(job_id):
            raise ValueError(f"invalid job id: {job_id!r}")
        return self.jobs_dir / f"{job_id}.json"

    def save(self, record: dict[str, Any]) -> None:
        job_id = record["job_id"]
        with self._lock:
            atomic_write_json(self.path_for(job_id), record)

    def load(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            try:
                return json.loads(self.path_for(job_id).read_text("utf-8"))
            except FileNotFoundError:
                return None
            except (json.JSONDecodeError, ValueError):
                log.warning("corrupt job record, ignoring", extra={"job_id": job_id})
                return None

    def iter_records(self) -> list[dict[str, Any]]:
        with self._lock:
            records: list[dict[str, Any]] = []
            for entry in self.jobs_dir.glob("job_*.json"):
                try:
                    records.append(json.loads(entry.read_text("utf-8")))
                except (OSError, json.JSONDecodeError):
                    log.warning("unreadable job record skipped", extra={"detail": str(entry)})
            return records

    def delete(self, job_id: str) -> None:
        with self._lock, contextlib.suppress(ValueError):
            self.path_for(job_id).unlink(missing_ok=True)
            # The record is one file; the outputs are a whole directory next to it
            # (job_<id>/stdout.log, stderr.log). Removing only the record is how output
            # directories accumulated on disk with nothing pointing at them.
            output_dir = self.jobs_dir / job_id
            if output_dir.is_dir() and output_dir.parent == self.jobs_dir:
                shutil.rmtree(output_dir, ignore_errors=True)

    def prune(self, max_jobs: int, retention_seconds: int) -> int:
        """Delete terminal jobs past retention, then trim to ``max_jobs``.

        Runs on an interval from the job manager. Only terminal records are
        eligible for deletion, so a running job can never be pruned out from under
        its own status polling. Deletion removes the record *and* the job's output
        directory; anything less leaks stdout.log/stderr.log forever.
        """
        now = time.time()
        with self._lock:
            records = self.iter_records()
            terminal = [r for r in records if r.get("state") in TERMINAL_STATES]
            terminal.sort(key=lambda r: r.get("ended_monotonic") or r.get("started_monotonic") or 0)

            removed = 0
            keep: list[dict[str, Any]] = []
            for record in terminal:
                ended = record.get("ended_wall") or record.get("started_wall") or now
                if now - ended > retention_seconds:
                    self.delete(record["job_id"])
                    removed += 1
                else:
                    keep.append(record)

            if len(keep) > max_jobs:
                for record in keep[: len(keep) - max_jobs]:
                    self.delete(record["job_id"])
                    removed += 1
            return removed


# States are defined here so jobs.py and store share one vocabulary.
QUEUED = "queued"
RUNNING = "running"
SUCCEEDED = "succeeded"
FAILED = "failed"
TERMINATED = "terminated"
EXPIRED = "expired"

TERMINAL_STATES = frozenset({SUCCEEDED, FAILED, TERMINATED, EXPIRED})
ALL_STATES = frozenset({QUEUED, RUNNING}) | TERMINAL_STATES
