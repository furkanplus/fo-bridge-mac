"""Durable job manager.

Independence from the MCP request is the whole point of this module:

* The child is started with ``start_new_session=True`` (its own POSIX session and
  process group), so it is **not** in the server's process group, does not receive
  the server's terminal signals, and is not reaped when an HTTP request or stdio
  connection goes away.
* ``submit()`` does the minimum work needed to spawn (validate, record, fork) and
  returns; supervision continues on a reaper thread.
* Because the child is a direct child of this process, a client disconnect cannot
  take it down — but a *server* restart does. Restart behaviour is therefore
  explicit: :meth:`JobManager.reconcile` finds records left in ``running`` by a
  previous process, checks whether the recorded PID is still alive **and** still
  looks like our job, and marks the record ``expired`` rather than claiming the
  job is healthy.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import signal
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .command import CommandSpec, validate_signal, validate_timeout
from .config import Config
from .errors import ConflictError, ExecutionError, NotFoundError, ValidationError
from .logging_setup import get_logger
from .logstore import OutputStore
from .poke import build_summary
from .storage import (
    FAILED,
    QUEUED,
    RUNNING,
    SUCCEEDED,
    TERMINATED,
    JobStore,
    ensure_private_dir,
    is_valid_job_id,
    new_job_id,
)

log = get_logger(__name__)


@dataclass(slots=True)
class JobHandle:
    """In-memory handle for a supervised child (not persisted)."""

    job_id: str
    pid: int
    pgid: int
    # Held for the job's lifetime on purpose: if this Popen is garbage collected,
    # its __del__ calls _internal_poll and reaps the child, which would steal the
    # exit status from our reaper thread and misreport the job as failed.
    proc: Any
    spec: CommandSpec
    outputs: OutputStore
    stdout_capture: Any
    stderr_capture: Any
    reader_threads: list[threading.Thread]
    deadline: float
    # Set when we signal an adopted child: we cannot waitpid() a process that is not
    # our child, so the signal we sent is the only exit information we will have.
    kill_signal: str | None = None


# Runs the real command as a child of /bin/sh and writes its exit status to $0, so a
# restarted server can learn how an adopted job ended (it cannot waitpid a non-child).
_EXIT_WRAPPER = (
    # Handled (not ignored) signals are deferred until the child exits and reset to default in
    # the child, so the job behaves normally; the wrapper then re-raises the signal so the
    # recorded outcome is "terminated by SIGx", not a bare exit code 128+x.
    'trap "got=1" TERM HUP INT; "$@"; rc=$?; '
    'printf %s "$rc" > "$0.tmp" && mv "$0.tmp" "$0"; '
    'if [ -n "$got" ] && [ "$rc" -gt 128 ]; then trap - TERM HUP INT; '
    'kill -s "$((rc-128))" $$; fi; exit "$rc"'
)


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class JobManager:
    """Owns job lifecycle. One instance per server process."""

    # How often finished jobs are swept from disk. Hourly: frequent enough that the
    # history cannot bloat, rare enough that a glob over a few hundred records is noise.
    # Overridable in tests, which use isolated state dirs and short intervals.
    PRUNE_INTERVAL_SECONDS = 3600.0

    def __init__(
        self,
        config: Config,
        notifier: Any | None = None,
        prune_interval: float = PRUNE_INTERVAL_SECONDS,
    ) -> None:
        self.config = config
        self.notifier = notifier
        self.store = JobStore(config.jobs_dir)
        self._lock = threading.RLock()
        self._handles: dict[str, JobHandle] = {}
        self._idem: dict[str, str] = {}
        self._stopping = False
        ensure_private_dir(config.jobs_dir)
        # Clear any backlog left by versions that only pruned on manual request, then
        # keep sweeping on an interval so history cannot bloat the disk again.
        self._prune_once()
        self._prune_interval = max(prune_interval, 0.0)
        self._prune_stop = threading.Event()
        self._prune_thread = threading.Thread(
            target=self._prune_loop, name="bpg-job-prune", daemon=True
        )
        self._prune_thread.start()

    # ------------------------------------------------------------------ submit
    def submit(
        self,
        spec: CommandSpec,
        *,
        timeout: int,
        idempotency_key: str | None = None,
        label: str | None = None,
        metadata: dict[str, Any] | None = None,
        wait_for_exit: bool = False,
        wait_timeout: float = 30.0,
        notify_on_completion: bool = False,
    ) -> dict[str, Any]:
        """Spawn a detached child and return its record immediately.

        ``wait_for_exit`` exists only for short foreground calls; it is not used
        for long work and is bounded by ``wait_timeout``.
        """
        # Validated here as well as in the tool layer: the manager is the durable
        # boundary, so it must not trust its callers to have checked.
        timeout = validate_timeout(timeout, self.config)

        if self._stopping:
            raise ConflictError("server is shutting down; not accepting new jobs")

        if idempotency_key:
            with self._lock:
                existing = self._idem.get(idempotency_key)
            if existing:
                record = self.store.load(existing)
                if record:
                    record = dict(record)
                    record["deduplicated"] = True
                    return record

        with self._lock:
            if len(self._handles) >= self.config.max_concurrent_jobs:
                raise ConflictError(
                    f"at capacity: {self.config.max_concurrent_jobs} jobs already running",
                    detail="Wait for jobs to finish, or raise max_concurrent_jobs.",
                )

        job_id = new_job_id()
        outputs = self._outputs_for(job_id)

        record = {
            "job_id": job_id,
            "state": QUEUED,
            "notify_on_completion": bool(notify_on_completion),
            "label": label,
            "idempotency_key": idempotency_key,
            "command": spec.to_record(),
            "cwd": str(spec.cwd),
            "pid": None,
            "pgid": None,
            "exit_code": None,
            "signal": None,
            "queued_wall": time.time(),
            "started_wall": None,
            "ended_wall": None,
            "started_monotonic": time.monotonic(),
            "ended_monotonic": None,
            "timeout": timeout,
            "server_instance": INSTANCE_ID,
            "exit_path": str(outputs.job_dir / "exit_code"),
            "metadata": metadata or {},
        }

        try:
            spawned = self._spawn(spec, outputs)
        except Exception:
            outputs.unlink()
            raise

        handle = JobHandle(
            job_id=job_id,
            pid=spawned["pid"],
            pgid=spawned["pgid"],
            proc=spawned["proc"],
            spec=spec,
            outputs=outputs,
            stdout_capture=spawned["captures"][0],
            stderr_capture=spawned["captures"][1],
            reader_threads=spawned["readers"],
            deadline=time.monotonic() + timeout,
            kill_signal=None,
        )

        with self._lock:
            self._handles[job_id] = handle
            if idempotency_key:
                self._idem[idempotency_key] = job_id

        record.update(
            {
                "state": RUNNING,
                "pid": spawned["pid"],
                "pgid": spawned["pgid"],
                "started_wall": time.time(),
            }
        )
        self.store.save(record)
        log.info(
            "job submitted",
            extra={"job_id": job_id, "state": RUNNING, "detail": spec.display},
        )

        reaper = threading.Thread(
            target=self._supervise,
            args=(handle, record, notify_on_completion),
            name=f"bpg-reap-{job_id}",
            daemon=True,
        )
        reaper.start()

        if wait_for_exit:
            self._await_terminal(job_id, min(wait_timeout, timeout + 5))
            return dict(self.status(job_id))
        return record

    def _outputs_for(self, job_id: str) -> OutputStore:
        return OutputStore(
            self.config.jobs_dir / job_id,
            max_bytes=self.config.output_max_bytes,
            tail_max_bytes=self.config.output_tail_max_bytes,
        )

    def _spawn(self, spec: CommandSpec, outputs: OutputStore) -> dict[str, Any]:
        """Fork/exec with pipes, a new session, and drain threads attached.

        The child is placed in its own session/process group so that it is not
        coupled to this process: closing an MCP connection or shutting down a
        tunnel cannot signal or reparent it.
        """
        import subprocess

        # The child writes straight to the capture files (O_APPEND) instead of pipes into
        # this process, and records its exit status in a file. Both exist so a job keeps
        # running -- and keeps its output -- if this server is restarted: a pipe whose
        # reader died would hand the child SIGPIPE on its next write.
        argv0 = spec.argv[0] if spec.argv else ""
        found = (
            os.access(os.path.join(str(spec.cwd), argv0), os.X_OK)
            if os.sep in argv0 and not os.path.isabs(argv0)
            else os.access(argv0, os.X_OK)
            if os.sep in argv0
            else shutil.which(argv0, path=(spec.env or os.environ).get("PATH"))
        )
        if not found:
            raise ExecutionError(
                f"could not start {spec.argv[0]!r}",
                detail=f"FileNotFoundError: [Errno 2] No such file or directory: {spec.argv[0]!r}",
            )
        captures = outputs.attach()
        exit_path = outputs.job_dir / "exit_code"
        with contextlib.suppress(OSError):
            exit_path.unlink()
        out_fd = os.open(outputs.stdout_path, os.O_WRONLY | os.O_APPEND)
        err_fd = os.open(outputs.stderr_path, os.O_WRONLY | os.O_APPEND)
        try:
            proc = subprocess.Popen(
                ["/bin/sh", "-c", _EXIT_WRAPPER, str(exit_path), *spec.argv],
                cwd=str(spec.cwd),
                env=spec.env,
                stdin=subprocess.DEVNULL,
                stdout=out_fd,
                stderr=err_fd,
                start_new_session=True,
                close_fds=True,
                shell=False,
            )
        except OSError as exc:
            raise ExecutionError(
                f"could not start {spec.argv[0]!r}",
                detail=f"{type(exc).__name__}: {exc}",
            ) from exc
        finally:
            for fd in (out_fd, err_fd):
                with contextlib.suppress(OSError):  # pragma: no cover
                    os.close(fd)
        readers: list[threading.Thread] = []

        try:
            pgid = os.getpgid(proc.pid)
        except OSError:  # pragma: no cover - child exited before we asked
            pgid = proc.pid
        return {
            "pid": proc.pid,
            "pgid": pgid,
            "captures": captures,
            "readers": readers,
            "proc": proc,
        }

    @staticmethod
    def _drain(fd: int, capture: Any, outputs: OutputStore) -> None:
        """Continuously copy pipe -> file, capping size. This prevents pipe deadlock."""
        total = 0
        try:
            while True:
                chunk = os.read(fd, 65_536)
                if not chunk:
                    break
                total += len(chunk)
                capture.write(chunk)
                # Enforce the cap periodically rather than per chunk: cheaper, and
                # still bounds disk to ~cap + 64 KiB per stream.
                if total % (65_536 * 8) == 0:
                    capture.enforce_cap(outputs.max_bytes)
        except OSError:  # pragma: no cover - fd closed under us
            pass
        finally:
            with contextlib.suppress(OSError):  # pragma: no cover
                os.close(fd)

    # -------------------------------------------------------------- supervise
    def _supervise(self, handle: JobHandle, record: dict[str, Any], notify: bool = False) -> None:
        """Reap thread: wait, enforce timeout, finalise the record."""
        deadline = handle.deadline
        poll = 0.2
        exit_code: int | None = None
        term_signal: str | None = None
        timed_out = False
        escalated = False

        while True:
            status = self._waitpid(handle.pid)
            if status is not None:
                exit_code, term_signal = status
                break
            handle.outputs.cap_all((handle.stdout_capture, handle.stderr_capture))
            if time.monotonic() >= deadline:
                # Graceful stop first, then escalate so a wedged child cannot
                # hold a job slot forever.
                timed_out = True
                self._signal_group(handle, signal.SIGTERM)
                grace_until = time.monotonic() + self.config.kill_grace_seconds
                status = None
                while time.monotonic() < grace_until:
                    status = self._waitpid(handle.pid)
                    if status is not None:
                        break
                    time.sleep(poll)
                if status is None:
                    self._signal_group(handle, signal.SIGKILL)
                    escalated = True
                    status = self._waitpid(handle.pid, blocking=True)
                if status is not None:
                    exit_code, term_signal = status
                break
            time.sleep(poll)

        for thread in handle.reader_threads:
            thread.join(timeout=2.0)
        handle.outputs.close_all((handle.stdout_capture, handle.stderr_capture))

        record.update(
            {
                "ended_wall": time.time(),
                "ended_monotonic": time.monotonic(),
                "exit_code": exit_code,
                "signal": term_signal,
                "timed_out": timed_out,
                **handle.outputs.totals(),
            }
        )
        record["escalated_to_sigkill"] = escalated
        if timed_out:
            record["state"] = FAILED
            record["error"] = f"timed out after {record['timeout']}s; process group terminated"
        elif term_signal is not None:
            record["state"] = TERMINATED
        elif exit_code == 0:
            record["state"] = SUCCEEDED
        else:
            record["state"] = FAILED

        record.update(handle.outputs.totals())
        record["truncated"] = {
            "stdout_dropped_bytes": handle.stdout_capture.dropped
            if handle.stdout_capture is not None
            else 0,
            "stderr_dropped_bytes": handle.stderr_capture.dropped
            if handle.stderr_capture is not None
            else 0,
            "cap_bytes": self.config.output_max_bytes,
        }
        self.store.save(record)
        with self._lock:
            self._handles.pop(handle.job_id, None)
        log.info(
            "job finished",
            extra={
                "job_id": handle.job_id,
                "state": record["state"],
                "exit_code": exit_code,
                "signal": term_signal,
            },
        )
        if notify:
            self._notify_completion(record, handle)

    def _notify_completion(self, record: dict[str, Any], handle: JobHandle) -> None:
        """Push the finished job's outcome to Poke, from its own thread.

        Notifications are dispatched to the notifier queue so a slow or
        rate-limited API never delays the reaper. The message is built to be
        self-sufficient (outcome + output tail) so the recipient does not need to
        poll ``get_job_status`` at all.
        """
        notifier = self.notifier
        if notifier is None:
            record["notified"] = False
            record["notify_error"] = "Poke notifications are not configured on this server"
            self.store.save(record)
            return

        def _tail(text: str, limit: int = 15) -> str:
            rows = [row for row in (text or "").splitlines() if row.strip()]
            return "\n".join(rows[-limit:])

        try:
            tails = handle.outputs.tail("stdout", self.config.notification_tail_lines, None)
            errs = handle.outputs.tail("stderr", self.config.notification_tail_lines, None)
        except Exception:  # pragma: no cover - defensive
            tails = {"text": ""}
            errs = {"text": ""}

        message = build_summary(
            job_id=record["job_id"],
            command=str((record.get("command") or {}).get("summary") or ""),
            state=str(record["state"]),
            exit_code=record.get("exit_code"),
            signal_name=record.get("signal"),
            duration_seconds=_duration(record),
            stdout=_tail(str(tails.get("text") or "")),
            stderr=_tail(str(errs.get("text") or "")),
        )
        try:
            notifier.notify(message, job_id=record["job_id"])
            record["notified"] = True
            record["notified_wall"] = time.time()
        except Exception as exc:
            record["notified"] = False
            record["notify_error"] = f"{type(exc).__name__}: {exc}"[:200]
            log.warning(
                "could not queue poke notification",
                extra={"job_id": record["job_id"], "detail": str(exc)[:120]},
            )
        self.store.save(record)

    @staticmethod
    def _waitpid(pid: int, *, blocking: bool = False) -> tuple[int, str | None] | None:
        """Reap ``pid``.

        Returns ``(exit_code, signal_name)`` once the child has exited, or ``None``
        while it is still running. ``exit_code`` is ``-signum`` when the child was
        terminated by a signal, matching the shell convention.
        """
        nonblocking = not blocking
        try:
            waited_pid, status = os.waitpid(pid, os.WNOHANG if nonblocking else 0)
        except ChildProcessError:
            # Already reaped (e.g. adopted after a restart): nothing left to report.
            return (-signal.SIGKILL, "SIGKILL")
        except OSError:  # pragma: no cover
            return (-signal.SIGKILL, "SIGKILL")
        if waited_pid == 0:
            return None
        if os.WIFSIGNALED(status):
            return (-os.WTERMSIG(status), signal.Signals(os.WTERMSIG(status)).name)
        return (os.WEXITSTATUS(status), None)  # pragma: no cover

    @staticmethod
    def _signal_group(handle: JobHandle, sig: int) -> None:
        """Signal the whole process group so grandchildren die too."""
        for target in (-handle.pgid, handle.pid):
            try:
                os.kill(target, sig)
            except (ProcessLookupError, PermissionError, OSError):
                continue

    # ------------------------------------------------------------------ queries
    def _record(self, job_id: str) -> dict[str, Any]:
        if not is_valid_job_id(job_id):
            raise NotFoundError(
                f"unknown job_id {job_id!r}",
                detail="Job ids look like 'job_<22 lowercase alphanumerics>'. "
                "Use list_jobs to discover valid ids.",
            )
        with self._lock:
            handle = self._handles.get(job_id)
        if handle is not None:
            record = self.store.load(job_id)
            if record:
                live = record
                live["state"] = RUNNING
                live["alive"] = _pid_alive(handle.pid)
                live["pid"] = handle.pid
                return live
        record = self.store.load(job_id)
        if record is None:
            raise NotFoundError(
                f"unknown or expired job_id {job_id!r}",
                detail="Jobs are retained for a limited period; call list_jobs for current ids.",
            )
        record["alive"] = False
        return record

    def status(
        self, job_id: str, tail_lines: int = 100, tail_bytes: int | None = None
    ) -> dict[str, Any]:
        record = self._record(job_id)
        outputs = self._outputs_for(job_id)
        result = dict(record)
        result.pop("idempotency_key", None)
        result["duration_seconds"] = _duration(record)
        if tail_lines >= 0:
            result["stdout"] = outputs.tail("stdout", tail_lines, tail_bytes)
            result["stderr"] = outputs.tail("stderr", tail_lines, tail_bytes)
        else:
            result["stdout"] = None
            result["stderr"] = None
        return result

    def list_jobs(
        self,
        *,
        state: str | None = None,
        limit: int = 50,
        offset: int = 0,
        order: str = "recent",
    ) -> dict[str, Any]:
        if state is not None and state not in {
            QUEUED,
            RUNNING,
            SUCCEEDED,
            FAILED,
            TERMINATED,
            "expired",
        }:
            raise ValidationError(
                f"unknown state filter {state!r}",
                detail="valid states: queued, running, succeeded, failed, terminated, expired",
            )
        if not 1 <= limit <= 200:
            raise ValidationError("limit must be between 1 and 200")
        if offset < 0:
            raise ValidationError("offset must be >= 0")
        if order not in {"recent", "oldest"}:
            raise ValidationError("order must be 'recent' or 'oldest'")

        with self._lock:
            running = set(self._handles)
        records = self.store.iter_records()
        for record in records:
            record["alive"] = record["job_id"] in running
        if state is not None:
            records = [r for r in records if r.get("state") == state]
        records.sort(key=lambda r: r.get("queued_wall") or 0, reverse=order == "recent")
        total = len(records)
        page = records[offset : offset + limit]
        return {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": offset + limit < total,
            "jobs": [_summary(r) for r in page],
        }

    def kill(self, job_id: str, signal_name: str = "TERM") -> dict[str, Any]:
        sig = validate_signal(signal_name)
        record = self._record(job_id)
        with self._lock:
            handle = self._handles.get(job_id)
        if handle is None:
            return {
                "job_id": job_id,
                "signal_sent": False,
                "reason": "job is not running in this server instance "
                "(it finished, was pruned, or belongs to a previous process)",
                "state": record.get("state"),
            }
        if handle.pgid != handle.pid and not _pid_alive(handle.pid):
            return {
                "job_id": job_id,
                "signal_sent": False,
                "reason": "process already exited",
                "state": record.get("state"),
            }
        self._signal_group(handle, sig)
        handle.kill_signal = signal_name.upper()
        return {
            "job_id": job_id,
            "signal_sent": True,
            "signal": signal_name.upper(),
            "pid": handle.pid,
            "pgid": handle.pgid,
            "note": "process group signalled; poll get_job_status for the final state"
            + ("" if sig in (9, 15) else " (escalation is managed by the job timeout policy)"),
        }

    # --------------------------------------------------------------- lifecycle
    def reconcile(self) -> list[dict[str, Any]]:
        """Reconcile records left ``running`` by a previous server process.

        This never claims a job is alive just because a PID exists: it verifies
        both that the PID is alive and that it is the job we recorded (see
        :meth:`_pid_matches_record`). Anything unverifiable becomes ``expired``
        with output preserved.
        """
        reconciled: list[dict[str, Any]] = []
        with self._lock:
            live_ids = set(self._handles)
        for record in self.store.iter_records():
            job_id = record.get("job_id", "")
            if job_id in live_ids:
                continue
            if record.get("state") not in {QUEUED, RUNNING}:
                continue
            pid = record.get("pid")
            if pid and self._pid_matches_record(pid, record):
                # The child outlived the server and is still ours. Adopt it so it
                # can still be inspected and killed.
                self._adopt(record)
                reconciled.append({**record, "reconciled": "adopted"})
                continue
            record.update(
                {
                    "state": "expired",
                    "ended_wall": record.get("ended_wall") or time.time(),
                    "ended_monotonic": record.get("ended_monotonic") or time.monotonic(),
                    "error": "server restarted while this job was running; the child could not be "
                    "verified as still owned by this service and was not adopted",
                }
            )
            record.update(self._outputs_for(job_id).totals())
            self.store.save(record)
            reconciled.append({**record, "reconciled": "expired"})
            log.warning(
                "stale running job reconciled",
                extra={"job_id": job_id, "state": "expired"},
            )
        return reconciled

    def _pid_matches_record(self, pid: int, record: dict[str, Any]) -> bool:
        """True only if ``pid`` is alive *and* is the wrapper we started for this job.

        The wrapper's command line carries this job's unique ``exit_path``, so a
        recycled PID (or an unrelated process) can never be mistaken for the job.
        """
        if not isinstance(pid, int) or pid <= 1 or not _pid_alive(pid):
            return False
        marker = record.get("exit_path")
        if not marker:
            return False
        import subprocess

        try:
            out = subprocess.run(
                ["ps", "-o", "command=", "-p", str(pid)],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return False
        return str(marker) in out

    def _adopt(self, record: dict[str, Any]) -> None:
        """Rebuild a :class:`JobHandle` for a surviving child of a previous process."""
        job_id = record["job_id"]
        pid = int(record["pid"])
        outputs = self._outputs_for(job_id)
        captures = outputs.attach(truncate=False)
        remaining = float(record.get("started_wall") or time.time()) + float(
            record.get("timeout") or 0
        ) - time.time()
        spec = CommandSpec(
            argv=(record.get("command") or {}).get("argv") or [],
            shell=bool((record.get("command") or {}).get("shell")),
            cwd=Path(record.get("cwd") or Path.cwd()),
            summary=(record.get("command") or {}).get("summary") or "",
        )
        handle = JobHandle(
            job_id=job_id,
            pid=pid,
            pgid=int(record.get("pgid") or pid),
            proc=None,
            spec=spec,
            outputs=outputs,
            stdout_capture=captures[0],
            stderr_capture=captures[1],
            reader_threads=[],
            deadline=time.monotonic() + max(remaining, 0.0),
            kill_signal=None,
        )
        with self._lock:
            self._handles[job_id] = handle
        threading.Thread(
            target=self._supervise_adopted,
            args=(handle, record),
            name=f"bpg-adopt-{job_id}",
            daemon=True,
        ).start()

    def _supervise_adopted(self, handle: JobHandle, record: dict[str, Any]) -> None:
        """Watch an adopted child until it exits, enforce its timeout, then finalise.

        An adopted process is not our child, so ``waitpid`` is unavailable; the exit
        status comes from the file the job's wrapper wrote. If that is missing (the
        wrapper itself was killed) the status is genuinely unknown and is reported as
        such rather than invented.
        """
        timed_out = False
        kill_at = 0.0
        while _pid_alive(handle.pid):
            handle.outputs.cap_all((handle.stdout_capture, handle.stderr_capture))
            now = time.monotonic()
            if not timed_out and now >= handle.deadline:
                timed_out = True
                self._signal_group(handle, signal.SIGTERM)
                kill_at = now + self.config.kill_grace_seconds
            elif timed_out and now >= kill_at:
                self._signal_group(handle, signal.SIGKILL)
                kill_at = now + 3600
            time.sleep(0.5)
        exit_code: int | None = None
        with contextlib.suppress(OSError, ValueError):
            exit_code = int(Path(str(record.get("exit_path"))).read_text().strip())
        signalled = handle.kill_signal
        if signalled:
            exit_code = None  # the wrapper's 128+n is just the signal we sent
        handle.outputs.close_all((handle.stdout_capture, handle.stderr_capture))
        if timed_out:
            state = FAILED
        elif signalled:
            state = TERMINATED
        elif exit_code == 0:
            state = SUCCEEDED
        else:
            state = FAILED
        record.update(
            {
                "state": state,
                "ended_wall": time.time(),
                "ended_monotonic": time.monotonic(),
                "adopted": True,
                "exit_status_unknown": exit_code is None and not signalled,
                "timed_out": timed_out,
                "signal": signalled or record.get("signal"),
                "exit_code": exit_code,
                "note": "job survived a server restart and was re-adopted"
                + ("" if exit_code is not None or signalled else "; its exit code could not be observed"),
                **handle.outputs.totals(),
            }
        )
        if timed_out:
            record["error"] = f"timed out after {record.get('timeout')}s; process group terminated"
        self.store.save(record)
        with self._lock:
            self._handles.pop(handle.job_id, None)
        if record.get("notify_on_completion"):
            self._notify_completion(record, handle)

    def _await_terminal(self, job_id: str, timeout: float) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                handle = self._handles.get(job_id)
            if handle is None:
                return
            time.sleep(0.05)

    def prune(self) -> int:
        return self.store.prune(self.config.max_jobs_retained, self.config.job_retention_seconds)

    def _prune_once(self) -> int:
        """Sweep finished jobs; never raises, so a full disk cannot wedge the manager."""
        try:
            removed = self.prune()
        except Exception as exc:
            log.warning("job prune failed", extra={"detail": f"{type(exc).__name__}: {exc}"[:160]})
            return 0
        if removed:
            log.info("job history pruned", extra={"detail": f"removed={removed}"})
        return removed

    def _prune_loop(self) -> None:
        # Wait first, work after: __init__ already pruned once, and a sweep the moment a
        # test constructs a manager would be surprising.
        while not self._prune_stop.wait(timeout=self._prune_interval):
            if self._stopping:
                return
            self._prune_once()

    def shutdown(self, *, kill_running: bool = False) -> None:
        """Stop supervising. Detached children are left alone by default.

        With ``kill_running=False`` (the default) job processes deliberately keep
        running after the server exits, which is what makes jobs survive a client
        or tunnel disconnect. Their records stay on disk and are reconciled at the
        next start.
        """
        self._stopping = True
        self._prune_stop.set()
        if self._prune_thread is not threading.current_thread():
            self._prune_thread.join(timeout=5.0)
        with self._lock:
            handles = list(self._handles.items())
        for job_id, handle in handles:
            if kill_running and _pid_alive(handle.pid):
                self._signal_group(handle, signal.SIGTERM)
                log.info("job terminated on shutdown", extra={"job_id": job_id})
        log.info(
            "job manager stopped",
            extra={"detail": f"terminated={kill_running} live={len(handles)}"},
        )

    def stats(self) -> dict[str, Any]:
        with self._lock:
            live = len(self._handles)
        records = self.store.iter_records()
        counts: dict[str, int] = {}
        for record in records:
            state = str(record.get("state", "unknown"))
            counts[state] = counts.get(state, 0) + 1
        return {
            "live": live,
            "stored": len(records),
            "by_state": counts,
            "jobs_dir": str(self.config.jobs_dir),
        }


def _summary(record: dict[str, Any]) -> dict[str, Any]:
    command = record.get("command") or {}
    return {
        "job_id": record.get("job_id"),
        "state": record.get("state"),
        "command": command.get("summary"),
        "shell": command.get("shell", False),
        "cwd": record.get("cwd"),
        "pid": record.get("pid"),
        "queued_wall": record.get("queued_wall"),
        "started_wall": record.get("started_wall"),
        "ended_wall": record.get("ended_wall"),
        "duration_seconds": _duration(record),
        "exit_code": record.get("exit_code"),
        "signal": record.get("signal"),
        "label": record.get("label"),
        "alive": record.get("alive"),
    }


def _duration(record: dict[str, Any]) -> float | None:
    start = record.get("started_monotonic")
    end = record.get("ended_monotonic")
    if start is None:
        return None
    return round((end if end is not None else time.monotonic()) - start, 3)


# Identifies this server process across restarts; used to decide whether a recorded
# PID could plausibly still be ours.
INSTANCE_ID = f"{os.getpid()}-{int(time.time())}"
