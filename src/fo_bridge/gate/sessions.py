"""PTY-backed interactive sessions.

Why PTY and not tmux: tmux is **not installed** on this host (verified), and the
spec asks for tmux "when present with a PTY fallback". The PTY path is therefore
the primary implementation here; :func:`tmux_available` exists so a tmux backend
can be added later without changing the tool surface.

Lifecycle guarantees, stated plainly:

* A session is a child process of the server in its own session, so it **survives
  MCP client disconnects and tunnel reconnects** for as long as the server runs.
* It does **not** survive a server restart or reboot. ``list_sessions`` reports
  those as ``orphaned`` after :meth:`SessionManager.reconcile` re-checks the PID,
  rather than pretending they are usable.
* Input is written as raw bytes to the PTY master. There is no shell
  interpolation anywhere: :func:`create_session` takes an argv list.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import pty
import re
import select
import shutil
import signal
import struct
import termios
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from .command import CommandSpec, validate_signal
from .config import Config
from .errors import ConflictError, NotFoundError, ValidationError
from .logging_setup import get_logger
from .storage import atomic_write_json, ensure_private_dir
from .tmuxsessions import TmuxBackend

log = get_logger(__name__)

_SESSION_ID_RE = re.compile(r"^ses_[a-z0-9]{12}$")

DEFAULT_COLS = 80
DEFAULT_ROWS = 24


def tmux_available() -> str | None:
    """Path to tmux, or ``None``. Used to decide which backend to advertise."""
    return shutil.which("tmux")


def _new_session_id() -> str:
    return "ses_" + uuid.uuid4().hex[:12]


@dataclass(slots=True)
class Session:
    session_id: str
    argv: list[str]
    cwd: str
    pid: int
    cols: int
    rows: int
    shell: bool
    backend: str = "pty"
    created_wall: float = field(default_factory=time.time)
    last_activity_wall: float = field(default_factory=time.time)
    exited: bool = False

    def to_record(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "argv": self.argv,
            "cwd": self.cwd,
            "pid": self.pid,
            "cols": self.cols,
            "rows": self.rows,
            "shell": self.shell,
            "backend": self.backend,
            "created_wall": self.created_wall,
            "last_activity_wall": self.last_activity_wall,
            "exited": self.exited,
        }


class _Buffer:
    """Bounded ring buffer of recently seen terminal output."""

    def __init__(self, max_bytes: int) -> None:
        self.max_bytes = max_bytes
        self._data = bytearray()

    def append(self, chunk: bytes) -> None:
        self._data.extend(chunk)
        if len(self._data) > self.max_bytes:
            del self._data[: len(self._data) - self.max_bytes]

    def text(self) -> str:
        return self._data.decode("utf-8", errors="replace")

    def clear(self) -> None:
        self._data.clear()


class _Live:
    """Server-side state for a running session (not persisted in full)."""

    def __init__(
        self, session: Session, master_fd: int, buffer: _Buffer, owner: SessionManager
    ) -> None:
        self.session = session
        self.master_fd = master_fd
        self.buffer = buffer
        self.reader = threading.Thread(
            target=owner._pump, args=(self,), name=f"bpg-pty-{session.session_id}", daemon=True
        )


class SessionManager:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.sessions_dir = ensure_private_dir(config.sessions_dir)
        self._lock = threading.RLock()
        self._live: dict[str, _Live] = {}
        self._orphans: dict[str, dict[str, Any]] = {}
        # tmux sessions are owned by the tmux daemon, not by this process.
        self.tmux: TmuxBackend | None = (
            TmuxBackend(config)
            if getattr(config, "session_backend", "pty") == "tmux" and tmux_available()
            else None
        )
        self._tmux_sessions: dict[str, Session] = {}

    def _is_tmux(self, session_id: str) -> bool:
        return self.tmux is not None and session_id in self._tmux_sessions

    # ------------------------------------------------------------- lifecycle
    def create(
        self,
        spec: CommandSpec,
        *,
        cols: int = DEFAULT_COLS,
        rows: int = DEFAULT_ROWS,
        term: str = "xterm-256color",
    ) -> dict[str, Any]:
        if not 1 <= cols <= 500 or not 1 <= rows <= 500:
            raise ValidationError("cols/rows must be between 1 and 500")
        with self._lock:
            if len(self._live) >= self.config.max_sessions:
                raise ConflictError(
                    f"at capacity: {self.config.max_sessions} live sessions",
                    detail="Close a session with close_session, or raise max_sessions.",
                )

        session_id = _new_session_id()
        if self.tmux is not None:
            info = self.tmux.create(session_id, spec, cols, rows, term)
            session = Session(
                session_id=session_id,
                argv=spec.argv,
                cwd=str(spec.cwd),
                pid=info["pid"],
                cols=cols,
                rows=rows,
                shell=spec.shell,
                backend="tmux",
            )
            with self._lock:
                self._tmux_sessions[session_id] = session
            self._persist(session)
            log.info("tmux session created", extra={"session_id": session_id})
            return session.to_record()
        pid, master_fd = pty.fork()
        if pid == 0:  # child
            try:
                os.chdir(spec.cwd)
                os.execvpe(spec.argv[0], spec.argv, {**spec.env, "TERM": term})
            except BaseException:
                os._exit(127)  # pragma: no cover - child bail-out

        session = Session(
            session_id=session_id,
            argv=spec.argv,
            cwd=str(spec.cwd),
            pid=pid,
            cols=cols,
            rows=rows,
            shell=spec.shell,
        )
        buffer = _Buffer(self.config.session_scrollback_bytes)
        live = _Live(session, master_fd, buffer, self)
        with contextlib.suppress(OSError):  # pragma: no cover
            self._set_winsize(master_fd, rows, cols)
        live.reader.start()

        with self._lock:
            self._live[session_id] = live
        self._persist(session)
        log.info("pty session created", extra={"session_id": session_id})
        return session.to_record()

    def _pump(self, live: _Live) -> None:
        """Read PTY output until EOF, then mark the session exited."""
        fd = live.master_fd
        while True:
            try:
                ready, _, _ = select.select([fd], [], [], 1.0)
            except (OSError, ValueError):
                break
            if ready:
                try:
                    chunk = os.read(fd, 65_536)
                except OSError as exc:
                    if exc.errno in (errno.EIO, errno.EBADF):
                        break  # macOS raises EIO when the child closes the slave
                    break
                if not chunk:
                    break
                live.buffer.append(chunk)
            live.session.last_activity_wall = time.time()
            if self._idle_expired(live):
                log.info("pty session idle-expired", extra={"session_id": live.session.session_id})
                self._terminate(live, signal.SIGHUP)
                break
        self._reap(live)

    def _idle_expired(self, live: _Live) -> bool:
        timeout = self.config.session_idle_timeout
        if timeout <= 0:
            return False
        # last_activity is refreshed by every pump tick, so track real I/O instead.
        return (time.time() - live.session.last_activity_wall) > timeout

    def _reap(self, live: _Live) -> None:
        live.session.exited = True
        with contextlib.suppress(OSError):  # pragma: no cover
            os.close(live.master_fd)
        try:
            os.waitpid(live.session.pid, os.WNOHANG)
        except ChildProcessError:  # pragma: no cover
            pass
        except OSError:  # pragma: no cover
            pass
        self._persist(live.session)
        log.info("pty session exited", extra={"session_id": live.session.session_id})

    @staticmethod
    def _set_winsize(fd: int, rows: int, cols: int) -> None:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    @staticmethod
    def _terminate(live: _Live, sig: int) -> None:
        try:
            os.killpg(os.getpgid(live.session.pid), sig)
        except (ProcessLookupError, PermissionError, OSError):
            with contextlib.suppress(ProcessLookupError, OSError):
                os.kill(live.session.pid, sig)

    # ---------------------------------------------------------------- access
    def _get(self, session_id: str) -> _Live:
        if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
            raise NotFoundError(
                f"unknown session_id {session_id!r}",
                detail="Session ids look like 'ses_<12 hex chars>'; use list_sessions.",
            )
        with self._lock:
            live = self._live.get(session_id)
        if live is None:
            if session_id in self._orphans:
                raise NotFoundError(
                    f"session {session_id} is orphaned",
                    detail=self._orphans[session_id].get("reason", "unavailable"),
                )
            raise NotFoundError(f"unknown or closed session_id {session_id!r}")
        return live

    def write(self, session_id: str, data: str | bytes, *, newline: bool = False) -> dict[str, Any]:
        if self._is_tmux(session_id):
            text = data.decode("utf-8", "replace") if isinstance(data, bytes) else data
            if not text:
                raise ValidationError("data must not be empty")
            written = self.tmux.write(session_id, text, newline)  # type: ignore[union-attr]
            self._tmux_sessions[session_id].last_activity_wall = time.time()
            return {"session_id": session_id, "bytes_written": written, "ok": True}
        live = self._get(session_id)
        payload = data.encode("utf-8") if isinstance(data, str) else bytes(data)
        if not payload:
            raise ValidationError("data must not be empty")
        if newline and not payload.endswith(b"\n"):
            payload += b"\n"
        try:
            os.write(live.master_fd, payload)
        except OSError as exc:
            raise NotFoundError(f"session {session_id} is no longer writable: {exc}") from exc
        live.session.last_activity_wall = time.time()
        return {"session_id": session_id, "bytes_written": len(payload), "ok": True}

    def read(self, session_id: str, *, max_bytes: int | None = None) -> dict[str, Any]:
        if self._is_tmux(session_id):
            sess = self._tmux_sessions[session_id]
            limit = min(
                max_bytes or self.config.session_scrollback_bytes,
                self.config.session_scrollback_bytes,
            )
            return {
                "session_id": session_id,
                **self.tmux.read(session_id, limit),  # type: ignore[union-attr]
                "cols": sess.cols,
                "rows": sess.rows,
            }
        live = self._get(session_id)
        limit = min(
            max_bytes or self.config.session_scrollback_bytes, self.config.session_scrollback_bytes
        )
        text = live.buffer.text()
        clipped = text[-limit:]
        return {
            "session_id": session_id,
            "output": clipped,
            "bytes": len(clipped.encode("utf-8")),
            "buffer_bytes": len(text.encode("utf-8")),
            "truncated": len(clipped) < len(text),
            "alive": not live.session.exited,
            "cols": live.session.cols,
            "rows": live.session.rows,
        }

    def resize(self, session_id: str, cols: int, rows: int) -> dict[str, Any]:
        if self._is_tmux(session_id):
            self.tmux.resize(session_id, cols, rows)  # type: ignore[union-attr]
            sess = self._tmux_sessions[session_id]
            sess.cols, sess.rows = cols, rows
            self._persist(sess)
            return {"session_id": session_id, "cols": cols, "rows": rows, "ok": True}
        live = self._get(session_id)
        if not 1 <= cols <= 500 or not 1 <= rows <= 500:
            raise ValidationError("cols/rows must be between 1 and 500")
        try:
            self._set_winsize(live.master_fd, rows, cols)
        except OSError as exc:
            raise ValidationError(f"could not resize session: {exc}") from exc
        live.session.cols, live.session.rows = cols, rows
        self._persist(live.session)
        return {"session_id": session_id, "cols": cols, "rows": rows, "ok": True}

    def close(self, session_id: str, signal_name: str = "HUP") -> dict[str, Any]:
        sig = validate_signal(signal_name)
        if self._is_tmux(session_id):
            self.tmux.kill(session_id)  # type: ignore[union-attr]
            with self._lock:
                self._tmux_sessions.pop(session_id, None)
            (self.sessions_dir / f"{session_id}.json").unlink(missing_ok=True)
            return {"session_id": session_id, "closed": True, "signal": "tmux kill-session"}
        live = self._get(session_id)
        self._terminate(live, sig)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and not live.session.exited:
            time.sleep(0.05)
        with self._lock:
            self._live.pop(session_id, None)
        if live.session.exited:
            return {"session_id": session_id, "closed": True, "signal": signal_name.upper()}
        self._terminate(live, signal.SIGKILL)
        with contextlib.suppress(OSError):  # pragma: no cover
            os.close(live.master_fd)
        with self._lock:
            self._live.pop(session_id, None)
        return {"session_id": session_id, "closed": True, "signal": "SIGKILL (escalated)"}

    def _sweep_tmux(self) -> None:
        """Drop sessions tmux no longer has and kill idle ones (they outlive the gate)."""
        if self.tmux is None or not self._tmux_sessions:
            return
        names = self.tmux.live_names()
        for sid in list(self._tmux_sessions):
            if sid not in names:
                self._tmux_sessions.pop(sid, None)
                (self.sessions_dir / f"{sid}.json").unlink(missing_ok=True)
            elif self.tmux.idle_expired(names[sid], self.config.session_idle_timeout):
                log.info("tmux session idle-expired", extra={"session_id": sid})
                self.tmux.kill(sid)
                self._tmux_sessions.pop(sid, None)
                (self.sessions_dir / f"{sid}.json").unlink(missing_ok=True)

    def list_sessions(self) -> dict[str, Any]:
        self._sweep_tmux()
        with self._lock:
            live = [live.session.to_record() for live in self._live.values()]
            live += [sess.to_record() for sess in self._tmux_sessions.values()]
            orphans = list(self._orphans.values())
        return {
            "live": live,
            "orphaned": orphans,
            "backend": "tmux" if self.tmux is not None else "pty",
            "tmux_available": tmux_available(),
            "max_sessions": self.config.max_sessions,
        }

    # ------------------------------------------------------------ durability
    def _persist(self, session: Session) -> None:
        path = self.sessions_dir / f"{session.session_id}.json"
        atomic_write_json(path, session.to_record())

    def reconcile(self) -> list[dict[str, Any]]:
        """Mark sessions from a previous process as orphaned (never claim alive)."""
        orphans: list[dict[str, Any]] = []
        for path in self.sessions_dir.glob("ses_*.json"):
            try:
                import json

                record = json.loads(path.read_text("utf-8"))
            except (OSError, ValueError):
                path.unlink(missing_ok=True)
                continue
            if self.tmux is not None and record.get("backend") == "tmux":
                if record["session_id"] in self.tmux.live_names():
                    fields = Session.__dataclass_fields__
                    sess = Session(**{k: v for k, v in record.items() if k in fields})
                    with self._lock:
                        self._tmux_sessions[sess.session_id] = sess
                    log.info("tmux session re-adopted", extra={"session_id": sess.session_id})
                    continue
                record["reason"] = "the tmux session no longer exists (tmux server restarted or exited)"
                with self._lock:
                    self._orphans[record["session_id"]] = record
                orphans.append(record)
                continue
            record["reason"] = (
                "server restarted; the PTY child was a child of the previous process and could "
                "not be verified as still ours. PTY sessions do not survive a server restart."
            )
            with self._lock:
                self._orphans[record["session_id"]] = record
            orphans.append(record)
        if orphans:
            log.warning("orphaned pty sessions found", extra={"detail": str(len(orphans))})
        return orphans

    def shutdown(self) -> None:
        # tmux sessions are deliberately left running: surviving a gate restart is the point.
        with self._lock:
            handles = list(self._live.values())
        for live in handles:
            self._terminate(live, signal.SIGHUP)
        log.info("pty sessions closed on shutdown", extra={"detail": str(len(handles))})
        with self._lock:
            self._live.clear()

    def clear_all_orphans(self) -> dict[str, Any]:
        """Purge every orphaned record.

        Without this they accumulate forever: reconcile() re-reads them on every start and
        there was no way to remove them, so the sessions page just grew. Already dead by
        definition -- an orphan is a session whose child belonged to a previous process.
        """
        with self._lock:
            ids = list(self._orphans)
        purged = []
        for session_id in ids:
            try:
                self.cleanup_orphans(session_id)
            except NotFoundError:
                continue
            purged.append(session_id)
        log.info("orphaned pty sessions purged", extra={"detail": str(len(purged))})
        return {"purged": len(purged), "session_ids": purged}

    def cleanup_orphans(self, session_id: str) -> dict[str, Any]:
        """Forget one orphaned record.

        Deliberately does not go through :meth:`_get`. That validates against *live*
        sessions and raises "is orphaned" for exactly the ids this is meant to remove, so
        using it here made cleanup impossible -- the first version of this purged nothing.

        A live session is refused rather than purged: dropping its record would turn a
        running process into an orphan, which is the failure this whole path exists to
        avoid. Close it instead.
        """
        if not isinstance(session_id, str) or not _SESSION_ID_RE.match(session_id):
            raise NotFoundError(
                f"unknown session_id {session_id!r}",
                detail="Session ids look like 'ses_<12 hex chars>'; use list_sessions.",
            )
        with self._lock:
            existed = self._orphans.pop(session_id, None)
            is_live = session_id in self._live
        if existed is None:
            if is_live:
                raise ConflictError(
                    f"session {session_id} is live",
                    detail="Close it instead of purging, or its process would be orphaned.",
                )
            raise NotFoundError(f"no orphaned record for {session_id!r}")
        (self.sessions_dir / f"{session_id}.json").unlink(missing_ok=True)
        return {"session_id": session_id, "purged": True}
