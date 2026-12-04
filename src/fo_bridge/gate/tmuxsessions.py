"""tmux-backed interactive sessions.

Unlike the in-process PTY backend, the tmux server is its own daemon: a session -- and the
program running in it -- keeps running when the gate restarts, the tunnel drops, or the
gate is redeployed. After a restart the gate re-adopts sessions that tmux still has.

Uses a dedicated socket (``tmux -L bpg``) and ``-f /dev/null`` so the user's own tmux
sessions and config are never touched. The command is passed to tmux as an argv list, so
it is exec'd directly: no shell interpolation. Selected with ``session_backend=tmux``.
"""

from __future__ import annotations

import shutil
import subprocess
import time
from typing import Any

from .command import CommandSpec
from .config import Config
from .errors import ConflictError, ExecutionError, NotFoundError, ValidationError
from .logging_setup import get_logger

log = get_logger(__name__)

import os

DEFAULT_SOCKET = "bpg"
HISTORY_LIMIT = 50_000
_CONTROL_KEYS = {"\n": "Enter", "\r": "Enter", "\t": "Tab", "\x1b": "Escape", "\x7f": "BSpace"}


class TmuxBackend:
    def __init__(self, config: Config) -> None:
        self.config = config
        self.binary = shutil.which("tmux") or "/opt/homebrew/bin/tmux"
        self.socket = os.environ.get("BPG_TMUX_SOCKET", DEFAULT_SOCKET)

    # ---------------------------------------------------------------- plumbing
    def _run(self, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        try:
            result = subprocess.run(
                [self.binary, "-L", self.socket, "-f", "/dev/null", *args],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ExecutionError("tmux is not usable", detail=str(exc)) from exc
        if check and result.returncode != 0:
            raise NotFoundError(
                "tmux session not found or command failed",
                detail=(result.stderr or result.stdout).strip()[:200],
            )
        return result

    def live_names(self) -> dict[str, int]:
        """{session name: last activity epoch} for every session tmux currently has."""
        out = self._run("list-sessions", "-F", "#{session_name} #{session_activity}", check=False)
        names: dict[str, int] = {}
        for line in out.stdout.splitlines():
            name, _, activity = line.partition(" ")
            names[name] = int(activity) if activity.isdigit() else 0
        return names

    def pane_info(self, sid: str) -> tuple[int, bool]:
        out = self._run("display-message", "-p", "-t", sid, "#{pane_pid}|#{pane_dead}")
        pid, _, dead = out.stdout.strip("\n").partition("|")
        return (int(pid) if pid.isdigit() else 0), dead.strip() == "1"

    # --------------------------------------------------------------- operations
    def create(
        self, sid: str, spec: CommandSpec, cols: int, rows: int, term: str
    ) -> dict[str, Any]:
        if len(self.live_names()) >= self.config.max_sessions:
            raise ConflictError(
                f"at capacity: {self.config.max_sessions} live sessions",
                detail="Close a session with close_session, or raise max_sessions.",
            )
        args = [
            "start-server", ";",
            "set-option", "-g", "history-limit", str(HISTORY_LIMIT), ";",
            "set-option", "-g", "remain-on-exit", "on", ";",
            "new-session", "-d", "-s", sid, "-x", str(cols), "-y", str(rows),
            "-c", str(spec.cwd),
        ]  # fmt: skip
        for key, value in {**spec.env, "TERM": term}.items():
            if os.environ.get(key) != value and key != "TERM":
                args += ["-e", f"{key}={value}"]
        args += ["--", *spec.argv]
        result = self._run(*args, check=False)
        if result.returncode != 0:
            raise ExecutionError(
                f"could not start {spec.argv[0]!r} in tmux",
                detail=(result.stderr or result.stdout).strip()[:200],
            )
        pid, _ = self.pane_info(sid)
        return {"pid": pid}

    def write(self, sid: str, data: str, newline: bool) -> int:
        """Send text as literal keystrokes; control characters go as real keys (Ctrl-C etc.)."""
        if newline and not data.endswith("\n"):
            data += "\n"
        buffered: list[str] = []

        def flush() -> None:
            if buffered:
                self._run("send-keys", "-t", sid, "-l", "--", "".join(buffered))
                buffered.clear()

        for char in data:
            key = _CONTROL_KEYS.get(char)
            if key is None and "\x01" <= char <= "\x1a":
                key = f"C-{chr(ord(char) + 96)}"
            if key is None:
                buffered.append(char)
            else:
                flush()
                self._run("send-keys", "-t", sid, key)
        flush()
        return len(data.encode("utf-8"))

    def read(self, sid: str, limit: int) -> dict[str, Any]:
        out = self._run("capture-pane", "-p", "-J", "-t", sid, "-S", "-5000")
        text = out.stdout.rstrip()
        clipped = text[-limit:]
        _, dead = self.pane_info(sid)
        return {
            "output": clipped,
            "bytes": len(clipped.encode("utf-8")),
            "buffer_bytes": len(text.encode("utf-8")),
            "truncated": len(clipped) < len(text),
            "alive": not dead,
            "mode": "snapshot",
        }

    def resize(self, sid: str, cols: int, rows: int) -> None:
        if not 1 <= cols <= 500 or not 1 <= rows <= 500:
            raise ValidationError("cols/rows must be between 1 and 500")
        self._run("resize-window", "-t", sid, "-x", str(cols), "-y", str(rows))

    def kill(self, sid: str) -> None:
        self._run("kill-session", "-t", sid, check=False)

    @staticmethod
    def idle_expired(activity_epoch: int, timeout: int) -> bool:
        return timeout > 0 and activity_epoch > 0 and (time.time() - activity_epoch) > timeout
