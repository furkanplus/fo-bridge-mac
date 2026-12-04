"""Resumable coding sessions for OpenCode and Claude Code.

Poke used to start every coding step as a fresh one-shot (``run_opencode``), so the agent
forgot everything between prompts. A *coding session* is a named conversation instead:
every ``prompt`` resumes the same OpenCode / Claude Code session, so context carries over.

Why resume-per-prompt rather than keeping a TUI open in a PTY:

* The conversation lives in the agent's own on-disk store, so it survives a gate restart,
  a tunnel drop, a reboot -- anything. A PTY dies with the gate.
* Each prompt is an ordinary durable job: it returns a ``job_id`` at once, keeps running
  if the gate restarts (see ``jobs.py``), and pushes its reply to Poke when finished.
* No screen scraping of a terminal UI.

One prompt at a time per session (the agents do not support concurrent writers to one
conversation); a second prompt while one runs is refused with the running job's id.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
import uuid
from pathlib import Path
from typing import Any

from .command import CommandSpec
from .config import Config
from .errors import ConflictError, NotFoundError, ValidationError
from .jobs import JobManager
from .opencode import discover_opencode
from .paths import resolve_within
from .storage import atomic_write_json, ensure_private_dir

AGENTS = ("opencode", "claude")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$")
_CLAUDE_CANDIDATES = ("/opt/homebrew/bin/claude", "/usr/local/bin/claude")
_RUNNING = {"queued", "running"}
MAX_PROMPT_CHARS = 200_000
DEFAULT_TIMEOUT = 3600


def _claude_binary() -> str:
    found = shutil.which("claude")
    if found:
        return found
    for candidate in _CLAUDE_CANDIDATES:
        if os.access(candidate, os.X_OK):
            return candidate
    raise NotFoundError("could not find the 'claude' executable", detail="Install Claude Code.")


class CodingSessions:
    def __init__(self, config: Config, jobs: JobManager) -> None:
        self.config = config
        self.jobs = jobs
        self.dir = ensure_private_dir(config.state_dir / "coding_sessions")

    # ------------------------------------------------------------------ store
    def _path(self, name: str) -> Path:
        if not isinstance(name, str) or not _NAME_RE.match(name):
            raise ValidationError(
                "session name must be 1-48 chars of letters, digits, '_', '.', '-'"
            )
        return self.dir / f"{name}.json"

    def _load(self, name: str) -> dict[str, Any] | None:
        import json

        try:
            return json.loads(self._path(name).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _save(self, rec: dict[str, Any]) -> None:
        atomic_write_json(self._path(rec["name"]), rec)

    # --------------------------------------------------------------- opencode
    def _opencode_session_id(self, rec: dict[str, Any]) -> str | None:
        """Find the OpenCode session this name created (matched by its unique title)."""
        try:
            out = subprocess.run(
                [str(discover_opencode(self.config)), "session", "list"],
                cwd=rec["cwd"],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        title = f"bpg:{rec['name']}"
        for line in out.splitlines():
            parts = line.split()
            if parts and parts[0].startswith("ses_") and title in line:
                return parts[0]
        return None

    # ------------------------------------------------------------------ prompt
    def prompt(
        self,
        name: str,
        prompt: str,
        *,
        agent: str | None = None,
        cwd: str | None = None,
        model: str | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValidationError("prompt must be a non-empty string")
        if len(prompt) > MAX_PROMPT_CHARS:
            raise ValidationError(f"prompt is too large (max {MAX_PROMPT_CHARS} chars)")
        if model is not None and (not isinstance(model, str) or model.startswith("-")):
            raise ValidationError("model must be a string that does not start with '-'")

        rec = self._load(name)
        if rec is None:
            agent = agent or "opencode"
            if agent not in AGENTS:
                raise ValidationError(f"agent must be one of {AGENTS}")
            workdir = (
                resolve_within(cwd, self.config.allowed_roots, must_exist=True)
                if cwd
                else Path.cwd()
            )
            rec = {
                "name": name,
                "agent": agent,
                "cwd": str(workdir),
                "session_id": str(uuid.uuid4()) if agent == "claude" else None,
                "started": False,
                "turns": 0,
                "created_wall": time.time(),
                "last_job_id": None,
            }
        elif agent and agent != rec["agent"]:
            raise ValidationError(f"session {name!r} is a {rec['agent']} session, not {agent}")

        last = rec.get("last_job_id")
        if last:
            state = self.jobs.status(last, tail_lines=0).get("state")
            if state in _RUNNING:
                raise ConflictError(
                    f"session {name!r} is still working on job {last}",
                    detail="Wait for its completion push or poll get_job_status, then prompt again.",
                )
            if state == "succeeded":
                rec["started"] = True

        if rec["agent"] == "claude":
            argv = [
                _claude_binary(),
                "-p",
                "--permission-mode",
                os.environ.get("BPG_CLAUDE_PERMISSION_MODE", "bypassPermissions"),
                "--resume" if rec["started"] else "--session-id",
                rec["session_id"],
            ]
        else:
            if rec["session_id"] is None and rec["turns"] > 0:
                rec["session_id"] = self._opencode_session_id(rec)
            argv = [str(discover_opencode(self.config)), "run", "--auto"]
            argv += (
                ["--session", rec["session_id"]]
                if rec["session_id"]
                else ["--title", f"bpg:{name}"]
            )
        if model or self.config.model:
            argv += ["--model", model or self.config.model]
        argv.append(prompt if not prompt.startswith("-") else f"Task: {prompt}")

        seconds = min(int(timeout or DEFAULT_TIMEOUT), self.config.max_timeout)
        spec = CommandSpec(
            argv=argv,
            shell=False,
            cwd=Path(rec["cwd"]),
            env={k: v for k, v in os.environ.items() if k != "BPG_HTTP_BEARER_TOKEN"},
            summary=f"{rec['agent']} session {name!r} turn {rec['turns'] + 1} "
            f"(prompt {len(prompt)} chars)",
        )
        job = self.jobs.submit(
            spec,
            timeout=seconds,
            label=f"code:{name}",
            metadata={"coding_session": name, "agent": rec["agent"]},
            notify_on_completion=True,
        )
        rec["last_job_id"] = job["job_id"]
        rec["turns"] += 1
        rec["last_prompt_wall"] = time.time()
        self._save(rec)
        return {
            "session": name,
            "agent": rec["agent"],
            "turn": rec["turns"],
            "resumed": rec["turns"] > 1,
            "job_id": job["job_id"],
            "cwd": rec["cwd"],
            "timeout": seconds,
            "polling": "The reply is pushed to Poke when the turn finishes; "
            "get_job_status(job_id) also works. The session keeps its context between prompts.",
        }

    # --------------------------------------------------------------- list/end
    def list(self) -> dict[str, Any]:
        sessions = []
        for path in sorted(self.dir.glob("*.json")):
            rec = self._load(path.stem)
            if not rec:
                continue
            state = None
            if rec.get("last_job_id"):
                try:
                    state = self.jobs.status(rec["last_job_id"], tail_lines=0).get("state")
                except NotFoundError:
                    state = "expired"
            sessions.append(
                {
                    **{k: rec.get(k) for k in ("name", "agent", "cwd", "turns", "last_job_id")},
                    "last_job_state": state,
                    "busy": state in _RUNNING,
                }
            )
        return {"sessions": sessions, "count": len(sessions)}

    def end(self, name: str) -> dict[str, Any]:
        path = self._path(name)
        if not path.exists():
            raise NotFoundError(f"no coding session named {name!r}")
        path.unlink()
        return {"ended": name, "note": "The agent's own conversation history is left in place."}
