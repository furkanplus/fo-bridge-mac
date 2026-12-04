"""MCP server: tool surface, transports, and CLI.

Transport choice:

* **stdio is the default.** The client launches this server as a subprocess; all
  logging goes to stderr and stdout carries only MCP frames.
* **Streamable HTTP** is opt-in via ``--http`` and requires a bearer token. It
  binds to 127.0.0.1 by default. This is the *current* standard transport; the
  legacy HTTP+SSE route is deliberately not implemented (see README), because
  implementing a deprecated route "just in case" would be a larger attack surface
  with no verified client requirement.

Request handling: every tool returns promptly. Long work is always submitted as a
job and polled; no tool holds an open HTTP request while work runs.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import time
import functools
import hmac
import json
import os
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import AnyHttpUrl

from . import __version__
from .command import (
    ALLOWED_SIGNALS,
    CommandSpec,
    _sanitize_env,
    build_command,
    validate_timeout,
)
from .coding import CodingSessions
from .config import Config, load_config
from .errors import GateError, ValidationError
from .fdwatch import snapshot as fd_snapshot
from .files import list_directory, read_file, search_files, stat_path, write_file
from .gui import CuaDriver, GuiSettings
from .health import STARTED_WALL, health, startup_summary
from .jobs import JobManager
from .logging_setup import configure_logging, get_logger
from .management import ManagementServer, ManagementSettings
from .nudge import NudgeLoop
from .opencode import build_opencode_command, opencode_version
from .permissions import (
    BackgroundRequest,
    PermissionProbe,
    check_status,
    fda_candidates,
    grants_report,
    gui_session_available,
    helper_grants,
    request_our_permissions,
    request_permission,
    request_permissions,
    reveal,
    revoke_permission,
)
from .poke import PokeClient, PokeNotifier, PokeSettings
from .sessions import SessionManager
from .toolgate import ToolGate

log = get_logger(__name__)

LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]

_LOG_LEVELS: dict[str, LogLevel] = {
    "DEBUG": "DEBUG",
    "INFO": "INFO",
    "WARNING": "WARNING",
    "ERROR": "ERROR",
    "CRITICAL": "CRITICAL",
}

INSTRUCTIONS = """\
fo-bridge: a durable macOS command gateway.

Working rules that matter:
* Long work returns a job_id immediately. Poll with get_job_status; do not expect
  the tool call to block until the work is done. This is deliberate: it keeps
  tunnel/proxy connections from timing out or returning 502 on long jobs.
* Prefer passing an argv list over a string command. String commands are run
  without a shell unless you explicitly pass shell=true.
* Nothing is ever suppressed or silently skipped. If a call is refused, the error
  explains exactly which policy or limit stopped it.
* If you lose the response for a submission, retry with the same idempotency_key
  to avoid launching the work twice, or call list_jobs to find what is running.
"""


class Gate:
    """Holds shared runtime state for the tool functions."""

    def __init__(
        self,
        config: Config,
        poke_settings: PokeSettings | None = None,
        gui_settings: GuiSettings | None = None,
    ) -> None:
        self.config = config
        self.gui_settings = (
            gui_settings
            if gui_settings is not None
            else GuiSettings.from_env(None, config.state_dir)
        )
        self.gui = CuaDriver(config, self.gui_settings)
        self.management_settings = ManagementSettings.from_env(dict(os.environ), config.state_dir)
        self.management = ManagementServer(config, self, self.management_settings)
        self.poke_settings = poke_settings if poke_settings is not None else PokeSettings.from_env()
        # The notifier is always constructed (its worker thread is cheap) so that
        # the server can report honestly whether Poke notifications are available.
        self.poke_client = PokeClient(self.poke_settings)
        self.notifier = PokeNotifier(self.poke_client)

        # Periodic Poke wake-ups: off unless enabled, and persisted so an enabled
        # loop resumes after a restart rather than dying with the process.
        self.nudge = NudgeLoop(self.poke_client, state_path=config.state_dir / "nudge.json")

        # Permission probing: off by default, and durable so a reboot keeps it off
        # rather than silently starting to read protected paths.
        self.permissions = PermissionProbe(state_path=config.state_dir / "permissions.json")
        # Slow permission actions (raising a macOS dialog, cua-driver's grant flow) run
        # here instead of inside a request handler, so the console never hangs waiting
        # on a human click.
        self.permission_task = BackgroundRequest()
        self.nudge.load()
        if self.nudge.state.running:
            # An enabled loop is resumed at every start, including after a reboot.
            # Never do this silently: if the credential is missing or the start
            # fails, the operator must be told the wake-ups have stopped.
            if not self.poke_client.configured:
                self.nudge.note_resume_failure(
                    "enabled in nudge.json but no Poke credential was found; "
                    "run `poke login` or set BPG_POKE_API_KEY"
                )
                log.warning(
                    "nudge loop was enabled but could not resume",
                    extra={"detail": "no Poke notification credential available"},
                )
            else:
                try:
                    self.nudge.start(self.nudge.state.interval_seconds, self.nudge.state.message)
                    log.info(
                        "nudge loop resumed from saved state",
                        extra={"detail": f"every {self.nudge.state.interval_seconds:g}s"},
                    )
                except Exception as exc:
                    self.nudge.note_resume_failure(f"{type(exc).__name__}: {exc}")
                    log.warning(
                        "nudge loop was enabled but could not resume",
                        extra={"detail": str(exc)[:200]},
                    )

        # Runtime on/off switch for individual tools, persisted in the state dir.
        self.tools = ToolGate(
            config.state_dir / "disabled-tools.json",
            audit_path=config.state_dir / "tool-toggle-audit.jsonl",
        )
        self.jobs = JobManager(config, notifier=self.notifier)
        self.sessions = SessionManager(config)
        self.coding = CodingSessions(config, self.jobs)

    def shutdown(self, *, kill_running: bool = False) -> None:
        """Tear down runtime state. Detached jobs are left alone by default."""
        self.management.stop()
        self.nudge.shutdown()
        self.sessions.shutdown()
        self.jobs.shutdown(kill_running=kill_running)
        self.notifier.shutdown()


def build_overview(gate: Gate) -> dict[str, Any]:
    """Everything Poke needs to resume after a reconnect, in one bounded payload."""
    import json as _json

    def _read(name: str) -> dict[str, Any]:
        try:
            return _json.loads((gate.config.state_dir / name).read_text("utf-8"))
        except (OSError, ValueError):
            return {}

    now = time.time()
    tunnel, dog = _read("tunnel.json"), _read("watchdog.json")
    listed = gate.jobs.list_jobs(limit=40, order="recent")["jobs"]

    def _brief(job: dict[str, Any]) -> dict[str, Any]:
        started = job.get("started_wall")
        ended = job.get("ended_wall")
        return {
            "job_id": job.get("job_id"),
            "state": job.get("state"),
            "label": job.get("label"),
            "what": str(job.get("command") or "")[:100],
            "exit_code": job.get("exit_code"),
            "running_for_s": round(now - started) if started and not ended else None,
            "finished_ago_s": round(now - ended) if ended else None,
        }

    running = [_brief(j) for j in listed if j.get("state") in ("queued", "running")]
    finished = [_brief(j) for j in listed if j.get("state") not in ("queued", "running")][:8]
    terminals = gate.sessions.list_sessions()
    return {
        "link": {
            "tunnel_connected": tunnel.get("connected"),
            "tunnel_connected_at": tunnel.get("connectedAt"),
            "watchdog_last_check": dog.get("checked"),
            "watchdog_down_since": dog.get("down_since"),
            "watchdog_restarts": dog.get("restarts"),
        },
        "uptime_seconds": round(now - STARTED_WALL),
        "running_jobs": running,
        "recent_finished_jobs": finished,
        "coding_sessions": gate.coding.list()["sessions"],
        "terminals": {
            "backend": terminals["backend"],
            "live": [
                {"session_id": t["session_id"], "cmd": " ".join(t["argv"])[:60]}
                for t in terminals["live"]
            ],
            "orphaned": len(terminals["orphaned"]),
        },
    }


def _ok(payload: dict[str, Any]) -> dict[str, Any]:
    return payload


def tool_enabled(tool_gate: ToolGate) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Refuse a tool that has been switched off in the management console.

    The check runs on every call, so toggles take effect without a restart. The
    tool stays in tools/list (so the client knows it exists) and the refusal names
    where it was disabled — never a silent no-op.
    """

    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        name = fn.__name__

        tool_gate.register(name)

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            tool_gate.check(name)
            return fn(*args, **kwargs)

        wrapper.__bpg_tool_name__ = name  # type: ignore[attr-defined]
        return wrapper

    return decorator


def gate_errors(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Turn anticipated failures into a clean tool error carrying remediation.

    Without this, an expected refusal (unknown job id, path outside the roots,
    shell disabled) reaches the SDK as an unexpected exception, which the client
    sees as a generic crash. ``ToolError`` is the SDK's supported way to report a
    tool failure with a message the caller can act on, and it is logged without a
    traceback.
    """

    @functools.wraps(fn)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return fn(*args, **kwargs)
        except GateError as exc:
            message = exc.message
            if exc.detail:
                message = f"{message} — {exc.detail}"
            raise ToolError(message) from None

    return wrapper


def build_server(
    config: Config,
    gate: Gate,
    token_verifier: TokenVerifier | None = None,
    auth: AuthSettings | None = None,
) -> MCPServer:
    """Create the MCPServer with all tools registered.

    ``token_verifier`` is only used by the HTTP transport; stdio inherits trust
    from the launching client and needs no verifier.
    """
    server: MCPServer = MCPServer(
        name="fo-bridge",
        title="fo-bridge",
        version=__version__,
        instructions=INSTRUCTIONS,
        log_level=_LOG_LEVELS[config.log_level.upper()],
        token_verifier=token_verifier,
        auth=auth,
    )

    jobs = gate.jobs
    sessions = gate.sessions
    cfg = config
    notifier = gate.notifier
    poke_client = gate.poke_client
    gui = gate.gui

    # ------------------------------------------------------------- diagnostics
    @server.tool(
        description="Liveness/readiness snapshot: state dirs, disk, job counts, "
        "whether remote exposure is enabled. Use to diagnose before "
        "blaming a job."
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def health_check() -> dict[str, Any]:
        report = health(cfg, jobs, sessions, gui)
        # Measured, not assumed: this is the only durable record of descriptor pressure,
        # and an EMFILE incident was invisible in the logs until this was added.
        report["file_descriptors"] = fd_snapshot()
        fds = report["file_descriptors"]
        if fds["at_risk"]:
            log.warning(
                "file descriptors near exhaustion",
                extra={"detail": f"open={fds['open']} soft={fds['soft_limit']}"},
            )
        return report

    @server.tool(
        description=(
            "File descriptor accounting: how many the gateway holds now, the soft limit "
            "launchd granted it, and whether it is near exhaustion.\n\n"
            "Use this to tell a leak apart from a low limit. `open` is measured; "
            "`soft_limit` is inherited from launchd and is a grant, not a kernel ceiling. "
            "If open is close to soft_limit the fix is one line in the plist, not a bug hunt."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def fd_status() -> dict[str, Any]:
        return _ok(fd_snapshot())

    @server.tool(
        description="Effective configuration with secrets redacted, plus the "
        "discovered opencode binary. Useful for troubleshooting without "
        "exposing credentials."
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def server_info() -> dict[str, Any]:
        info: dict[str, Any] = {
            "version": __version__,
            "config": cfg.public_summary(),
            "cwd": str(Path.cwd()),
        }
        with contextlib.suppress(GateError):
            info["opencode"] = opencode_version(cfg)
        return info

    # -------------------------------------------------------------------- exec
    @server.tool(
        description=(
            "Run a command as a durable background job and return a job_id immediately.\n\n"
            "Pass `argv` (a list of strings) for the safe form — it is executed directly with no "
            "shell involved. Pass `command` (a string) only for user-facing convenience; it is "
            "shlex-split and run without a shell unless you explicitly set shell=true.\n\n"
            "Long work: leave background=true, then poll get_job_status. Foreground mode "
            "(background=false) blocks for a bounded time and suits short tasks only.\n\n"
            "Output is captured to bounded files, so a chatty command will not exhaust memory or "
            "disk; get_job_status reports how much was truncated. Nothing is ever suppressed: if a "
            "policy or limit refuses the call, the error says which one and how to change it."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def exec_command(
        command: str | None = None,
        argv: list[str] | None = None,
        background: bool = True,
        timeout: int | None = None,
        cwd: str | None = None,
        shell: bool = False,
        env: dict[str, str] | None = None,
        label: str | None = None,
        idempotency_key: str | None = None,
        tail_lines: int = 50,
        notify_on_completion: bool = True,
    ) -> dict[str, Any]:
        seconds = validate_timeout(timeout if timeout is not None else cfg.default_timeout, cfg)
        spec = build_command(cfg, argv=argv, command=command, shell=shell, cwd=cwd, env=env)
        record = jobs.submit(
            spec,
            timeout=seconds,
            idempotency_key=idempotency_key,
            label=label,
            wait_for_exit=not background,
            wait_timeout=min(float(seconds), 120.0),
            notify_on_completion=notify_on_completion,
        )
        return _ok(
            {
                "job_id": record["job_id"],
                "pid": record.get("pid"),
                "state": record.get("state"),
                "shell": spec.shell,
                "command": record["command"]["summary"],
                "cwd": record["cwd"],
                "timeout": seconds,
                "queued_wall": record.get("queued_wall"),
                "started_wall": record.get("started_wall"),
                "deduplicated": record.get("deduplicated", False),
                "notify_on_completion": bool(notify_on_completion),
                "polling": (
                    "The result will be pushed to you (Fo) as a new message on completion; get_job_status still "
                    "works if you want it sooner."
                    if notify_on_completion
                    else "Call get_job_status(job_id=...) until state is terminal."
                ),
            }
        )

    @server.tool(
        description=(
            "Inspect one job: state (queued/running/succeeded/failed/terminated/expired), pid, "
            "timestamps, duration, exit code, terminating signal, and bounded output tails.\n\n"
            "Pass tail_lines=-1 to skip output, or 0 for metadata only. Unknown "
            "or pruned ids return an explicit error; list_jobs shows what currently exists."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def get_job_status(job_id: str, tail_lines: int = 100, tail_bytes: int | None = None) -> dict:
        if not isinstance(tail_lines, int) or tail_lines < -1:
            raise ValidationError("tail_lines must be >= -1")
        return _ok(jobs.status(job_id, tail_lines=tail_lines, tail_bytes=tail_bytes))

    @server.tool(
        description=(
            "List recent jobs with state, command summary, pid, timestamps and exit status. Has "
            "filtering by state and offset/limit pagination. Use this to recover context after a "
            "disconnect or a dropped response."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def list_jobs(
        state: str | None = None,
        limit: int = 50,
        offset: int = 0,
        order: str = "recent",
    ) -> dict[str, Any]:
        return _ok(jobs.list_jobs(state=state, limit=limit, offset=offset, order=order))

    @server.tool(
        description=(
            "Signal a running job's whole process group.\n\n"
            f"Allowed signals: {', '.join(sorted(ALLOWED_SIGNALS))}. Defaults to TERM. Children "
            "spawned by the job are signalled too, since each job leads its own process group. "
            "Jobs are only signalled if they belong to this server instance."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def kill_job(job_id: str, signal: str = "TERM") -> dict[str, Any]:
        return _ok(jobs.kill(job_id, signal))

    # ----------------------------------------------------------------- opencode
    @server.tool(
        description=(
            "One-shot OpenCode run with NO memory between calls -- prefer code_session_prompt, "
            "which keeps context across prompts.\n\n"
            "The prompt is passed as a single argv element — it is never interpolated into a shell "
            "command, so quotes, semicolons, backticks and newlines are inert. cwd and file_path "
            "are "
            "validated against the server's allowed roots.\n\n"
            "Runs as a background job by default (returns job_id); poll get_job_status for the "
            "result. Foreground mode blocks for a bounded time and suits short prompts only."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def run_opencode(
        prompt: str,
        model: str | None = None,
        cwd: str | None = None,
        file_path: str | None = None,
        background: bool = True,
        timeout: int | None = None,
        agent: str | None = None,
        opencode_session_id: str | None = None,
        idempotency_key: str | None = None,
        notify_on_completion: bool = True,
    ) -> dict[str, Any]:
        seconds = validate_timeout(timeout if timeout is not None else cfg.default_timeout, cfg)
        spec = build_opencode_command(
            cfg,
            prompt=prompt,
            model=model,
            cwd=cwd,
            file_path=file_path,
            agent=agent,
            session_id=opencode_session_id,
        )
        record = jobs.submit(
            spec,
            timeout=seconds,
            idempotency_key=idempotency_key,
            label="opencode",
            metadata={"model": model, "cwd": str(spec.cwd), "has_file_context": bool(file_path)},
            wait_for_exit=not background,
            wait_timeout=min(float(seconds), 300.0),
            notify_on_completion=notify_on_completion,
        )
        return _ok(
            {
                "job_id": record["job_id"],
                "pid": record.get("pid"),
                "state": record.get("state"),
                "model": model or cfg.model,
                "cwd": record["cwd"],
                "command": record["summary"],
                "timeout": seconds,
                "deduplicated": record.get("deduplicated", False),
                "notify_on_completion": bool(notify_on_completion),
                "polling": (
                    "The reply will be pushed to you (Fo) as a new message on completion; get_job_status still "
                    "works if you want it sooner."
                    if notify_on_completion
                    else "Call get_job_status(job_id=...) for the reply."
                ),
            }
        )

    # ----------------------------------------------------------------- overview
    @server.tool(
        description=(
            "START HERE after a reconnect or whenever you lost track: ONE call that returns "
            "link health (tunnel, watchdog), running jobs, recently finished jobs, busy coding "
            "sessions and open terminals, so you can resume without calling several tools."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def overview() -> dict[str, Any]:
        return _ok(build_overview(gate))

    # ------------------------------------------------------------ coding sessions
    @server.tool(
        description=(
            "PREFERRED way to run OpenCode or Claude Code: send the next prompt into a NAMED, "
            "persistent coding session. Every prompt to the same `name` resumes the same agent "
            "conversation, so it remembers earlier prompts, files read and decisions made -- "
            "do not restate context, and do not invent a new name per step. The session is "
            "created on first use (give `agent`='opencode' or 'claude' and `cwd`).\n\n"
            "Returns a job_id immediately; the agent's reply is pushed to you when the turn "
            "finishes. It survives gate restarts and tunnel drops. One prompt at a time per "
            "session: if it is still working you get an error naming the running job."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def code_session_prompt(
        name: str,
        prompt: str,
        agent: str | None = None,
        cwd: str | None = None,
        model: str | None = None,
        timeout: int | None = None,
    ) -> dict[str, Any]:
        return _ok(
            gate.coding.prompt(name, prompt, agent=agent, cwd=cwd, model=model, timeout=timeout)
        )

    @server.tool(
        description=(
            "List coding sessions: agent, working directory, number of turns, and whether one "
            "is busy. Use this after a reconnect to find the session you were working in."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def code_session_list() -> dict[str, Any]:
        return _ok(gate.coding.list())

    @server.tool(
        description=(
            "Forget a coding session name so the next prompt with that name starts a fresh "
            "conversation. The agent's own history is not deleted."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def code_session_end(name: str) -> dict[str, Any]:
        return _ok(gate.coding.end(name))

    # -------------------------------------------------------------------- files
    @server.tool(
        description=(
            "Read a UTF-8 text file, bounded in size. offset/max_bytes page through large files. "
            "Paths are resolved (including all symlinks) and must be inside the server's allowed "
            "roots."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def read_text_file(
        path: str, offset: int = 0, max_bytes: int | None = None, encoding: str = "utf-8"
    ) -> dict[str, Any]:
        return _ok(read_file(cfg, path, max_bytes=max_bytes, offset=offset, encoding=encoding))

    @server.tool(
        description=(
            "Write or append to a text file atomically (temp file + rename, so a crash "
            "cannot leave a half-written file). Paths must resolve inside the allowed roots; "
            "writes never follow a symlink at the final path component."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def write_text_file(
        path: str, content: str, append: bool = False, create_parents: bool = True
    ) -> dict[str, Any]:
        return _ok(write_file(cfg, path, content, append=append, create_parents=create_parents))

    @server.tool(
        description=(
            "Search file contents under the allowed roots. Returns path/line/text matches with a "
            "result cap. Non-UTF-8 files are skipped and counted rather than failing the search."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def search_file_contents(
        pattern: str,
        root: str | None = None,
        glob: str | None = None,
        max_results: int | None = None,
        case_sensitive: bool = False,
        regex: bool = False,
    ) -> dict[str, Any]:
        return _ok(
            search_files(
                cfg,
                pattern,
                root=root,
                glob=glob,
                max_results=max_results,
                case_sensitive=case_sensitive,
                regex=regex,
            )
        )

    @server.tool(
        description="List a directory inside the allowed roots, optionally recursively, "
        "with pagination."
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def list_directory_contents(
        path: str,
        recursive: bool = False,
        include_hidden: bool = False,
        limit: int = 500,
        offset: int = 0,
    ) -> dict[str, Any]:
        return _ok(
            list_directory(
                cfg,
                path,
                recursive=recursive,
                include_hidden=include_hidden,
                limit=limit,
                offset=offset,
            )
        )

    @server.tool(
        description="Stat a path inside the allowed roots, reporting whether it is a "
        "symlink and where it resolves to."
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def stat_path_info(path: str) -> dict[str, Any]:
        return _ok(stat_path(cfg, path))

    # --------------------------------------------------- macos permissions
    @server.tool(
        description=(
            "START HERE for any permission question. Read-only status of this server's own "
            "grants: Accessibility, Screen Recording, and Full Disk Access.\n\n"
            "Full Disk Access is read authoritatively from the TCC access table (reading it "
            "requires the grant, so a successful read is its own proof), with a read-probe "
            "fallback only when the table is unreadable; each answer names its source. "
            "macOS has no grant API, so this only reports -- it never prompts.\n\n"
            "Need per-binary detail (gateway vs tunnel vs CuaDriver)? Use "
            "macos_binary_permissions. Need the helper-app onboarding state? Use "
            "macos_permission_setup_status."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def macos_permissions() -> dict[str, Any]:
        status = check_status(gate.gui.settings.binary).to_dict()
        status["fda_candidates"] = [
            {"label": label, "path": str(path) if path else None}
            for label, path in fda_candidates()
        ]
        status["gui_control_enabled"] = gate.gui.settings.enabled
        return _ok(status)

    @server.tool(
        description=(
            "The ONLY tool that raises a real macOS permission dialog. Use this (not the "
            "similarly-named macos_request_permissions) when you need the user to approve "
            "accessibility or screen_recording.\n\n"
            "Run the macOS permission onboarding: raise a real macOS prompt for one "
            "permission and wait for the user to approve it.\n\n"
            "This is the supported way to get a TCC prompt at all. macOS only prompts for a "
            "signed app bundle with the matching usage-description key, running in a GUI "
            "session -- so this builds and ad-hoc signs a tiny helper app, `open`s it so "
            "LaunchServices gives it a GUI session, and macOS puts up its own dialog. The "
            "user clicks Allow or Not Now; the outcome is read back from TCC.\n\n"
            "Kinds: accessibility, screen_recording, full_disk_access. Full Disk Access has "
            "no prompt API on macOS, so that one is refused and the pane opened instead.\n\n"
            "Pass wait=false to return immediately and leave the dialog up, then poll "
            "macos_permission_setup_status -- a long block here is a long-held MCP request, "
            "and blocking is what made the console page sit on 'loading' for the whole wait."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def macos_request_permission(
        kind: str = "accessibility", timeout: float = 150.0, wait: bool = True
    ) -> dict:
        """wait=true blocks until the user answers (up to `timeout` seconds).

        wait=false returns immediately and leaves the dialog up; poll
        macos_permission_setup_status for the outcome. Prefer wait=false for anything
        interactive, since a long block here is a long-held MCP request.
        """
        if not wait:
            started = gate.permission_task.start(
                "permission", kind, lambda: request_permission(kind, timeout=timeout)
            )
            return _ok(
                {
                    "started": started,
                    "kind": kind,
                    "detail": (
                        "A request is already running; use macos_permission_setup_status."
                        if not started
                        else "Prompt raised in the background. Poll macos_permission_setup_status."
                    ),
                }
            )
        return _ok(request_permission(kind, timeout=timeout))

    @server.tool(
        description=(
            "Undo a helper-app grant (tccutil reset), so it shows as not granted "
            "and macOS prompts again next time. Use this to toggle a permission back off "
            "after testing, or to re-run onboarding from a clean state.\n\n"
            "tccutil only ever removes a decision, never adds one, so this cannot be used to "
            "grant anything. Kinds: accessibility, screen_recording, full_disk_access."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def macos_revoke_permission(kind: str = "accessibility") -> dict[str, Any]:
        return _ok(revoke_permission(kind))

    @server.tool(
        description=(
            "Read this BEFORE requesting anything: onboarding status for the helper app -- "
            "its build/signature state and whether each permission is granted, denied or "
            "missing. Also reports whether a GUI session exists for a prompt to appear in, "
            "and any request currently in flight.\n\n"
            "'missing' means nobody has asked yet, which is the normal starting state; "
            "'denied' means macOS refused. Call this before requesting so the UI can show "
            "what is already in place."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def macos_permission_setup_status() -> dict[str, Any]:
        return _ok(
            {
                **helper_grants(),
                "gui_session": gui_session_available(),
                "in_flight": gate.permission_task.status(),
            }
        )

    @server.tool(
        description=(
            "Use this when the problem is the gateway's OWN grants, the tunnel's, or "
            "CuaDriver's -- NOT the helper bundle's (that is macos_request_permission). "
            "Reports per-binary, per-permission status for the gateway interpreter, the "
            "tunnel's node, and CuaDriver.app; then runs cua-driver's grant flow (real "
            "dialogs, because CuaDriver.app has a bundle identity), reveals the binary in "
            "Finder, and opens the governing System Settings pane.\n\n"
            "It cannot grant anything, and says so. macOS has no grant API and no CLI, and "
            "the access table is SIP-protected. The AX prompt API is deliberately never "
            "called here: it segfaults outside a GUI session."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def macos_request_our_permissions(
        run_driver_grant: bool = True, open_panes: bool = True
    ) -> dict[str, Any]:
        return _ok(
            request_our_permissions(run_driver_grant=run_driver_grant, open_panes=open_panes)
        )

    @server.tool(
        description=(
            "The per-binary table behind the summary. Use when macos_permissions shows a "
            "denial and you need WHICH binary is missing it: the gateway interpreter, the "
            "tunnel's node, or CuaDriver.app -- each a separate TCC identity.\n\n"
            "Each permission is granted, denied, or missing -- read authoritatively from the "
            "TCC access table, so 'missing' (never asked) stays distinguishable from 'denied' "
            "(asked and refused), which need different fixes."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def macos_binary_permissions() -> dict[str, Any]:
        return _ok(grants_report())

    @server.tool(
        description=(
            "Use when FILE access fails and you need to know exactly which paths are "
            "blocked. Attempts every protected location on this Mac and reports which ones "
            "are blocked.\n\n"
            "Turns 'something is blocked' into a specific list of denied paths plus the "
            "System Settings pane governing each. Pass open_panes=true to also open those "
            "panes (at most two) so the user can approve. Works whether or not the "
            "dashboard probe switch is on.\n\n"
            "macOS raises no approval dialog for a background process, so a denial is "
            "silent -- this probe is what makes it visible."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def macos_probe_permissions(open_panes: bool = True) -> dict[str, Any]:
        probe = gate.permissions
        return _ok(probe.run_and_open() if open_panes else probe.run())

    @server.tool(
        description=(
            "Use this for FULL DISK ACCESS (it has no dialog, so macos_request_permission "
            "cannot raise one) or when the user prefers to approve manually in System "
            "Settings. Opens a privacy pane; grants nothing.\n\n"
            "This opens the real pane and lists which binary to add, because "
            "macOS deliberately requires a human to approve TCC permissions. Kinds: "
            "full_disk_access, accessibility, screen_recording, files_and_folders, automation, "
            "or 'all'.\n\n"
            "For Accessibility and Screen Recording there is a shorter path: `cua-driver "
            "permissions grant` opens dialogs attributed to the CuaDriver app itself."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def macos_request_permissions(
        kind: str = "all", reveal_in_finder: bool = True
    ) -> dict[str, Any]:
        result = request_permissions(kind)
        if reveal_in_finder:
            # Put the primary candidate in front of the user so the "+" button has an
            # obvious target instead of a path they have to go hunting for.
            for _, path in fda_candidates():
                if path is not None and path.exists():
                    result["revealed_in_finder"] = reveal(path)
                    break
        return _ok(result)

    # ------------------------------------------------------------ poke nudges
    def notifier_nudge_start(gate: Gate, minutes: float, message: str) -> dict[str, Any]:
        seconds = float(minutes) * 60.0
        return gate.nudge.start(seconds, message)

    @server.tool(
        description=(
            "Start (or reconfigure) a periodic nudge that makes Poke wake itself up.\n\n"
            "Poke sometimes finishes a tool call and drifts off with work still open. This sends "
            "it a short prompt on an interval so it keeps going. The loop is durable: it survives "
            "restarts, and you can stop it at any time with poke_nudge_stop.\n\n"
            "Every nudge is a message to Poke and counts against its quota, so the interval has a "
            "60-second floor. Off by default."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def poke_nudge_start(interval_minutes: float = 5.0, message: str = "") -> dict[str, Any]:
        return _ok(notifier_nudge_start(gate, interval_minutes, message))

    @server.tool(description="Stop the periodic Poke nudge loop started by poke_nudge_start.")
    @gate_errors
    @tool_enabled(gate.tools)
    def poke_nudge_stop() -> dict[str, Any]:
        return _ok(gate.nudge.stop())

    @server.tool(
        description="Current state of the Poke nudge loop: running, interval, how many "
        "nudges were sent, and the last error."
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def poke_nudge_status() -> dict[str, Any]:
        return _ok(gate.nudge.status())

    # ------------------------------------------------------------- gui control
    @server.tool(
        description=(
            "GUI control status: whether it is enabled, which cua-driver binary was found, the "
            "macOS Accessibility/Screen Recording grants, and the audit log path.\n\n"
            "Also the GUI discovery tool: tools=true lists every cua-driver tool with its policy "
            "tier; describe='<tool>' returns that tool's JSON schema so a gui_call can be "
            "formed correctly.\n\n"
            "Disabled by default and deliberately has no way to be enabled from here — that would "
            "let a remote agent grant itself the capability."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def gui_status(tools: bool = False, describe: str | None = None) -> dict[str, Any]:
        if describe:
            gui.check_policy(describe)
            return _ok(
                {"tool": describe, "tier": gui.classify(describe), "schema": gui.describe(describe)}
            )
        if tools:
            gui.check_policy("list_apps")  # confirms the feature is on first
            return _ok(gui.list_tools())
        info: dict[str, Any] = {
            "settings": gui.settings.public_summary(),
            "driver": gui.available(),
        }
        if gui.settings.enabled:
            try:
                # Read-only: asks the driver about its own TCC permissions.
                info["permissions"] = gui.call("check_permissions", timeout=20)["result"]
            except GateError as exc:
                info["permissions_error"] = exc.message
        return _ok(info)

    @server.tool(
        description=(
            "List the cua-driver tools available on this Mac, each annotated with its policy tier: "
            "'allowed', 'privileged' (needs BPG_GUI_EXTRA_TOOLS), 'never' (installs software or "
            "mutates config), or 'unlisted'."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def gui_list_tools() -> dict[str, Any]:
        gui.check_policy("list_apps")  # confirms the feature is on before spending a subprocess
        return _ok(gui.list_tools())

    @server.tool(
        description="Return the JSON schema for one cua-driver tool, so calls can be "
        "formed correctly."
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def gui_describe_tool(tool: str) -> dict[str, Any]:
        gui.check_policy(tool)
        return _ok({"tool": tool, "tier": gui.classify(tool), "schema": gui.describe(tool)})

    @server.tool(
        description=(
            "Act on the Mac's GUI through cua-driver — see gui_status(tools=true) for what exists and "
            "gui_status(describe='<tool>') for exact arguments.\n\n"
            "Policy: an allowlist decides what may be called; anything else is refused and says "
            "how to opt in. Clipboard access, killing processes and screen recording are "
            "privileged and off unless explicitly enabled. Screenshot tools are forced to "
            "write a file into the server's state dir, so you get a path rather than "
            "megabytes of base64.\n\n"
            "Every call is written to an audit log with argument values redacted by default.\n\n"
            "Use background=true for anything slow (browser navigation, app launches) and poll "
            "get_job_status; a foreground call is bounded by a timeout."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def gui_call(
        tool: str,
        arguments: dict[str, Any] | None = None,
        background: bool = False,
        timeout: int | None = None,
        idempotency_key: str | None = None,
        label: str | None = None,
    ) -> dict[str, Any]:
        seconds = validate_timeout(timeout if timeout is not None else cfg.default_timeout, cfg)
        gui.check_policy(tool)
        args = dict(arguments or {})
        argv = [str(gui.binary()), "call", tool, json.dumps(args, default=str)]
        spec = CommandSpec(
            argv=argv,
            shell=False,
            cwd=cfg.state_dir,
            # CommandSpec.env defaults to {}, which Popen treats as an EMPTY environment:
            # cua-driver then has no HOME and looks for its daemon socket in the wrong place.
            env=_sanitize_env(None, None),
            summary=f"cua-driver call {tool}",
        )
        job_timeout = int(min(float(seconds), gui.settings.timeout))
        record = jobs.submit(
            spec,
            timeout=job_timeout,
            idempotency_key=idempotency_key,
            label=label or f"gui:{tool}",
            metadata={"gui_tool": tool},
            wait_for_exit=not background,
            wait_timeout=min(float(seconds), 120.0),
        )
        return _ok(
            {
                "tool": tool,
                "tier": gui.classify(tool),
                "job_id": record["job_id"],
                "pid": record.get("pid"),
                "state": record.get("state"),
                "timeout": job_timeout,
                "audit_log": str(gui.settings.audit_path) if gui.settings.audit_path else None,
                "polling": (
                    "Call get_job_status for the driver's JSON result."
                    if background
                    else "Result available via get_job_status."
                ),
            }
        )

    @server.tool(
        description="The most recent GUI audit entries (tool, outcome, duration). "
        "Argument values are redacted unless the server was started with "
        "BPG_GUI_AUDIT_ARGS=1."
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def gui_audit(limit: int = 20) -> dict[str, Any]:
        if not 1 <= limit <= 200:
            raise ValidationError("limit must be between 1 and 200")
        return _ok({"entries": gui.audit.tail(limit), "path": str(gui.settings.audit_path or "")})

    # ------------------------------------------------------------ notifications
    @server.tool(
        description=(
            "Send a message from this Mac to Poke — the outbound direction, since every other "
            "tool is called *by* Poke.\n\n"
            "Use it for anything the Mac should say unprompted: a script finished, disk is "
            "filling, a reminder. Notifications are queued and sent off the request path, "
            "so this returns immediately and a slow or rate-limited Poke API cannot "
            "block the call.\n\n"
            "Requires a credential: BPG_POKE_API_KEY, POKE_API_KEY, or a prior `poke login`."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def notify_poke(message: str, wait: bool = False) -> dict[str, Any]:
        result = poke_client.send_message(message)
        if wait:
            notifier.flush(timeout=10.0)
        return _ok({"sent": True, "chars": result["chars"], "delivered": bool(wait)})

    @server.tool(
        description=(
            "Poke notification status: whether a credential was found (never what it is), how "
            "many messages were sent, dropped, or failed, and the rate limits in force."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def poke_status() -> dict[str, Any]:
        return _ok(
            {"settings": gate.poke_settings.public_summary(), "notifier": notifier.snapshot()}
        )

    # ----------------------------------------------------------------- sessions
    @server.tool(
        description=(
            "Create a persistent PTY-backed interactive session (no shell interpolation: pass an "
            "argv list). The session outlives MCP client disconnects and tunnel reconnects, "
            "and can "
            "be written to, read from, resized and closed later by id.\n\n"
            "Platform limits: PTY sessions do NOT survive a server restart or reboot — they are "
            "reported as orphaned so you know.\n\n"
            "Note: this build is PTY-only. tmux is not used even if it is installed -- there "
            "is no tmux backend -- so a session always dies with the gateway."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def create_session(
        argv: list[str],
        cwd: str | None = None,
        shell: bool = False,
        cols: int = 80,
        rows: int = 24,
    ) -> dict[str, Any]:
        spec = build_command(cfg, argv=argv, cwd=cwd, shell=shell)
        return _ok(sessions.create(spec, cols=cols, rows=rows))

    @server.tool(
        description="Write text (or bytes) to a live session's PTY. newline=true appends "
        "a line feed."
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def write_session(session_id: str, data: str, newline: bool = False) -> dict[str, Any]:
        return _ok(sessions.write(session_id, data, newline=newline))

    @server.tool(description="Read the recent output of a live session (bounded scrollback).")
    @gate_errors
    @tool_enabled(gate.tools)
    def read_session(session_id: str, max_bytes: int | None = None) -> dict[str, Any]:
        return _ok(sessions.read(session_id, max_bytes=max_bytes))

    @server.tool(description="Resize a live session's terminal window.")
    @gate_errors
    @tool_enabled(gate.tools)
    def resize_session(session_id: str, cols: int, rows: int) -> dict[str, Any]:
        return _ok(sessions.resize(session_id, cols, rows))

    @server.tool(description="Signal a session's process group and close it.")
    @gate_errors
    @tool_enabled(gate.tools)
    def close_session(session_id: str, signal: str = "HUP") -> dict[str, Any]:
        return _ok(sessions.close(session_id, signal))

    @server.tool(
        description=(
            "Purge orphaned session records -- sessions whose child belonged to a previous "
            "gateway process.\n\n"
            "These are already dead; only their records are left behind, and without this "
            "they accumulate forever because reconcile() re-reads them on every start. "
            "Nothing is killed: an orphan has no process to kill. Pass a session_id to purge "
            "one, or omit it to purge them all."
        )
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def purge_orphaned_sessions(session_id: str | None = None) -> dict[str, Any]:
        if session_id:
            return _ok(sessions.cleanup_orphans(session_id))
        return _ok(sessions.clear_all_orphans())

    @server.tool(description="List live and orphaned sessions with backend info.")
    @gate_errors
    @tool_enabled(gate.tools)
    def list_sessions() -> dict[str, Any]:
        return _ok(sessions.list_sessions())

    # A small escape hatch for ad-hoc diagnostics that does not require a shell tool.
    @server.tool(
        description="Exit code / signal name lookup for kill_job, plus the exact list "
        "of accepted signals."
    )
    @gate_errors
    @tool_enabled(gate.tools)
    def allowed_signals() -> dict[str, Any]:
        return {
            "signals": sorted(ALLOWED_SIGNALS),
            "numeric": dict(sorted(ALLOWED_SIGNALS.items())),
        }

    # A disabled tool is removed from tools/list entirely (not just refused), so it costs
    # Poke no context. Re-enabling one in the console takes effect after a restart.
    for hidden in gate.tools.disabled_tools():
        with contextlib.suppress(Exception):
            server.remove_tool(hidden)

    return server


# ------------------------------------------------------------------ transports
# Poke's public tunnel URL is https://tunnel.poke.com/<connection-id>/mcp, and the
# relay forwards the request path verbatim. So Poke calls POST /<uuid>/mcp, not
# POST /mcp. The old npm poke-gate normalised that away (TUNNEL_MCP_PATH_RE); this
# server did not, and every inbound tool call 404'd.
_TUNNEL_PATH_RE = re.compile(r"^/[^/]{1,128}/mcp/?$")


def _strip_tunnel_prefix(scope: dict[str, Any]) -> None:
    """Rewrite ``/<id>/mcp`` to ``/mcp`` in place, for HTTP scopes only.

    Deliberately liberal about the id segment (any single path segment, not just a
    UUID) because it is Poke's own routing prefix, and deliberately narrow in that
    only ``/mcp`` behind exactly one segment is rewritten, so nothing else on the
    port changes meaning.
    """
    if scope.get("type") != "http":
        return
    path = scope.get("path")
    if not isinstance(path, str) or not path.startswith("/"):
        return
    if path == "/mcp":
        return
    if _TUNNEL_PATH_RE.match(path):
        scope["path"] = "/mcp"
        log.info("normalised tunnel request path", extra={"detail": f"{path} -> /mcp"})


class _TunnelPathMiddleware:
    """ASGI middleware that normalises Poke's tunnel request path."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        _strip_tunnel_prefix(scope)
        await self.app(scope, receive, send)


class StaticTokenVerifier:
    """Bearer-token verifier for the optional HTTP transport.

    Compares with :func:`hmac.compare_digest` to avoid a timing oracle, and never
    logs or returns the token itself.
    """

    def __init__(self, token: str, resource: str) -> None:
        self._token = token.encode("utf-8")
        self._resource = resource

    async def verify_token(self, token: str) -> AccessToken | None:
        candidate = token.encode("utf-8")
        if not hmac.compare_digest(candidate, self._token):
            return None
        return AccessToken(
            token="<redacted>",
            client_id="better-poke-gate",
            scopes=["tools"],
            resource=self._resource,
        )


async def _run_http(config: Config, gate: Gate) -> None:
    """Run the Streamable HTTP transport, bound locally unless told otherwise."""
    from mcp.server.transport_security import TransportSecuritySettings

    verifier: TokenVerifier | None = None
    auth_settings: AuthSettings | None = None
    if config.http_bearer_token:
        resource = f"http://{config.http_host}:{config.http_port}/mcp"
        verifier = StaticTokenVerifier(config.http_bearer_token, resource)
        # The SDK requires AuthSettings whenever a token verifier is installed.
        # issuer_url must be a URL, but this server is a resource server and does
        # not itself issue tokens; it only validates the one it was given.
        auth_settings = AuthSettings(
            issuer_url=AnyHttpUrl(f"http://{config.http_host}:{config.http_port}/"),
            resource_server_url=AnyHttpUrl(resource),
            required_scopes=None,
            validate_token_resource=False,
        )
    else:
        # Only reachable with http_allow_unauthenticated_loopback, which load_config
        # restricts to loopback binds.
        log.warning("http transport has no bearer check; it is reachable by any local process")
    server = build_server(config, gate, token_verifier=verifier, auth=auth_settings)

    host = config.http_host
    if host not in ("127.0.0.1", "localhost", "::1"):
        log.warning(
            "http transport bound to a non-loopback address; ensure a firewall and an "
            "authenticated gateway protect it"
        )

    # Allow every spelling a legitimate client may put in the Host header. Poke's
    # relay forwards `Host: localhost:<port>` (because `poke tunnel` is pointed at
    # http://localhost:PORT/mcp), so omitting "localhost" here silently rejected
    # every Poke request with 421 before it reached a tool — and the tool sync
    # then reported 0 tools.
    host_names = {host, "localhost", "127.0.0.1"}
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=sorted(host_names | {f"{name}:{config.http_port}" for name in host_names}),
        allowed_origins=sorted(
            {
                f"{scheme}://{name}:{config.http_port}"
                for scheme in ("http", "https")
                for name in host_names
            }
        ),
    )
    log.info(
        "http transport starting",
        extra={
            "detail": f"{host}:{config.http_port}/mcp auth="
            f"{'bearer' if config.http_bearer_token else 'none(loopback)'}"
        },
    )
    # Wrap the ASGI app so /<connection-id>/mcp is served as /mcp.
    app = _TunnelPathMiddleware(
        server.streamable_http_app(
            host=host,
            streamable_http_path="/mcp",
            transport_security=security,
            session_idle_timeout=1800.0,
        )
    )

    import uvicorn

    log.info("http transport listening", extra={"detail": f"{host}:{config.http_port}/mcp"})
    uvicorn_config = uvicorn.Config(
        app,
        host=host,
        port=config.http_port,
        log_level=config.log_level.lower(),
        access_log=False,
        # The lifespan must run: the SDK starts its session manager there, and
        # disabling it fails every request with "Task group is not initialized".
    )
    await uvicorn.Server(uvicorn_config).serve()


def _run_stdio(config: Config, gate: Gate) -> None:
    server = build_server(config, gate)
    server.run(transport="stdio")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="better-poke-gate",
        description="Durable macOS MCP gateway. stdio by default; HTTP is opt-in.",
    )
    parser.add_argument("--config", type=Path, help="Path to a JSON config file.")
    parser.add_argument("--state-dir", type=Path, help="Override the job/session state directory.")
    parser.add_argument(
        "--allowed-root",
        action="append",
        dest="allowed_roots",
        metavar="DIR",
        help="Filesystem root exposed to file tools. Repeatable. Defaults to the cwd.",
    )
    parser.add_argument(
        "--allow-any-path",
        action="store_true",
        help=(
            "Let the file tools reach every path on this Mac. Overrides --allowed-root. "
            "Symlink and traversal safety still apply; the only thing that changes is "
            "which directories count as allowed."
        ),
    )
    parser.add_argument(
        "--http",
        action="store_true",
        help="Enable the Streamable HTTP transport (requires a bearer token).",
    )
    parser.add_argument("--http-host", default=None, help="HTTP bind address (default 127.0.0.1).")
    parser.add_argument("--http-port", type=int, default=None, help="HTTP port (default 9121).")
    parser.add_argument(
        "--http-bearer-token",
        default=None,
        help="Bearer token required by the HTTP transport. Prefer BPG_HTTP_BEARER_TOKEN or the "
        "macOS Keychain; do not put it in shell history.",
    )
    parser.add_argument(
        "--no-shell",
        action="store_true",
        help="Disable shell mode entirely; only argv lists will run.",
    )
    parser.add_argument("--log-level", default=None, choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    parser.add_argument(
        "--kill-running-on-exit",
        action="store_true",
        help="Signal running jobs at shutdown. Off by default so jobs survive.",
    )
    parser.add_argument(
        "--http-allow-unauthenticated-loopback",
        action="store_true",
        help="Permit an unauthenticated HTTP endpoint when bound to loopback, for reverse "
        "tunnels (e.g. `poke tunnel`) whose proxied client token cannot be verified. "
        "Refused for any non-loopback bind address.",
    )
    parser.add_argument(
        "--print-config",
        action="store_true",
        help="Validate configuration, print the redacted summary, and exit.",
    )
    return parser


NO_TOKEN_MESSAGE = (
    "refusing to start: --http requires authentication.\n"
    "  Provide a token via BPG_HTTP_BEARER_TOKEN or --http-bearer-token, or fetch one "
    "from the macOS Keychain:\n"
    "    security find-generic-password -s better-poke-gate -a http -w\n"
    "  If the only path to this port is a loopback reverse tunnel (e.g. `poke tunnel`), add\n"
    "  --http-allow-unauthenticated-loopback. That is refused for a non-loopback bind.\n"
    "Remote MCP endpoints must never be exposed unauthenticated."
)


def resolve_config(args: argparse.Namespace) -> Config:
    """Load configuration, apply CLI overrides, and read the token if needed."""
    # Fail closed *before* any other validation, so the operator gets the one
    # message that matters: an unauthenticated remote MCP endpoint is refused.
    # The loopback opt-out is honoured here; load_config still enforces that it
    # cannot be combined with a non-loopback bind.
    has_token = args.http_bearer_token or os.environ.get("BPG_HTTP_BEARER_TOKEN")
    if args.http and not has_token and not args.http_allow_unauthenticated_loopback:
        raise SystemExit(NO_TOKEN_MESSAGE)

    overrides: dict[str, Any] = {}
    if args.state_dir:
        overrides["state_dir"] = args.state_dir
    if args.allowed_roots:
        overrides["allowed_roots"] = args.allowed_roots
    if args.allow_any_path:
        overrides["allow_any_path"] = True
    if args.http:
        overrides["http_enabled"] = True
    if args.http_host:
        overrides["http_host"] = args.http_host
    if args.http_port is not None:
        overrides["http_port"] = args.http_port
    if args.http_bearer_token:
        overrides["http_bearer_token"] = args.http_bearer_token
    if args.http_allow_unauthenticated_loopback:
        overrides["http_allow_unauthenticated_loopback"] = True
    if args.no_shell:
        overrides["allow_shell"] = False
    if args.log_level:
        overrides["log_level"] = args.log_level

    config = load_config(args.config, **overrides)

    # Belt and braces: load_config also refuses this combination unless the
    # loopback opt-out is in effect.
    if (
        config.http_enabled
        and not config.http_bearer_token
        and not (config.http_allow_unauthenticated_loopback)
    ):
        raise SystemExit(NO_TOKEN_MESSAGE)
    return config


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        config = resolve_config(args)
    except (ValueError, SystemExit) as exc:
        print(str(exc), file=sys.stderr)
        return 2

    configure_logging(config.log_level, config.log_path)
    gate = Gate(config)
    startup_summary(config, gate.jobs, gate.sessions, gate.gui)

    # The console runs in both stdio and HTTP modes, on its own loopback port that
    # is deliberately NOT the MCP port (the Poke tunnel proxies anything there).
    if gate.management_settings.enabled and gate.management_settings.token:
        if gate.management.start():
            settings = gate.management_settings
            detail = (
                f"auth={settings.auth} csrf={'on' if settings.csrf else 'OFF'} "
                f"token={settings.token_path}"
            )
            print(f"management console: {gate.management.url} ({detail})", file=sys.stderr)
            if not settings.auth_required:
                log.warning(
                    "management console has NO authentication",
                    extra={"detail": f"reachable by anything on {settings.host}"},
                )
    else:
        log.warning(
            "management console disabled",
            extra={"detail": "set BPG_MANAGEMENT_ENABLED=1 and provide a token"},
        )

    if args.print_config:
        summary = {
            "config": config.public_summary(),
            "startup": startup_summary(config, gate.jobs, gate.sessions, gate.gui),
        }
        print(json.dumps(summary, indent=2, default=str))
        return 0

    try:
        if config.http_enabled:
            asyncio.run(_run_http(config, gate))
        else:
            _run_stdio(config, gate)
    except KeyboardInterrupt:  # pragma: no cover
        log.info("interrupted")
    finally:
        gate.shutdown(kill_running=args.kill_running_on_exit)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
