"""GUI control of this Mac, via the already-installed ``cua-driver``.

Design stance, stated up front: this is the most privileged capability in the
server. cua-driver already holds Accessibility + Screen Recording grants on this
host (verified: both ``true``), so anything allowed here can see the screen and
type into any application. Therefore:

* **Off by default.** ``BPG_GUI_ENABLED`` must be set, at server start.
* **Poke cannot turn it on.** There is deliberately no tool that enables GUI
  control. If there were, a remote agent could grant itself the capability, which
  defeats the purpose. Toggling is a config change by a human.
* **Fail-closed allowlist.** Only an explicit set of driver tools may be called.
  Anything unlisted is refused and told how to add it.
* **Never** allowed by default: ``install_ffmpeg`` and ``set_config`` (system
  install / daemon config mutation). ``BPG_GUI_ALLOW_ALL=1`` lifts every tier —
  see "Allow-all" below for why that is not a new privilege class.
* **Privileged by default:** clipboard access, killing processes, trajectory
  recording/replay and file upload/download need explicit opt-in.
* **Audited.** Every call is appended to a 0600 JSONL audit log. Argument *values*
  are redacted by default, because typed text and screenshots are exactly the
  sensitive part.
* **Screenshots don't flood.** Capture tools get a ``screenshot_out_file`` inside
  the state directory unless the caller names one, so a PNG arrives as a path
  instead of megabytes of base64 in a transcript.

Long calls go through the job system, like everything else here.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config
from .errors import ExecutionError, NotFoundError, PolicyError, ValidationError
from .logging_setup import get_logger

log = get_logger(__name__)

DEFAULT_BINARY = "cua-driver"
BINARY_FALLBACKS = ("/usr/local/bin/cua-driver", "/opt/homebrew/bin/cua-driver")

# --- tool tiers ---------------------------------------------------------------

# Read-only observation of the desktop.
OBSERVE = frozenset(
    {
        "list_apps",
        "list_windows",
        "get_accessibility_tree",
        "get_desktop_state",
        "get_screen_size",
        "get_window_state",
        "get_browser_state",
        "get_cursor_position",
        "check_permissions",
        "health_report",
        "get_config",
        "list_sessions",
        "get_session",
        "get_recording_state",
        "zoom",
        "verify_state",
        "get_agent_cursor_state",
    }
)

# Acting on the desktop: input, launching apps, window geometry, session lifecycle.
INTERACT = frozenset(
    {
        "click",
        "double_click",
        "right_click",
        "drag",
        "scroll",
        "move_cursor",
        "type_text",
        "set_value",
        "press_key",
        "hotkey",
        "invoke_menu",
        "launch_app",
        "bring_to_front",
        "set_window_frame",
        "start_session",
        "end_session",
        "set_agent_cursor_enabled",
        "set_agent_cursor_motion",
        "set_agent_cursor_theme",
        "browser_navigate",
        "browser_click",
        "browser_type",
        "browser_pointer",
        "browser_dialog",
        "browser_prepare",
        "page",
    }
)

# Refused unless explicitly allowed: sensitive data, destructive, or writes files.
PRIVILEGED = frozenset(
    {
        "kill_app",
        "clipboard_read",
        "clipboard_write",
        "start_recording",
        "stop_recording",
        "replay_trajectory",
        "check_for_update",
        "browser_download",
        "browser_set_input_files",
    }
)

# Refused unconditionally.
NEVER = frozenset({"install_ffmpeg", "set_config"})

DEFAULT_ALLOWED = OBSERVE | INTERACT

# Tools whose output can be megabytes of image; force them to write a file.
CAPTURE_TOOLS = frozenset({"get_desktop_state", "zoom"})

MAX_RESULT_BYTES = 2_000_000


@dataclass(frozen=True, slots=True)
class GuiSettings:
    enabled: bool = False
    allow_all: bool = False
    binary: str = DEFAULT_BINARY
    timeout: float = 60.0
    audit_path: Path | None = None
    audit_args: bool = False
    allowed_tools: frozenset[str] = DEFAULT_ALLOWED
    extra_tools: frozenset[str] = field(default_factory=frozenset)

    @classmethod
    def from_env(cls, env: dict[str, str] | None, state_dir: Path) -> GuiSettings:
        env = dict(os.environ if env is None else env)

        def flag(name: str, default: bool = False) -> bool:
            raw = env.get(name)
            if raw is None:
                return default
            return raw.strip().lower() in {"1", "true", "yes", "on"}

        extra = frozenset(
            t.strip() for t in (env.get("BPG_GUI_EXTRA_TOOLS") or "").split(",") if t.strip()
        )
        audit_raw = env.get("BPG_GUI_AUDIT_LOG")
        return cls(
            enabled=flag("BPG_GUI_ENABLED"),
            allow_all=flag("BPG_GUI_ALLOW_ALL"),
            binary=env.get("BPG_GUI_BINARY") or DEFAULT_BINARY,
            timeout=float(env.get("BPG_GUI_TIMEOUT") or 60.0),
            audit_path=Path(audit_raw).expanduser() if audit_raw else state_dir / "gui-audit.jsonl",
            audit_args=flag("BPG_GUI_AUDIT_ARGS"),
            allowed_tools=frozenset(DEFAULT_ALLOWED | extra),
            extra_tools=extra,
        )

    def public_summary(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "allow_all": self.allow_all,
            "binary": self.binary,
            "timeout_seconds": self.timeout,
            "audit_log": str(self.audit_path) if self.audit_path else None,
            "audit_includes_argument_values": self.audit_args,
            "allowed_tool_count": len(self.allowed_tools),
            "privileged_requires_opt_in": sorted(PRIVILEGED),
            "never_allowed": sorted(NEVER),
            "note": (
                "GUI control is enabled by BPG_GUI_ENABLED at server start. No tool can "
                "enable it remotely, by design."
            ),
            "allow_all_note": (
                "ALLOW-ALL: every cua-driver tool is callable, including clipboard access, "
                "kill_app, screen recording, and the normally-never set (install_ffmpeg, "
                "set_config). Note exec_command already runs arbitrary commands as this user, "
                "so this is not a new privilege class. The audit log stays on regardless."
                if self.allow_all
                else None
            ),
        }


def resolve_binary(name: str) -> Path | None:
    candidate = Path(name).expanduser()
    if candidate.is_absolute():
        return candidate if os.access(candidate, os.X_OK) else None
    found = shutil.which(name)
    if found:
        return Path(found)
    for raw in BINARY_FALLBACKS:
        path = Path(raw)
        if path.is_file() and os.access(path, os.X_OK):
            return path
    return None


class AuditLog:
    """Append-only JSONL audit trail, mode 0600."""

    def __init__(self, path: Path | None, include_args: bool = False) -> None:
        self.path = path
        self.include_args = include_args

    def record(
        self,
        *,
        tool: str,
        argument_keys: list[str],
        outcome: str,
        duration_ms: int,
        job_id: str | None = None,
        arguments: dict[str, Any] | None = None,
        detail: str | None = None,
    ) -> None:
        entry: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "tool": tool,
            "argument_keys": argument_keys,
            "outcome": outcome,
            "duration_ms": duration_ms,
        }
        if job_id:
            entry["job_id"] = job_id
        if detail:
            entry["detail"] = detail[:300]
        if self.include_args and arguments:
            # Opt-in: typed text and paths can contain secrets.
            entry["arguments"] = arguments
        line = json.dumps(entry, ensure_ascii=True, default=str)
        if self.path is None:
            return
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError:
            log.warning("gui audit write failed", extra={"detail": str(self.path)})

    def tail(self, limit: int = 20) -> list[dict[str, Any]]:
        if self.path is None or not self.path.exists():
            return []
        try:
            lines = self.path.read_text("utf-8", errors="replace").splitlines()
        except OSError:
            return []
        out: list[dict[str, Any]] = []
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out


class CuaDriver:
    """Thin wrapper over the ``cua-driver`` CLI. argv only, never a shell."""

    def __init__(self, config: Config, settings: GuiSettings) -> None:
        self.config = config
        self.settings = settings
        self.audit = AuditLog(settings.audit_path, settings.audit_args)
        self._binary: Path | None = None
        self._resolved = False

    # -- availability ----------------------------------------------------
    def binary(self) -> Path:
        if not self._resolved:
            self._binary = resolve_binary(self.settings.binary)
            self._resolved = True
        if self._binary is None:
            raise NotFoundError(
                f"could not find the cua-driver binary ({self.settings.binary})",
                detail="Install CuaDriver, or set BPG_GUI_BINARY to an absolute path.",
            )
        return self._binary

    def available(self) -> dict[str, Any]:
        try:
            binary = str(self.binary())
            ok = True
        except NotFoundError as exc:
            binary, ok = str(exc), False
        return {"binary": binary, "binary_found": ok, "enabled": self.settings.enabled}

    # -- policy ----------------------------------------------------------
    def classify(self, tool: str) -> str:
        """Tier for one tool. Allowlist membership wins over the privileged tier.

        Order matters: opting a privileged tool in via BPG_GUI_EXTRA_TOOLS must
        actually work, so membership is checked before the privileged default.
        With ``allow_all`` (BPG_GUI_ALLOW_ALL=1) every tool is allowed, including the
        normally-never set — see :meth:`public_summary` for why that is not treated as
        a new privilege class. ``NEVER`` is otherwise absolute.
        """
        if self.settings.allow_all:
            return "allowed"
        if tool in NEVER:
            return "never"
        if tool in self.settings.allowed_tools:
            return "allowed"
        if tool in PRIVILEGED:
            return "privileged"
        return "unlisted"

    def check_policy(self, tool: str) -> None:
        if not isinstance(tool, str) or not tool:
            raise ValidationError("tool must be a non-empty string")
        if not self.settings.enabled:
            raise PolicyError(
                "GUI control is disabled on this server",
                detail=(
                    "Start the server with BPG_GUI_ENABLED=1 to allow it. There is "
                    "intentionally no tool that can enable this remotely."
                ),
            )
        tier = self.classify(tool)
        if tier == "never":
            raise PolicyError(
                f"the cua-driver tool {tool!r} is never allowed by better-poke-gate",
                detail="It installs software or mutates daemon configuration.",
            )
        if tier == "privileged":
            raise PolicyError(
                f"the cua-driver tool {tool!r} is privileged and is not enabled",
                detail=(
                    "It touches the clipboard, kills processes, records the screen, or "
                    "moves files. Opt in with BPG_GUI_EXTRA_TOOLS=" + tool
                ),
            )
        if tier == "unlisted":
            raise PolicyError(
                f"the cua-driver tool {tool!r} is not in the allowlist",
                detail=(
                    "Run `cua-driver list-tools` to see what exists, then opt in with "
                    f"BPG_GUI_EXTRA_TOOLS={tool} (restart required)."
                ),
            )

    # -- invocation ------------------------------------------------------
    def _argv(self, tool: str, arguments: dict[str, Any]) -> list[str]:
        return [str(self.binary()), "call", tool, json.dumps(arguments, default=str)]

    def call(
        self,
        tool: str,
        arguments: dict[str, Any] | None = None,
        *,
        timeout: float | None = None,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        """Invoke one driver tool, after policy and audit."""
        if arguments is not None and not isinstance(arguments, dict):
            raise ValidationError(
                f"arguments must be a JSON object, got {type(arguments).__name__}"
            )
        args = dict(arguments or {})
        for key in args:
            if not isinstance(key, str):
                raise ValidationError("argument keys must be strings")

        self.check_policy(tool)
        # Keep screenshots out of the transcript and off the JSON-RPC wire.
        injected: str | None = None
        if tool in CAPTURE_TOOLS and not args.get("screenshot_out_file"):
            shots = self.config.state_dir / "gui-shots"
            shots.mkdir(parents=True, exist_ok=True)
            injected = str(shots / f"{int(time.time())}-{tool}.png")
            args["screenshot_out_file"] = injected

        limit = min(timeout or self.settings.timeout, self.settings.timeout)
        started = time.perf_counter()
        try:
            completed = subprocess.run(
                self._argv(tool, args),
                capture_output=True,
                text=True,
                timeout=limit,
                check=False,
            )
        except subprocess.TimeoutExpired:
            duration = int((time.perf_counter() - started) * 1000)
            self.audit.record(
                tool=tool,
                argument_keys=sorted(args),
                outcome="timeout",
                duration_ms=duration,
                job_id=job_id,
                arguments=args,
                detail=f"exceeded {limit}s",
            )
            raise ExecutionError(
                f"cua-driver {tool} timed out after {limit}s",
                detail="Raise BPG_GUI_TIMEOUT, or use background=true and poll.",
            ) from None
        except OSError as exc:
            self.audit.record(
                tool=tool,
                argument_keys=sorted(args),
                outcome="spawn_failed",
                duration_ms=0,
                job_id=job_id,
                arguments=args,
                detail=str(exc),
            )
            raise ExecutionError(f"could not run cua-driver: {exc}") from exc

        duration = int((time.perf_counter() - started) * 1000)
        stdout = completed.stdout or ""
        truncated = len(stdout) > MAX_RESULT_BYTES
        payload: Any
        try:
            payload = json.loads(stdout) if stdout.strip() else {}
        except json.JSONDecodeError:
            payload = {"raw": stdout[:MAX_RESULT_BYTES]}
        if truncated:
            payload = {"truncated": True, "bytes": len(stdout), "raw": stdout[:MAX_RESULT_BYTES]}

        outcome = "ok" if completed.returncode == 0 else "error"
        self.audit.record(
            tool=tool,
            argument_keys=sorted(args),
            outcome=outcome,
            duration_ms=duration,
            job_id=job_id,
            arguments=args,
            detail=None if completed.returncode == 0 else (completed.stderr or "")[:200],
        )
        if completed.returncode != 0:
            raise ExecutionError(
                f"cua-driver {tool} failed (exit {completed.returncode})",
                detail=(completed.stderr or "").strip()[:300] or None,
            )
        result: dict[str, Any] = {"tool": tool, "ok": True, "duration_ms": duration}
        if injected:
            result["screenshot_path"] = injected
        result["result"] = payload
        return result

    # -- introspection ---------------------------------------------------
    def list_tools(self) -> dict[str, Any]:
        completed = subprocess.run(
            [str(self.binary()), "list-tools"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        tools: list[dict[str, Any]] = []
        for line in (completed.stdout or "").splitlines():
            if ":" not in line:
                continue
            name, _, description = line.partition(":")
            name = name.strip()
            tier = self.classify(name)
            tools.append(
                {
                    "tool": name,
                    "tier": tier,
                    "allowed": tier == "allowed",
                    "description": description.strip()[:200],
                }
            )
        return {"count": len(tools), "tools": tools}

    def describe(self, tool: str) -> dict[str, Any]:
        completed = subprocess.run(
            [str(self.binary()), "describe", tool, "--json"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        try:
            return json.loads(completed.stdout or "{}")
        except json.JSONDecodeError:
            return {"raw": (completed.stdout or completed.stderr or "")[:2000]}
