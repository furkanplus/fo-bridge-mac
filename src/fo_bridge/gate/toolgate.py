"""Runtime on/off switch for individual tools.

A toggle that only greys out a checkbox would be worse than no toggle at all, so
this is enforced at dispatch: every tool wrapper asks the gate before running, and
a disabled tool raises a policy error naming where it was switched off.

Properties that matter:

* **Live.** No restart. The gate is read on each call, so a change takes effect for
  the very next request.
* **Durable.** The disabled set is persisted to the state directory (0600, atomic
  write), so a restart does not silently re-enable what you turned off.
* **Audited.** Every toggle is appended to a JSONL trail with who-asked-what, because
  with ``BPG_MANAGEMENT_AUTH=none`` any tailnet peer can flip these.
* **Not silent.** A disabled tool stays in ``tools/list`` so the client knows it
  exists, and calling it returns an actionable error rather than pretending the tool
  is missing. That matches the project's rule of never suppressing anything
  quietly.
* **Fail-open on unknown names.** Toggling a name that is not a real tool is
  rejected, so a typo cannot create a phantom entry.
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from .errors import PolicyError, ValidationError
from .logging_setup import get_logger

log = get_logger(__name__)


class ToolGate:
    """Holds which tools are currently enabled."""

    def __init__(self, state_path: Path, audit_path: Path | None = None) -> None:
        self.state_path = state_path
        self.audit_path = audit_path
        self._lock = threading.RLock()
        self._disabled: set[str] = set()
        self._registered: set[str] = set()
        self.load()

    def register(self, tool: str) -> None:
        """Record a tool as it is registered, so the console can list them."""
        with self._lock:
            self._registered.add(tool)

    # -- persistence ----------------------------------------------------
    def load(self) -> None:
        try:
            data = json.loads(self.state_path.read_text("utf-8"))
        except FileNotFoundError:
            return
        except (OSError, json.JSONDecodeError):
            log.warning(
                "tool gate state unreadable; starting with all tools enabled",
                extra={"detail": str(self.state_path)},
            )
            return
        disabled = data.get("disabled")
        if isinstance(disabled, list):
            with self._lock:
                self._disabled = {name for name in disabled if isinstance(name, str)}

    def _save(self) -> None:
        from .storage import atomic_write_json

        atomic_write_json(self.state_path, {"disabled": sorted(self._disabled)})

    # -- queries --------------------------------------------------------
    def is_enabled(self, tool: str) -> bool:
        with self._lock:
            return tool not in self._disabled

    def disabled_tools(self) -> list[str]:
        with self._lock:
            return sorted(self._disabled)

    def check(self, tool: str) -> None:
        """Raise if ``tool`` has been switched off."""
        if not self.is_enabled(tool):
            raise PolicyError(
                f"the tool {tool!r} is disabled",
                detail=(
                    "It was turned off from the management console. Re-enable it there "
                    f"({self.state_path.parent}) if this is unexpected."
                ),
            )

    # -- mutation -------------------------------------------------------
    def set_enabled(self, tool: str, enabled: bool, *, source: str = "console") -> bool:
        """Enable/disable ``tool``. Returns True if the state actually changed."""
        if not isinstance(tool, str) or not tool.strip():
            raise ValidationError("tool name must be a non-empty string")
        name = tool.strip()
        with self._lock:
            known = set(self._registered)
        if known and name not in known:
            # Reject typos rather than creating a phantom entry that never matches.
            raise ValidationError(
                f"unknown tool {name!r}",
                detail="known tools: " + ", ".join(sorted(known)),
            )
        with self._lock:
            before = name in self._disabled
            if enabled and before:
                self._disabled.discard(name)
                changed = True
            elif not enabled and not before:
                self._disabled.add(name)
                changed = True
            else:
                changed = False
            if changed:
                self._save()
        if changed:
            self._audit(name, enabled, source)
            log.info(
                "tool toggled",
                extra={"detail": f"{name} -> {'enabled' if enabled else 'disabled'} ({source})"},
            )
        return changed

    def set_bulk(self, names: list[str], enabled: bool, *, source: str = "console") -> int:
        return sum(1 for name in names if self.set_enabled(name, enabled, source=source))

    # -- audit ----------------------------------------------------------
    def _audit(self, tool: str, enabled: bool, source: str) -> None:
        if self.audit_path is None:
            return
        entry = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "event": "tool_toggled",
            "tool": tool,
            "enabled": enabled,
            "source": source,
        }
        try:
            self.audit_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry, ensure_ascii=True) + "\n")
        except OSError:
            log.warning("tool toggle audit write failed", extra={"detail": str(self.audit_path)})

    def recent_toggles(self, limit: int = 20) -> list[dict[str, Any]]:
        if self.audit_path is None or not self.audit_path.exists():
            return []
        try:
            lines = self.audit_path.read_text("utf-8", errors="replace").splitlines()
        except OSError:
            return []
        out: list[dict[str, Any]] = []
        for line in lines[-limit:]:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out

    # -- reporting ------------------------------------------------------
    def registered_tools(self) -> list[str]:
        with self._lock:
            return sorted(self._registered)

    def table(self, tools: list[str] | None = None) -> list[dict[str, Any]]:
        """One row per tool, for the dashboard."""
        with self._lock:
            disabled = set(self._disabled)
            names = sorted(tools) if tools is not None else sorted(self._registered)
        return [{"tool": name, "enabled": name not in disabled} for name in names]

    def summary(self) -> dict[str, Any]:
        with self._lock:
            return {"disabled_count": len(self._disabled), "disabled": sorted(self._disabled)}
