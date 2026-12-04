"""Health and readiness reporting.

Two distinct questions are answered separately:

* **liveness** — is this process healthy (can it answer a tool call)?
* **readiness** — is it ready to serve, including the state of the state
  directory and any stale-job reconciliation performed at startup.

For tunnel-facing deployments the readiness probe deliberately performs *no*
outbound network call and exposes no host details beyond what an operator needs;
put it behind the tunnel's access policy rather than exposing it publicly.
"""

from __future__ import annotations

import os
import platform
import shutil
import sys
import time
from typing import Any

from .config import Config
from .fdwatch import check as fd_check
from .jobs import JobManager
from .logging_setup import get_logger
from .permissions import audit_permissions as permissions_audit
from .sessions import SessionManager, tmux_available

log = get_logger(__name__)

STARTED_WALL = time.time()
SERVER_VERSION = "0.1.0"


def _dir_writable(path: Any) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".bpg-write-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def health(
    config: Config, jobs: JobManager, sessions: SessionManager, gui: Any | None = None
) -> dict[str, Any]:
    """Readiness snapshot used by the ``health_check`` tool and startup validation."""
    checks: dict[str, Any] = {}
    ok = True

    state_ok = _dir_writable(config.state_dir)
    checks["state_dir"] = {"ok": state_ok, "path": str(config.state_dir)}
    ok &= state_ok

    jobs_ok = _dir_writable(config.jobs_dir)
    checks["jobs_dir"] = {"ok": jobs_ok, "path": str(config.jobs_dir)}
    ok &= jobs_ok

    stats = jobs.stats()
    checks["jobs"] = {"ok": True, **stats}

    listed = sessions.list_sessions()
    if gui is None:
        checks["gui"] = {"ok": True, "enabled": False, "note": "no GUI driver attached"}
    else:
        binary_found = gui.available()["binary_found"]
        gui_ok = (not gui.settings.enabled) or binary_found
        checks["gui"] = {
            "ok": gui_ok,
            "enabled": gui.settings.enabled,
            "allow_all": gui.settings.allow_all,
            "binary_found": binary_found,
        }
        ok &= gui_ok

    checks["sessions"] = {
        "ok": True,
        "live": len(listed["live"]),
        "orphaned": len(listed["orphaned"]),
        "backend": listed.get("backend", "pty"),
        "tmux_available": tmux_available(),
    }

    disk = shutil.disk_usage(config.state_dir)
    free_gb = round(disk.free / 1024**3, 2)
    disk_ok = free_gb > 0.5
    checks["disk"] = {"ok": disk_ok, "free_gb": free_gb}
    ok &= disk_ok

    # The loopback opt-in is a deliberate configuration, not a fault: it is only
    # reachable via a reverse tunnel on this host. Flag it as such, but do not
    # report degraded for it.
    remote_ok = (
        (not config.http_enabled)
        or bool(config.http_bearer_token)
        or config.http_allow_unauthenticated_loopback
    )
    checks["file_descriptors"] = fd_check()
    # Headless permission audit: cheap local reads, so safe on every health check. A
    # silently-lost grant (a Python upgrade moves the versioned uv interpreter to a new
    # TCC identity) shows up here without anyone manually probing.
    try:
        audit = permissions_audit()
        checks["permissions"] = {
            "ok": audit["ok"],
            "summary": audit["summary"],
            "warnings": audit["warnings"],
            "attention": audit["attention"],
        }
        ok &= audit["ok"]
    except Exception as exc:  # pragma: no cover - audit_permissions never raises by contract
        checks["permissions"] = {"ok": True, "summary": f"audit unavailable: {exc}"}
    checks["remote_exposure"] = {
        "ok": remote_ok,
        "http_enabled": config.http_enabled,
        "bind": f"{config.http_host}:{config.http_port}" if config.http_enabled else None,
        "auth_configured": bool(config.http_bearer_token),
        "note": (
            "remote transport disabled"
            if not config.http_enabled
            else (
                "remote transport enabled with bearer auth required"
                if config.http_bearer_token
                else "remote transport enabled unauthenticated on loopback "
                "(reverse-tunnel mode: reachable only via a local relay)"
            )
        ),
    }
    ok &= remote_ok

    return {
        "status": "ok" if ok else "degraded",
        "ready": ok,
        "version": SERVER_VERSION,
        "uptime_seconds": round(time.time() - STARTED_WALL, 1),
        "pid": os.getpid(),
        "host": {
            "platform": sys.platform,
            "machine": platform.machine(),
            "python": platform.python_version(),
        },
        "config": config.public_summary(),
        "checks": checks,
        # Honest note: readiness says nothing about the latency of any tool call.
        "latency_note": (
            "Job submission is designed to return promptly (typically single-digit "
            "milliseconds) and does not hold the MCP request open for the work itself. "
            "No hard latency bound is guaranteed: CPU contention, thermal throttling and "
            "OS scheduling are outside software control."
        ),
    }


def startup_summary(
    config: Config, jobs: JobManager, sessions: SessionManager, gui: Any | None = None
) -> dict[str, Any]:
    """Validate configuration at boot and reconcile stale state. Never raises."""
    report: dict[str, Any] = {"warnings": []}
    try:
        report["health"] = health(config, jobs, sessions, gui)
    except Exception as exc:  # pragma: no cover - defensive
        report["warnings"].append(f"health check failed: {type(exc).__name__}: {exc}")

    gui_warnings = []
    if gui is not None and gui.settings.enabled:
        if gui.settings.allow_all:
            gui_warnings.append(
                "GUI control is enabled with BPG_GUI_ALLOW_ALL=1: every cua-driver tool is "
                "callable, including clipboard access, kill_app, screen recording, install_ffmpeg "
                "and set_config. Poke can already run arbitrary commands via exec_command, so this "
                "is not a new privilege class, but it does mean the GUI allowlist is not a "
                "containment boundary."
            )
        if not gui.available()["binary_found"]:
            gui_warnings.append(
                f"GUI control is enabled but cua-driver was not found ({gui.settings.binary})"
            )

    for warning in (
        *gui_warnings,
        "default_shell is not executable" if not os.access(config.default_shell, os.X_OK) else "",
        "allowed_roots includes your home directory (broad access)"
        if any(str(root) == os.path.expanduser("~") for root in config.allowed_roots)
        else "",
    ):
        if warning:
            report["warnings"].append(warning)

    try:
        report["reconciled_jobs"] = jobs.reconcile()
    except Exception as exc:  # pragma: no cover - defensive
        report["warnings"].append(f"job reconciliation failed: {exc}")
    try:
        report["orphaned_sessions"] = sessions.reconcile()
    except Exception as exc:  # pragma: no cover - defensive
        report["warnings"].append(f"session reconciliation failed: {exc}")

    try:
        audit = permissions_audit()
        report["permission_audit"] = audit["summary"]
        report["warnings"].extend(audit["warnings"])
        for note in audit["attention"]:
            log.info("permission audit note", extra={"detail": note[:200]})
        log.info("permission audit", extra={"detail": audit["summary"][:200]})
    except Exception as exc:  # pragma: no cover - audit_permissions never raises by contract
        report["warnings"].append(f"permission audit unavailable: {exc}")

    for warning in report["warnings"]:
        log.warning("startup warning", extra={"detail": warning})
    log.info(
        "server ready",
        extra={
            "detail": f"jobs={report.get('health', {}).get('status')} "
            f"reconciled={len(report.get('reconciled_jobs', []))} "
            f"orphaned_sessions={len(report.get('orphaned_sessions', []))}"
        },
    )
    return report
