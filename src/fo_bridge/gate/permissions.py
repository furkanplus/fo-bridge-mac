"""macOS privacy (TCC) status and permission-request helpers.

What this can and cannot do, stated plainly:

* **It cannot grant anything.** Full Disk Access, Accessibility and Screen Recording
  are TCC permissions with no API and no supported CLI. Only a human clicking
  "+" in System Settings grants them.
* **It can make that a two-minute job**: open the exact System Settings pane, and
  reveal the binary in Finder so the "+" button has something obvious to point at.
  That is the whole point of this module — triggering the real prompt, never
  circumventing it.
* **It can report status honestly.** Accessibility and Screen Recording are read
  from cua-driver's own read-only probe. Full Disk Access has no query API, so it
  is *probed* by attempting to read a path that TCC protects. The probe result is
  labelled as a probe, not as an authoritative answer.

Both the request path and the probe are logged, so there is a record of when a
permission prompt was raised.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .logging_setup import get_logger
from .storage import atomic_write_json, ensure_private_dir

log = get_logger(__name__)

# Deep links into the exact privacy panes. These open System Settings; they do not
# grant anything.
PANE_URLS = {
    "full_disk_access": "x-apple.systempreferences:com.apple.preference.security?Privacy_Disk",
    "accessibility": (
        "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
    ),
    "screen_recording": (
        "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
    ),
    "files_and_folders": (
        "x-apple.systempreferences:com.apple.preference.security?Privacy_FilesAndFolders"
    ),
    "automation": "x-apple.systempreferences:com.apple.preference.security?Privacy_Automation",
}

PANE_TITLES = {
    "full_disk_access": "Privacy & Security > Full Disk Access",
    "accessibility": "Privacy & Security > Accessibility",
    "screen_recording": "Privacy & Security > Screen Recording",
    "files_and_folders": "Privacy & Security > Files and Folders",
    "automation": "Privacy & Security > Automation",
}

REQUEST_KINDS = frozenset(PANE_URLS) | {"all"}

# Reading any of these requires Full Disk Access, so they double as the probe.
# Probes are paths that TCC normally protects. Logic matters here: a *readable*
# path proves nothing, because an unprotected path is also readable. Only a denial
# is evidence, so a fully-readable run is reported as inconclusive rather than as
# "granted". Reporting a false positive here would be worse than admitting we
# cannot tell.
FDA_PROBE_PATHS = (
    Path("/Library/Application Support/com.apple.TCC/TCC.db"),
    Path.home() / "Library/Mail",
    Path.home() / "Library/Messages",
)


# Candidates a human might add for Full Disk Access, best first.
def fda_candidates() -> list[tuple[str, Path | None]]:
    candidates: list[tuple[str, Path | None]] = [
        ("CuaDriver (the GUI app Poke drives)", Path("/Applications/CuaDriver.app")),
    ]
    # The gateway runs as a plain interpreter with no app bundle, so its TCC identity
    # is the interpreter. Point at the venv, which is what actually gets executed.
    venv = Path(__file__).resolve().parents[2] / ".venv" / "bin" / "python3"
    if venv.exists():
        candidates.append(("better-poke-gate interpreter (venv)", venv))
    candidates.append(("Terminal / your shell (for exec_command)", None))
    return candidates


@dataclass
class PermissionStatus:
    accessibility: bool | None = None
    screen_recording: bool | None = None
    full_disk_access: bool | None = None
    # Where each answer came from: "TCC.db" (authoritative) or "probe" (inferred).
    sources: dict[str, str] = field(default_factory=dict)
    grants: dict[str, Any] | None = None
    probes: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        notes = list(self.notes)
        if self.full_disk_access:
            # TCC is inherited from the responsible process, so this answer can differ
            # between a shell and the launchd-run gateway. Say so rather than let the
            # True be read as "the gateway has FDA".
            notes.append(
                "The probe succeeded because *this process* can read those paths. TCC is "
                "inherited from the responsible process, so a shell may report granted while "
                "the gateway (run by launchd) does not. Re-check via macos_permissions() for "
                "the answer that matters."
            )
        fda_source = self.sources.get("full_disk_access", "probe")
        return {
            "accessibility": self.accessibility,
            "screen_recording": self.screen_recording,
            "full_disk_access": self.full_disk_access,
            "sources": self.sources,
            "full_disk_access_source": (
                "TCC.db access table: authoritative, read from this process's own entry"
                if fda_source == "TCC.db"
                else "probe: inferred by reading a TCC-protected path, because the "
                "database could not be read"
            ),
            "grants": self.grants,
            "probes": self.probes,
            "notes": notes,
            "can_grant_programmatically": False,
        }


def _probe_full_disk_access() -> tuple[bool | None, list[dict[str, Any]]]:
    """Try to read a TCC-protected path. This never prompts and never grants."""
    results: list[dict[str, Any]] = []
    readable = 0
    denied = False
    attempted = 0
    for path in FDA_PROBE_PATHS:
        if not path.exists():
            results.append({"path": str(path), "result": "absent (not TCC-protected here)"})
            continue
        attempted += 1
        try:
            if path.is_dir():
                os.listdir(path)  # a granted FDA can list it; a denied one cannot
            else:
                with path.open("rb") as handle:
                    handle.read(1)
        except PermissionError:
            denied = True
            results.append({"path": str(path), "result": "permission denied (evidence: no FDA)"})
            continue
        except OSError as exc:
            results.append({"path": str(path), "result": f"{type(exc).__name__}: {exc}"[:80]})
            continue
        results.append({"path": str(path), "result": "readable"})
        readable += 1
    if denied:
        return False, results
    if readable:
        # Nothing was protected, so nothing was proven. macOS has no query API.
        return None, results
    return None, results


def _driver_permissions(binary: str = "cua-driver") -> tuple[dict[str, Any] | None, str | None]:
    """Read Accessibility/Screen Recording status from cua-driver (read-only probe)."""
    path = shutil.which(binary)
    if not path:
        return None, f"{binary} not found on PATH"
    try:
        completed = subprocess.run(
            [path, "permissions", "status", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        return json.loads(completed.stdout or "{}"), None
    except subprocess.TimeoutExpired:
        return None, f"{binary} permissions status timed out"
    except (OSError, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}"[:120]


def check_status(binary: str = "cua-driver") -> PermissionStatus:
    status = PermissionStatus()

    # Authoritative first: if TCC.db is readable, its entry for this interpreter is the
    # real answer, and the fact that we could read it proves Full Disk Access.
    grants = tcc_grants()
    if grants is not None:
        status.grants = grants
        for name, entry in grants["grants"].items():
            status.sources[name] = "TCC.db"
            if name in {"full_disk_access", "accessibility", "screen_recording"}:
                setattr(status, name, entry["granted"])

    # Fall back to a read probe for anything the database did not answer.
    if "full_disk_access" not in status.sources:
        fda, probes = _probe_full_disk_access()
        status.full_disk_access = fda
        status.sources["full_disk_access"] = "probe"
        status.probes = probes

    if status.grants is not None:
        status.notes.append(status.grants["proof"])
    else:
        status.notes.append(
            "TCC.db could not be read, so these answers are best-effort. Reading it is "
            "itself the Full Disk Access test, which makes this circular by nature; "
            "confirm in System Settings > Privacy & Security > Full Disk Access."
        )

    # cua-driver sees permissions differently from TCC, and is the better source for
    # what GUI control can actually do right now.
    driver, error = _driver_permissions(binary)
    if driver:
        status.accessibility = bool(driver.get("accessibility"))
        status.screen_recording = bool(driver.get("screen_recording"))
        status.sources["accessibility"] = "cua-driver"
        status.sources["screen_recording"] = "cua-driver"
    else:
        status.notes.append(f"Could not read cua-driver permissions: {error}")

    if status.accessibility is False or status.screen_recording is False:
        status.notes.append(
            "GUI control needs both Accessibility and Screen Recording. `cua-driver "
            "permissions grant` opens the right dialogs attributed to the CuaDriver app."
        )
    return status


def _open(*args: str) -> tuple[bool, str]:
    """Run /usr/bin/open with separate argv elements.

    Takes varargs rather than one joined string on purpose: `open` needs `-n` and the path
    as distinct arguments, and joining them into one element makes open fail with a
    message that says nothing useful.
    """
    try:
        completed = subprocess.run(
            ["/usr/bin/open", *args], capture_output=True, text=True, timeout=15, check=False
        )
    except subprocess.TimeoutExpired:
        return False, "timed out opening System Settings"
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if completed.returncode != 0:
        detail = (completed.stderr or f"exit {completed.returncode}").strip()
        # -1719 is "already running", -1712 is LaunchServices' catch-all. Say what it
        # means rather than passing a bare OSStatus at the operator.
        if "-1719" in detail or "-1712" in detail:
            detail += " (LaunchServices would not launch the app; see the server log)"
        return False, detail[:220]
    return True, "opened"


def request_permissions(
    kind: str = "all", opener: Callable[[str], tuple[bool, str]] | None = None
) -> dict[str, Any]:
    """Open the System Settings pane(s) for the requested privacy permissions.

    Grants nothing. The user still has to click "+" and confirm, which is the
    intended behaviour: macOS deliberately requires a human for TCC.
    """
    if kind not in REQUEST_KINDS:
        raise ValueError(f"kind must be one of {sorted(REQUEST_KINDS)}, got {kind!r}")

    kinds = sorted(PANE_URLS) if kind == "all" else [kind]
    open_url = opener or _open
    opened: list[dict[str, Any]] = []
    for name in kinds:
        ok, detail = open_url(PANE_URLS[name])
        opened.append(
            {"permission": name, "pane": PANE_TITLES[name], "opened": ok, "detail": detail}
        )
        time.sleep(0.4)  # System Settings dislikes a burst of opens

    log.info("macos permission panes requested", extra={"detail": kind})

    return {
        "requested": kind,
        "panes": opened,
        "granted": False,
        "candidates_to_add": [
            {"label": label, "path": str(path) if path else None}
            for label, path in fda_candidates()
        ],
        "manual_steps": [
            "System Settings is now open on the relevant Privacy & Security pane.",
            "Unlock with your password if prompted.",
            "Click '+' and add the binary listed under candidates_to_add "
            "(Cmd+Shift+G types a path).",
            "If the binary lives in a hidden folder, use the Go to Folder shortcut.",
            "Quit and reopen that app so it picks up the grant, then re-check with "
            "macos_permissions().",
        ],
        "note": (
            "This opens the real System Settings pane and nothing more. macOS provides no "
            "way to grant TCC permissions programmatically, by design."
        ),
    }


def reveal(path: Path) -> dict[str, Any]:
    """Reveal a binary in Finder so the '+' button has an obvious target."""
    if not path.exists():
        return {"path": str(path), "revealed": False, "detail": "does not exist"}
    ok, detail = _open(str(path))
    return {"path": str(path), "revealed": ok, "detail": detail}


# TCC service identifiers, mapped to the permission names this gateway reports on.
TCC_SERVICES = {
    "kTCCServiceSystemPolicyAllFiles": "full_disk_access",
    "kTCCServiceAccessibility": "accessibility",
    "kTCCServiceScreenCapture": "screen_recording",
    "kTCCServiceListenEvent": "listen_event",
    "kTCCServicePostEvent": "post_event",
    "kTCCServiceAppleEvents": "automation",
}
# auth_value in the TCC access table: 0 denied, 2 allowed, 3 limited.
_AUTH_ALLOWED = 2


def _interpreter_path() -> str | None:
    """The binary macOS attributes TCC decisions to for this process."""
    try:
        return str(Path(sys.executable).resolve())
    except OSError:  # pragma: no cover - resolve() on a live binary should not fail
        return None


TCC_DB = Path("/Library/Application Support/com.apple.TCC/TCC.db")


def tcc_grants() -> dict[str, Any] | None:
    """Read this process's actual TCC grants from the system database.

    This is the authoritative answer, and it is only available if Full Disk Access
    is already granted -- reading TCC.db itself requires FDA. So a non-None return
    is itself proof of the grant. Returns None when the database cannot be read,
    which is not a denial, just an absence of proof.
    """
    db = TCC_DB
    if not db.exists():
        return None
    client = _interpreter_path()
    if client is None:
        return None
    try:
        # immutable=1 so sqlite touches no -wal/-shm files next to a SIP-protected db.
        con = sqlite3.connect(f"file:{db}?immutable=1&mode=ro", uri=True)
        try:
            rows = con.execute(
                "select service, client, auth_value, auth_reason from access "
                "where client = ? or client = ?",
                (client, sys.executable),
            ).fetchall()
        finally:
            con.close()
    except (sqlite3.Error, OSError):
        return None

    grants: dict[str, Any] = {}
    for service, entry_client, auth_value, reason in rows:
        name = TCC_SERVICES.get(service)
        if name is None:
            continue
        grants[name] = {
            "granted": auth_value == _AUTH_ALLOWED,
            "auth_value": auth_value,
            "auth_reason": reason,
            "client": entry_client,
        }
    return {
        "interpreter": client,
        "grants": grants,
        "source": "TCC.db access table (authoritative)",
        "readable": True,
        "proof": (
            "Reading TCC.db requires Full Disk Access, so this query succeeding is itself "
            "proof the grant is in place."
        ),
    }


# Which pane grants which service, for the ones we report on.
# Permission name -> the System Settings pane that grants it. Only entries here can be
# opened; a "missing" row with no pane is simply a permission nobody has asked for yet.
_SERVICE_PANE = {
    "full_disk_access": "full_disk_access",
    "accessibility": "accessibility",
    "screen_recording": "screen_recording",
    "automation": "automation",
}


def _run_driver_grant() -> tuple[bool, str]:
    """``cua-driver permissions grant`` opens dialogs attributed to CuaDriver.app.

    This is the supported path that actually produces user-visible prompts, because the
    app bundle gives the request an identity macOS will show.
    """
    path = shutil.which("cua-driver")
    if not path:
        return False, "cua-driver not found on PATH"
    try:
        completed = subprocess.run(
            [path, "permissions", "grant"], capture_output=True, text=True, timeout=30, check=False
        )
    except subprocess.TimeoutExpired:
        return False, "cua-driver permissions grant timed out (a dialog is probably open)"
    except OSError as exc:
        return False, f"{type(exc).__name__}: {exc}"
    if completed.returncode != 0:
        return False, (completed.stderr or f"exit {completed.returncode}").strip()[:200]
    return True, (completed.stdout or "opened the permission dialogs").strip()[:200]


def _timestamp() -> str:
    """macOS date has no -Is; format it explicitly."""
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


# --------------------------------------------------------------- feature probe
# Real macOS privacy surfaces, grouped by the pane that governs them. Probing is
# how we discover what is actually blocked for *this* process.
FEATURE_PROBES: tuple[tuple[str, str, str], ...] = (
    # (label, path, pane that grants it)
    ("Mail store", str(Path.home() / "Library/Mail"), "full_disk_access"),
    ("Messages store", str(Path.home() / "Library/Messages"), "full_disk_access"),
    ("Safari history", str(Path.home() / "Library/Safari"), "full_disk_access"),
    ("Contacts", str(Path.home() / "Library/Application Support/AddressBook"), "full_disk_access"),
    ("Calendars", str(Path.home() / "Library/Calendars"), "full_disk_access"),
    ("Keychains", str(Path.home() / "Library/Keychains"), "full_disk_access"),
    ("TCC database", "/Library/Application Support/com.apple.TCC/TCC.db", "full_disk_access"),
    ("Desktop", str(Path.home() / "Desktop"), "files_and_folders"),
    ("Documents", str(Path.home() / "Documents"), "files_and_folders"),
    ("Downloads", str(Path.home() / "Downloads"), "files_and_folders"),
    (
        "Photos library",
        str(Path.home() / "Pictures/Photos Library.photoslibrary"),
        "full_disk_access",
    ),
)


def probe_features() -> dict[str, Any]:
    """Attempt each protected location and record what actually happened.

    This is a probe, not a request for permission: macOS will not raise a TCC prompt
    for a background process such as this one, it simply denies. So the value here
    is turning "something is blocked" into a specific, actionable list -- which pane
    to open, and which path failed.
    """
    results: list[dict[str, Any]] = []
    panes_needed: set[str] = set()

    for label, raw, pane in FEATURE_PROBES:
        path = Path(raw)
        entry: dict[str, Any] = {"label": label, "path": raw, "pane": pane}
        if not path.exists():
            entry["result"] = "absent"
            entry["granted"] = None
        else:
            try:
                if path.is_dir():
                    list(path.iterdir())
                else:
                    with path.open("rb") as handle:
                        handle.read(1)
            except PermissionError:
                entry["result"] = "denied"
                entry["granted"] = False
                panes_needed.add(pane)
            except OSError as exc:
                entry["result"] = f"{type(exc).__name__}"
                entry["granted"] = None
            else:
                entry["result"] = "readable"
                entry["granted"] = True
        results.append(entry)

    denied = [r for r in results if r.get("granted") is False]
    readable = [r for r in results if r.get("granted") is True]
    return {
        "probed_at": _timestamp(),
        "results": results,
        "denied_count": len(denied),
        "readable_count": len(readable),
        "panes_needed": sorted(panes_needed),
        "prompts_will_not_appear": (
            "No approval dialog will appear. macOS only raises a TCC prompt for a GUI app "
            "in a user session; this server runs under launchd, so a blocked read is "
            "denied silently. That is why this probe exists: it turns a silent denial "
            "into a named path plus the pane that governs it. Approve in System Settings."
        ),
        "binary_to_add": [
            {"label": label, "path": str(path) if path else None}
            for label, path in fda_candidates()
        ],
    }


# ------------------------------------------------------------ the dashboard toggle
class PermissionProbe:
    """Durable on/off switch for "attempt access so the user can approve it".

    The switch is persistent because a reboot must not silently turn it back off.
    When it is on, ``run()`` actually attempts each protected location, so whatever
    macOS denies becomes a concrete, listed item the console can point at.

    What flipping it on does *not* do is raise an approval dialog. macOS only shows
    a TCC prompt for a GUI app in a user session; a launchd agent such as this one is
    denied silently. The toggle therefore probes and reports, then opens the pane
    that governs each denial so a human can approve it there.
    """

    def __init__(self, state_path: Path | None = None) -> None:
        self.state_path = state_path
        self._lock = threading.Lock()
        self.enabled = self._load()
        self.last_result: dict[str, Any] | None = None

    def _load(self) -> bool:
        if self.state_path is None or not self.state_path.exists():
            return False
        try:
            return bool(json.loads(self.state_path.read_text("utf-8")).get("enabled"))
        except (OSError, json.JSONDecodeError, AttributeError):
            log.warning("permission probe state unreadable; defaulting to off")
            return False

    def _save(self) -> None:
        if self.state_path is None:
            return
        try:
            ensure_private_dir(self.state_path.parent)
            atomic_write_json(self.state_path, {"enabled": self.enabled, "at": _timestamp()})
        except OSError:
            log.warning("permission probe state write failed")

    def set_enabled(self, enabled: bool) -> bool:
        with self._lock:
            self.enabled = enabled
            self._save()
        log.info("permission probe toggled", extra={"detail": "on" if enabled else "off"})
        return self.enabled

    def run(self) -> dict[str, Any]:
        """Probe now. Used whether or not the toggle is on, so Poke can ask anytime."""
        result = probe_features()
        result["probe_enabled"] = self.enabled
        self.last_result = result
        log.info(
            "permission probe run",
            extra={
                "detail": f"denied={result['denied_count']} readable={result['readable_count']}"
            },
        )
        return result

    def refresh_if_stale(self, max_age: float = 900.0) -> dict[str, Any] | None:
        """Re-probe when the cached answer is old enough to be worth doubting.

        Done lazily on page load rather than on a timer thread: a poll that nobody
        looks at is a cost with no benefit, and this keeps the "on" toggle honest
        without a background thread whose only job is to burn CPU.
        """
        if not self.enabled:
            return self.last_result
        last = self.last_result
        if last is not None:
            try:
                age = time.time() - time.mktime(
                    time.strptime(last["probed_at"], "%Y-%m-%dT%H:%M:%S%z")
                )
            except (KeyError, ValueError):
                age = max_age + 1.0  # unparseable means "stale", not "never refresh"
            if age < max_age:
                return last
        return self.run()

    def run_and_open(self) -> dict[str, Any]:
        """Probe, then open the pane governing each denial, capped so it stays civil.

        Two panes maximum: Full Disk Access covers the Library items, Files and
        Folders covers Desktop/Documents/Downloads. Opening all five would just
        thrash System Settings.
        """
        result = self.run()
        wanted = [p for p in result["panes_needed"] if p in PANE_URLS]
        for kind in wanted[:2]:
            ok, detail = _open(PANE_URLS[kind])
            result.setdefault("opened_panes", []).append(
                {"permission": kind, "pane": PANE_TITLES[kind], "opened": ok, "detail": detail}
            )
            time.sleep(0.4)
        result["opened_panes"] = result.get("opened_panes", [])
        return result


# ------------------------------------------------- permissions for our own software
# The binaries this project actually runs, as TCC records them. The gateway's entry is
# its resolved interpreter, because a bare interpreter has no app-bundle identity.
OUR_BINARIES: tuple[tuple[str, str | None], ...] = (
    ("gateway (this server)", _interpreter_path()),
    ("tunnel (node)", "/usr/local/bin/node"),
    ("GUI control (CuaDriver.app)", "com.trycua.driver"),
)

# The permissions Poke needs to actually drive this Mac, as opposed to merely read files.
GUI_SERVICES = ("kTCCServiceAccessibility", "kTCCServiceScreenCapture")


def grants_report() -> dict[str, Any]:
    """Per-binary, per-service grant status, read from the live TCC access table.

    Authoritative where it can be: the table records an explicit 0 or 2 per client.
    A service with no row at all is reported as ``missing`` rather than denied,
    because "never asked" and "said no" lead to different fixes.
    """
    grants = tcc_grants()
    if grants is None:
        return {
            "readable": False,
            "processes": [
                {"label": label, "client": client, "readable": False, "grants": {}}
                for label, client in OUR_BINARIES
            ],
            "note": (
                "TCC.db could not be read, so no per-process status is available. Run "
                "macos_permissions() for the answer this process can see about itself."
            ),
        }

    try:
        con = sqlite3.connect(f"file:{TCC_DB}?immutable=1&mode=ro", uri=True)
        try:
            rows = con.execute("select service, client, auth_value from access").fetchall()
        finally:
            con.close()
    except (sqlite3.Error, OSError) as exc:
        return {"readable": False, "processes": [], "error": f"{type(exc).__name__}: {exc}"}

    by_client: dict[str, dict[str, int]] = {}
    for service, client, auth_value in rows:
        by_client.setdefault(client, {})[service] = auth_value

    processes: list[dict[str, Any]] = []
    for label, client in OUR_BINARIES:
        if client is None:
            processes.append({"label": label, "client": None, "readable": True, "grants": {}})
            continue
        recorded = by_client.get(client, {})
        entry: dict[str, Any] = {"label": label, "client": client, "readable": True, "grants": {}}
        for service, name in TCC_SERVICES.items():
            auth_value = recorded.get(service)
            if auth_value is None:
                state = "missing"
            elif auth_value == _AUTH_ALLOWED:
                state = "granted"
            else:
                state = "denied"
            entry["grants"][name] = {"service": service, "state": state, "auth_value": auth_value}
        processes.append(entry)

    return {
        "readable": True,
        "source": "TCC.db access table (authoritative)",
        "processes": processes,
        "gui_ready": all(
            g["state"] == "granted"
            for proc in processes
            if proc["client"]
            for name, g in proc["grants"].items()
            if g["service"] in GUI_SERVICES
        ),
    }


def _access_attempts() -> dict[str, Any]:
    """Ask macOS for the GUI permissions, and report exactly what it did.

    Only calls that are *proven safe in a launchd context* are made here. That rules
    out the most obvious one: ``AXIsProcessTrustedWithOptions`` with the prompt option
    **segfaults** when there is no window server session. Verified on this host by
    running it from a throwaway LaunchAgent -- it builds the options dictionary fine and
    dies inside the call, taking the whole process with it. An earlier version of this
    function called it, and a single dashboard button press SIGSEGV'd the gateway.

    So the prompt APIs are not the answer to "let our software ask for permissions".
    They cannot prompt from launchd even when they survive. ``cua-driver permissions
    grant`` is, because CuaDriver.app is a real GUI app and the request is attributed
    to it. See :func:`request_our_permissions`.
    """
    out: dict[str, Any] = {"before": {}, "after": {}, "asked": []}
    try:
        ax = ctypes.cdll.LoadLibrary(
            "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices"
        )
        cg = ctypes.cdll.LoadLibrary(
            "/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics"
        )
    except OSError as exc:
        return {"available": False, "error": f"framework load failed: {exc}", "asked": []}

    # Query-only variants. Both verified safe under launchd.
    try:
        ax.AXIsProcessTrusted.restype = ctypes.c_bool
        out["before"]["accessibility"] = bool(ax.AXIsProcessTrusted())
        cg.CGPreflightScreenCaptureAccess.restype = ctypes.c_bool
        out["before"]["screen_recording"] = bool(cg.CGPreflightScreenCaptureAccess())
    except (AttributeError, OSError) as exc:
        return {"available": False, "error": f"query failed: {exc}", "asked": []}

    # CGRequestScreenCaptureAccess is the documented "please grant this" call and, unlike
    # the AX variant, survives a headless session. It still cannot display a dialog here.
    try:
        cg.CGRequestScreenCaptureAccess.restype = ctypes.c_int
        out["screen_capture_request_returned"] = int(cg.CGRequestScreenCaptureAccess())
        out["asked"].append("CGRequestScreenCaptureAccess")
    except (AttributeError, OSError) as exc:
        out["screen_capture_request_error"] = f"{type(exc).__name__}: {exc}"

    try:
        out["after"]["accessibility"] = bool(ax.AXIsProcessTrusted())
        out["after"]["screen_recording"] = bool(cg.CGPreflightScreenCaptureAccess())
    except (AttributeError, OSError) as exc:  # pragma: no cover
        out["after_error"] = str(exc)

    out["available"] = True
    out["granted_by_prompt"] = bool(
        out["after"].get("accessibility") and out["after"].get("screen_recording")
    )
    out["ax_prompt_not_called"] = (
        "AXIsProcessTrustedWithOptions(kAXTrustedCheckOptionPrompt) is deliberately not "
        "called: it segfaults without a window server session, which this server never "
        "has. It would crash the gateway rather than grant anything."
    )
    if not out["granted_by_prompt"]:
        out["explanation"] = (
            "The safe request API was called and macOS declined without showing a dialog. "
            "That is expected, not a failure: macOS only raises a TCC prompt for a GUI app "
            "in a user session, and this server runs under launchd. Approval has to happen "
            "in System Settings, or through cua-driver permissions grant, which is "
            "attributed to CuaDriver.app and does prompt."
        )
    return out


def request_our_permissions(
    *, run_driver_grant: bool = True, open_panes: bool = True
) -> dict[str, Any]:
    """Everything that can legitimately be done to grant this project's own binaries.

    In order: ask via the documented APIs, run cua-driver's own grant flow (which does
    produce real dialogs, because CuaDriver.app has a bundle identity), reveal the
    binary in Finder, and open the governing System Settings pane.

    What it will never do is write to TCC.db. That is a security bypass, it needs SIP
    disabled, and a gateway that edits its own permission database is not a gateway
    anyone should trust with a shell.
    """
    report = grants_report()
    attempted = _access_attempts()

    driver: dict[str, Any] = {"requested": run_driver_grant}
    if run_driver_grant:
        ok, detail = _run_driver_grant()
        driver.update({"ok": ok, "detail": detail})

    missing: list[dict[str, Any]] = []
    for proc in report.get("processes", []):
        for name, entry in proc.get("grants", {}).items():
            if entry["state"] != "granted":
                missing.append(
                    {
                        "process": proc["label"],
                        "client": proc["client"],
                        "permission": name,
                        "state": entry["state"],
                    }
                )

    # A bare "open System Settings" is only half a next step: the user still needs to
    # know *which* binary the "+" button should add. Reveal the first denied one.
    revealed: dict[str, Any] | None = None
    for entry in missing:
        client = entry.get("client")
        if not client or not Path(client).exists():
            continue
        revealed = reveal(Path(client))
        break

    panes: list[dict[str, Any]] = []
    if open_panes:
        # Keys here are permission *names* ("accessibility"), not the TCC service
        # identifiers in GUI_SERVICES. Comparing the two silently opened nothing.
        wanted = sorted(
            {
                _SERVICE_PANE[entry["permission"]]
                for entry in missing
                if entry["permission"] in _SERVICE_PANE and entry["state"] == "denied"
            }
        )
        for kind in wanted[:2]:
            ok, detail = _open(PANE_URLS[kind])
            panes.append(
                {"permission": kind, "pane": PANE_TITLES[kind], "opened": ok, "detail": detail}
            )
            time.sleep(0.4)

    log.info(
        "requested permissions for our own binaries",
        extra={"detail": f"missing={len(missing)}"},
    )

    return {
        "attempted": attempted,
        "driver_grant": driver,
        "report": report,
        "missing": missing,
        "revealed_in_finder": revealed,
        "binaries_to_add": [
            {
                "process": entry["process"],
                "path": entry["client"],
                "permission": entry["permission"],
            }
            for entry in missing
            if entry["state"] == "denied" and entry["client"]
        ],
        "panes_opened": panes,
        "can_self_grant": False,
        "why_not": (
            "No code can grant a TCC permission. macOS exposes no grant API and no CLI "
            "(tccutil only resets), and the access table is SIP-protected. The documented "
            "prompt APIs were called above and macOS declined without a dialog, because "
            "prompts require a GUI session and this server runs under launchd. What is "
            "left is the human step: the pane is open and the binary is revealed."
        ),
        "next_step": (
            "In System Settings, click '+' and add the binary listed under report. "
            "Cmd+Shift+G types a path. Adding CuaDriver.app is the robust choice: it is a "
            "signed bundle, so its grant survives upgrades. The gateway's interpreter is a "
            "versioned uv path, so a Python upgrade silently loses its grant."
        ),
    }


# ------------------------------------------------------------ prompt helper app
# A GUI-session app bundle is the only thing macOS will raise a TCC prompt for. The
# gateway cannot be one: it is a bare interpreter under launchd, and calling
# AXIsProcessTrustedWithOptions from there segfaults (verified on this host). So the
# prompts are raised by this small signed bundle instead, launched via `open`.
HELPER_BUNDLE_ID = "local.fobridge.gate.permissions"
HELPER_APP_NAME = "Better Poke Gate Permissions.app"
HELPER_SRC = Path(__file__).resolve().parents[2] / "native" / "permissions_helper"
HELPER_SUPPORT = Path.home() / "Library/Application Support" / HELPER_BUNDLE_ID
HELPER_EXECUTABLE = "PermissionsHelper"

# name -> (TCC service, whether macOS has a prompt API for it, helper calls what)
PROMPTABLE: dict[str, tuple[str, bool]] = {
    "accessibility": ("kTCCServiceAccessibility", True),
    "screen_recording": ("kTCCServiceScreenCapture", True),
    "full_disk_access": ("kTCCServiceSystemPolicyAllFiles", False),
}

# `tccutil reset` wants the service name, which is not the same string as the TCC
# service identifier used in the access table.
RESET_SERVICE = {
    "accessibility": "Accessibility",
    "screen_recording": "ScreenCapture",
    "full_disk_access": "SystemPolicyAllFiles",
}


def helper_app_path(install_dir: Path | None = None) -> Path:
    """Where the helper lives.

    It must be a path LaunchServices can resolve, not somewhere ephemeral: `tccutil
    reset` looks the bundle up by id and fails with OSStatus -10814 if it cannot.
    """
    base = install_dir or (Path.home() / "Applications")
    return base / HELPER_APP_NAME


def build_helper(install_dir: Path | None = None, *, force: bool = False) -> Path:
    """Compile and ad-hoc sign the prompt helper. Idempotent unless ``force``.

    The signature is not optional: an unsigned binary gets no TCC identity, and macOS
    then denies every prompt silently. Re-signing on every build matters too, because
    touching a signed bundle invalidates its signature.
    """
    app = helper_app_path(install_dir)
    executable = app / "Contents" / "MacOS" / "PermissionsHelper"
    source = HELPER_SRC / "main.m"

    if not force and executable.exists() and executable.stat().st_mtime >= source.stat().st_mtime:
        return app

    if not source.exists():
        raise FileNotFoundError(f"helper source missing: {source}")
    clang = shutil.which("clang")
    if not clang:
        raise RuntimeError("clang not found; install the Xcode Command Line Tools")

    contents = app / "Contents"
    (contents / "MacOS").mkdir(parents=True, exist_ok=True)
    import shutil as _shutil

    _shutil.copy(HELPER_SRC / "Info.plist", contents / "Info.plist")

    completed = subprocess.run(
        [
            clang,
            "-fobjc-arc",
            "-framework",
            "Cocoa",
            "-framework",
            "ApplicationServices",
            "-framework",
            "CoreGraphics",
            "-o",
            str(executable),
            str(source),
        ],
        capture_output=True,
        text=True,
        timeout=180,
        check=False,
    )
    if completed.returncode != 0:
        raise RuntimeError(f"helper build failed: {completed.stderr.strip()[:400]}")

    # --force because the bundle contents just changed; --deep for nested helpers.
    signed = subprocess.run(
        ["/usr/bin/codesign", "--force", "--deep", "--sign", "-", str(app)],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    if signed.returncode != 0:
        raise RuntimeError(f"helper signing failed: {signed.stderr.strip()[:400]}")

    # Register with LaunchServices so `open` finds it and `tccutil` can resolve its id.
    lsregister = (
        "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework"
        "/Support/lsregister"
    )
    if Path(lsregister).exists():
        subprocess.run([lsregister, "-f", str(app)], capture_output=True, timeout=60, check=False)

    log.info("permission helper built", extra={"detail": str(app)})
    return app


def _helper_result_path() -> Path:
    return HELPER_SUPPORT / "last-request.json"


def _kill_stale_helpers() -> int:
    """Kill helper instances left over from an earlier request.

    Two reasons this matters. A surviving instance still polls for 120s and will
    overwrite last-request.json, so a fresh request could read the previous one's answer.
    And LaunchServices intermittently refuses to relaunch an app it believes is already
    running, failing with -1719/-1712 -- which surfaced as "No prompt" with no usable
    cause. Clearing them first avoids both.
    """
    try:
        completed = subprocess.run(
            ["/usr/bin/pkill", "-f", HELPER_EXECUTABLE],
            capture_output=True,
            timeout=15,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return 0
    if completed.returncode == 0:
        time.sleep(0.5)
    return completed.returncode


def _launch_helper(app: Path, attempts: int = 2) -> tuple[bool, str]:
    """`open` the helper so LaunchServices gives it a GUI session.

    ``-n`` forces a new instance, which is what we want: the helper is a one-shot that
    writes a result file, so activating a stale one would give us the previous answer.
    Retried once because LaunchServices is occasionally flaky about relaunching.
    """
    last: tuple[bool, str] = (False, "not attempted")
    for attempt in range(attempts):
        ok, detail = _open("-n", str(app))
        if ok:
            return True, detail
        last = (ok, detail)
        if attempt + 1 < attempts:
            _kill_stale_helpers()
            time.sleep(0.5)
    return last


def _read_helper_result() -> dict[str, Any] | None:
    try:
        return json.loads(_helper_result_path().read_text("utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def request_permission(
    kind: str, *, install_dir: Path | None = None, timeout: float = 150.0
) -> dict[str, Any]:
    """Raise the real macOS prompt for ``kind`` and wait for the human's answer.

    Builds the helper, clears any stale answer, `open`s it so LaunchServices gives it a
    GUI session, then polls for what the user decided. The prompt itself is macOS's;
    this only creates the conditions under which macOS is willing to show it.
    """
    if kind not in PROMPTABLE:
        raise ValueError(f"kind must be one of {sorted(PROMPTABLE)}, got {kind!r}")
    _service, has_prompt = PROMPTABLE[kind]
    if not has_prompt:
        return {
            "kind": kind,
            "prompted": False,
            "granted": None,
            "reason": (
                "macOS has no prompt API for Full Disk Access. There is no "
                "NSFullDiskAccessUsageDescription and no request call; the only way in is "
                "the '+' button in System Settings. Opening the pane instead."
            ),
            "pane": "full_disk_access",
        }

    # Already granted means there is nothing to ask about. Saying so beats flashing a
    # dialog at the operator for a permission macOS has already decided.
    before = helper_grants()["grants"].get(kind, "unknown")
    if before == "granted":
        return {
            "kind": kind,
            "prompted": False,
            "granted": True,
            "recorded": "granted",
            "reason": "already granted, so there is nothing for macOS to ask about",
        }

    app = build_helper(install_dir)
    # Clear the previous answer so a stale file cannot be mistaken for a fresh one.
    HELPER_SUPPORT.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileNotFoundError):
        _helper_result_path().unlink()

    _kill_stale_helpers()
    ok, detail = _launch_helper(app)
    if not ok:
        return {"kind": kind, "prompted": False, "granted": None, "error": detail}

    deadline = time.time() + timeout
    decided_early = False
    result: dict[str, Any] | None = None
    while time.time() < deadline:
        time.sleep(1.0)
        # Watch the authoritative record rather than only the helper. The helper's
        # AXIsProcessTrusted() lags the real decision by minutes on this host, so waiting
        # on its report alone left the console claiming to be waiting long after macOS had
        # granted the permission.
        if helper_grants()["grants"].get(kind) == "granted":
            decided_early = True
            break
        result = _read_helper_result()
        if result is None:
            continue
        if result.get("state") in {"settled", "timed_out"}:
            break
    else:
        result = None

    outcome = result or {}
    if decided_early:
        outcome = {**outcome, "state": "settled", "decided_by": "TCC access table"}

    # The helper's own report is only a hint about *its own* view of the world. The
    # authoritative answer is the TCC access table, which is what macOS actually decided.
    # These disagree in practice: on this host a user clicked Allow a few seconds after the
    # helper gave up polling, so it wrote "timed_out, accessibility: false" while the grant
    # was in fact recorded. Believe the table.
    recorded = helper_grants()["grants"].get(kind, "unknown")
    granted = {"granted": True, "denied": False}.get(recorded)

    log.info(
        "permission prompt finished",
        extra={"detail": f"{kind}: helper={outcome.get('state', 'no answer')} tcc={recorded}"},
    )
    return {
        "kind": kind,
        "prompted": True,
        "helper": str(app),
        "bundle_id": HELPER_BUNDLE_ID,
        "state": outcome.get("state", "no_answer"),
        # From TCC.db, not from the helper.
        "granted": granted,
        "recorded": recorded,
        "helper_saw": outcome.get(kind),
        "helper_disagreed": outcome.get(kind) is not None
        and granted is not None
        and outcome.get(kind) != granted,
        "seconds": outcome.get("seconds"),
        "timed_out": outcome.get("state") == "timed_out" and granted is not True,
    }


def revoke_permission(kind: str) -> dict[str, Any]:
    """Take a grant back with ``tccutil reset``.

    This is the supported way to undo a grant: it removes the decision, so macOS will
    prompt again next time. It is not a bypass -- it can only remove, never add.
    """
    if kind not in PROMPTABLE:
        raise ValueError(f"kind must be one of {sorted(PROMPTABLE)}, got {kind!r}")
    service = RESET_SERVICE[kind]
    completed = subprocess.run(
        ["/usr/bin/tccutil", "reset", service, HELPER_BUNDLE_ID],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    stderr = (completed.stderr or "").strip()
    ok = completed.returncode == 0 and not stderr
    detail = stderr[:200] if stderr else "reset"
    log.info("permission revoked", extra={"detail": f"{kind} ({service}): {detail}"})
    return {
        "kind": kind,
        "service": service,
        "bundle_id": HELPER_BUNDLE_ID,
        "revoked": ok,
        "detail": detail,
        "note": (
            "tccutil removes the decision, it never adds one. macOS will prompt again "
            "the next time this permission is used."
        ),
    }


def gui_session_available() -> dict[str, Any]:
    """Can a helper app actually be given a GUI session right now?

    Worth reporting rather than assuming: with nobody logged in at the console,
    LaunchServices will not hand the helper a GUI session, the prompt will not appear, and
    the request will time out after a long silence. Saying so up front beats that.

    Deliberately does *not* trust ``stat /dev/console``. On this machine it reports root
    while Finder, Dock, WindowServer and an Aqua session are all demonstrably running --
    a user who is logged in but whose console ownership has changed, and it would have
    wrongly told the operator no prompt could appear. When the signals disagree the answer
    is "unknown", never "no".
    """

    def _running(name: str) -> bool:
        try:
            return (
                subprocess.run(
                    ["/usr/bin/pgrep", "-x", name], capture_output=True, timeout=10, check=False
                ).returncode
                == 0
            )
        except (OSError, subprocess.TimeoutExpired):
            return False

    window_server = _running("WindowServer")
    aqua = False
    try:
        printed = subprocess.run(
            ["/bin/launchctl", "print", f"gui/{os.getuid()}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        aqua = "com.apple.Aqua" in printed.stdout
    except (OSError, subprocess.TimeoutExpired):
        pass

    if window_server and aqua:
        available: bool | None = True
    elif not window_server:
        available = False
    else:
        available = None  # a window server but no Aqua session: genuinely unclear

    return {
        "window_server": window_server,
        "aqua_session": aqua,
        "prompts_can_appear": available,
        "note": (
            None
            if available is True
            else (
                "No GUI session, so macOS cannot show a permission dialog. Log in at the "
                "console first; a launchd-only session cannot raise a TCC prompt."
                if available is False
                else "A window server is running but no Aqua session was found. A prompt "
                "may or may not appear; the request will say what happened either way."
            )
        ),
    }


def helper_grants() -> dict[str, Any]:
    """Grant state of the prompt helper bundle, read from the live access table."""
    grants = tcc_grants()
    readable = grants is not None
    state: dict[str, str] = {}
    if readable:
        try:
            con = sqlite3.connect(f"file:{TCC_DB}?immutable=1&mode=ro", uri=True)
            try:
                rows = con.execute(
                    "select service, auth_value from access where client = ?",
                    (HELPER_BUNDLE_ID,),
                ).fetchall()
            finally:
                con.close()
        except (sqlite3.Error, OSError):
            rows = []
            readable = False
        recorded = dict(rows)
        for kind, (service, _promptable) in PROMPTABLE.items():
            value = recorded.get(service)
            state[kind] = "missing" if value is None else ("granted" if value == 2 else "denied")
    else:
        state = dict.fromkeys(PROMPTABLE, "unknown")

    return {
        "bundle_id": HELPER_BUNDLE_ID,
        "readable": readable,
        "grants": state,
        "app": str(helper_app_path()),
        "built": helper_app_path().exists(),
        "promptable": {kind: prompt for kind, (_svc, prompt) in PROMPTABLE.items()},
    }


class BackgroundRequest:
    """Run a slow permission action off the request path and report on it afterwards.

    Raising a macOS prompt means waiting for a human to click Allow, which can be a minute
    or more. Doing that inside the request handler makes the console page hang on "loading"
    for the whole wait, which is indistinguishable from a broken console. So the work moves
    to a daemon thread and the page polls.

    Only one runs at a time. A second request while one is pending is refused rather than
    queued: two dialogs at once is confusing, and the state model here tracks one outcome.
    """

    def __init__(self) -> None:
        # RLock, not Lock: status() reads pending() while already holding the lock, and a
        # plain Lock is not reentrant, so that self-deadlocked.
        self._lock = threading.RLock()
        self.task: str | None = None
        self.kind: str | None = None
        self.started_at: float | None = None
        self.result: dict[str, Any] | None = None
        self.error: str | None = None

    @property
    def pending(self) -> bool:
        with self._lock:
            return self.task is not None and self.result is None and self.error is None

    def start(self, task: str, kind: str, work: Callable[[], dict[str, Any]]) -> bool:
        """Kick off ``work`` on a background thread. False if one is already running."""
        with self._lock:
            if self.task is not None and self.result is None and self.error is None:
                return False
            self.task = task
            self.kind = kind
            self.started_at = time.time()
            self.result = None
            self.error = None

        def run() -> None:
            try:
                outcome = work()
            except Exception as exc:
                with self._lock:
                    self.error = f"{type(exc).__name__}: {exc}"[:300]
                    log.warning("permission background task failed", extra={"detail": kind})
                return
            with self._lock:
                self.result = outcome
            log.info("permission background task finished", extra={"detail": kind})

        threading.Thread(target=run, name=f"perm-{task}-{kind}", daemon=True).start()
        return True

    def status(self) -> dict[str, Any]:
        """What to tell the page. Cheap, so safe to poll."""
        with self._lock:
            elapsed = (time.time() - self.started_at) if self.started_at else None
            return {
                "pending": self.pending,
                "task": self.task,
                "kind": self.kind,
                "elapsed_seconds": round(elapsed) if elapsed else None,
                "result": self.result,
                "error": self.error,
                "hint": (
                    "Click Allow or Not Now in the macOS dialog. This page updates itself."
                    if self.pending
                    else None
                ),
            }


# ------------------------------------------------------- headless audit
def audit_permissions() -> dict[str, Any]:
    """Read-only audit of every permission this project relies on. For headless use.

    This is the part of "run headless" that software can actually do: look, report, and
    warn. It cannot prompt (that needs a GUI session and a human) and cannot grant
    (macOS has no grant API). It runs at gateway startup and inside every health check,
    so a silently-lost grant -- a Python upgrade moves the versioned uv interpreter to a
    new TCC identity -- is visible without anyone manually probing.

    Never raises, never prompts, never writes to TCC. Anything it cannot determine is
    reported as unknown rather than guessed.
    """
    try:
        return _audit_permissions()
    except Exception as exc:  # pragma: no cover - defensive; an audit must not crash boot
        log.warning("permission audit failed", extra={"detail": f"{type(exc).__name__}: {exc}"})
        return {
            "ok": True,
            "summary": "permission audit could not run; see the server log",
            "gateway": {},
            "helper": {},
            "gui_session": {},
            "warnings": [],
            "attention": [],
            "error": f"{type(exc).__name__}: {exc}"[:200],
        }


def _audit_permissions() -> dict[str, Any]:
    grants = tcc_grants()
    helper = helper_grants()
    session = gui_session_available()

    gateway: dict[str, str] = {}
    warnings: list[str] = []
    attention: list[str] = []

    if grants is None:
        # TCC.db unreadable. That is itself the FDA test failing open: reading it
        # requires the grant, so this usually means Full Disk Access is absent -- but
        # "usually" is not evidence, so unknown, not denied.
        gateway["full_disk_access"] = "unknown"
        attention.append(
            "TCC.db could not be read, so the gateway's own Full Disk Access grant is "
            "unknown. Confirm in System Settings if file tools start failing on "
            "protected paths."
        )
    else:
        state = grants["grants"].get("full_disk_access", {}).get("granted")
        gateway["full_disk_access"] = (
            "granted" if state is True else ("denied" if state is False else "unknown")
        )
        if gateway["full_disk_access"] == "denied":
            warnings.append(
                "Full Disk Access is DENIED for the gateway interpreter "
                f"({grants['interpreter']}). File tools will fail on TCC-protected paths. "
                "Re-add the current interpreter in System Settings > Privacy & Security > "
                "Full Disk Access."
            )

    for kind in ("accessibility", "screen_recording"):
        state = helper["grants"].get(kind, "unknown")
        if state != "granted":
            attention.append(
                f"Helper {kind.replace('_', ' ')} is {state}. Nothing consumes it today -- "
                "GUI control goes through CuaDriver.app, which holds its own grants -- so "
                "this blocks nothing. Request it from /permissions if you want the "
                "capability banked. Note: ad-hoc helper grants do not survive a reboot "
                "(verified: AX/screen rows were gone afterwards while FDA survived), so "
                "re-request after restarting."
            )

    if not session.get("prompts_can_appear"):
        attention.append(
            "No GUI session, so a permission prompt cannot appear right now. "
            "Requesting one would wait out its timeout. Log in at the console first."
        )

    ok = not warnings
    helper_states = "/".join(
        str(helper["grants"].get(k, "?")) for k in ("accessibility", "screen_recording")
    )
    parts = [
        "gateway Full Disk Access: " + gateway.get("full_disk_access", "unknown"),
        "helper accessibility/screen: " + helper_states,
    ]
    return {
        "ok": ok,
        "summary": "; ".join(parts),
        "gateway": gateway,
        "helper": helper["grants"],
        "helper_app": helper["app"],
        "gui_session": {
            "prompts_can_appear": session.get("prompts_can_appear"),
            "window_server": session.get("window_server"),
            "aqua_session": session.get("aqua_session"),
        },
        "warnings": warnings,
        "attention": attention,
    }
