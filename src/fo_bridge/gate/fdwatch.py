"""File-descriptor accounting.

The incident this measures is documented in ``docs/incident-502-emfile.md``: a 502 from the
tunnel, with ``socket.accept()`` failing with ``EMFILE`` in the gateway's own log. The
measured cause was not a leak.

* **The soft limit was 256.** macOS's launchd grants GUI user agents a soft ``maxfiles``
  of 256 while the hard limit is ~1 billion. 256 is a grant, not a kernel ceiling, and it
  is far too low for a server that spawns jobs, PTYs and log-tail readers. Fifteen jobs
  plus one PTY was measured at 65 descriptors; ``max_concurrent_jobs`` is 32.
* **Descriptors were returned correctly.** Measured across three waves of 15 jobs plus a
  PTY each: 65 while running, 5 when done, 4 after shutdown -- exactly baseline. No leak.

So the fix was one line in each plist, and this module exists to make the distinction
visible rather than assumed again.
"""

from __future__ import annotations

import os
import resource
from typing import Any

from .logging_setup import get_logger

log = get_logger(__name__)

# Above this fraction of the soft limit, the next few opens start failing with EMFILE.
WARN_FRACTION = 0.75

# macOS's launchd default for GUI user agents. Reported so the gap to the configured
# limit is visible rather than requiring the reader to know it.
LAUNCHD_DEFAULT_SOFT = 256

# The value set in both LaunchAgent plists' SoftResourceLimits/NumberOfFiles.
SERVICE_NOFILE = 102_400


def descriptor_limit() -> tuple[int, int]:
    """(soft, hard) ``RLIMIT_NOFILE``, with the infinity sentinels made readable."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft in (resource.RLIM_INFINITY, -1):
        soft = 1 << 30
    if hard in (resource.RLIM_INFINITY, -1):
        hard = 1 << 30
    return int(soft), int(hard)


def open_descriptors() -> int:
    """Count the descriptors this process holds.

    ``/dev/fd`` on macOS is a directory whose entries *are* the process's open
    descriptors, so counting them needs no privileges and is one syscall group. Falls back
    to probing descriptor numbers only where ``/dev/fd`` is missing.
    """
    try:
        return len(os.listdir("/dev/fd"))
    except OSError:
        return _count_by_probing()


def _count_by_probing() -> int:
    limit, _ = descriptor_limit()
    count = 0
    for fd in range(limit):
        try:
            os.fstat(fd)
        except OSError:
            continue
        count += 1
    return count


def snapshot() -> dict[str, Any]:
    """Current descriptor pressure, as something a health check or operator can read."""
    soft, hard = descriptor_limit()
    held = open_descriptors()
    ratio = (held / soft) if soft else 0.0
    snap: dict[str, Any] = {
        "open": held,
        "soft_limit": soft,
        "hard_limit": hard,
        "used_fraction": round(ratio, 4),
        "headroom": max(soft - held, 0),
        "at_risk": ratio >= WARN_FRACTION,
    }
    if soft <= LAUNCHD_DEFAULT_SOFT:
        snap["stuck_at_launchd_default"] = True
        snap["note"] = (
            f"{held} of {soft} descriptors. The soft limit is launchd's default and is far "
            "too low: accept() was failing with EMFILE here. Set "
            f"{SERVICE_NOFILE} in the plist's SoftResourceLimits/NumberOfFiles."
        )
    else:
        snap["stuck_at_launchd_default"] = False
        snap["note"] = (
            f"{held} of {soft} descriptors. The soft limit is a launchd grant, not a kernel "
            "ceiling; if open approaches it, descriptors are being held rather than leaked "
            "unless this number never falls back down."
        )
    return snap


def check() -> dict[str, Any]:
    """Health-check shape.

    Degraded when genuinely near exhaustion, and when still stuck at launchd's default --
    because that is the state this incident was found in, and a health check that stays
    green while the service is one burst away from EMFILE is not a health check.
    """
    snap = snapshot()
    stuck = snap.get("stuck_at_launchd_default", False)
    ok = not snap["at_risk"] and not stuck
    reason = None
    if stuck:
        reason = (
            "still on launchd's default 256-descriptor soft limit; accept() will start "
            "failing again under load"
        )
    elif snap["at_risk"]:
        reason = f"{snap['open']} of {snap['soft_limit']} descriptors in use"
    return {
        "ok": ok,
        "summary": (
            f"{snap['open']} open descriptors, {snap['soft_limit']} soft limit "
            f"({snap['used_fraction'] * 100:.1f}%)" + (f" — {reason}" if reason else "")
        ),
        "detail": snap,
    }


# The exact dict both LaunchAgent plists now carry. Kept here so the value used in a
# health message and the value in a plist cannot drift.
PLIST_SOFT_RESOURCE_LIMITS: dict[str, Any] = {
    "NumberOfFiles": SERVICE_NOFILE,
    "NumberOfProcesses": 2_048,
}
