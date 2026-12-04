"""Outbound Mac → Poke notifications.

The MCP tool surface is *inbound*: Poke calls us. This module covers the other
direction — the Mac initiates and Poke speaks — so a local script or a finished
job can push a message without waiting to be asked.

Endpoints (from the installed `poke` SDK, `Poke` class):

* ``POST {base}/inbound/api-message``  ``{"message": "..."}``
* ``POST {base}/api-keys/webhook``     create a webhook (condition/action)

Credential resolution, in order — mirroring poke-gate's ``resolvePokeToken`` so the
same login works for both:

1. ``BPG_POKE_API_KEY``
2. ``POKE_API_KEY``
3. ``token`` in ``~/.config/poke/credentials.json`` (the ``poke login`` session)

The token is only ever read, never logged, never returned by a tool, and never
written into job metadata.

Design notes:

* :class:`PokeNotifier` sends from a **queue on a background thread** so a slow or
  rate-limited API can never block a job reaper or an MCP response.
* Messages are rate limited (min interval + hourly cap) and bounded in size.
  Overflow is *dropped and counted*, not silently discarded.
* Sending is best-effort: a failure marks the job ``notified=False`` with a reason
  and never fails the job itself.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ExecutionError, NotFoundError, ValidationError
from .logging_setup import get_logger

log = get_logger(__name__)

DEFAULT_BASE_URL = "https://poke.com/api/v1"
MAX_MESSAGE_CHARS = 4_000

# Poke's 429 body is surfaced verbatim but capped, and never includes the token.
_ERROR_BODY_CAP = 200


@dataclass(frozen=True, slots=True)
class PokeSettings:
    """Resolved Poke notification settings. The token is never logged or returned."""

    api_key: str | None = None
    base_url: str = DEFAULT_BASE_URL
    credentials_path: Path | None = None
    enabled: bool = False
    source: str | None = None
    min_interval_seconds: float = 2.0
    max_per_hour: int = 60

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> PokeSettings:
        env = dict(os.environ if env is None else env)
        key: str | None = env.get("BPG_POKE_API_KEY") or env.get("POKE_API_KEY")
        source: str | None = "environment"
        creds_path: Path | None = None

        if not key:
            raw_path = env.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
            candidate = Path(raw_path) / "poke" / "credentials.json"
            creds_path = candidate
            key = _read_credential(candidate)
            source = "credentials file" if key else None

        return cls(
            api_key=key,
            base_url=env.get("BPG_POKE_API_BASE") or env.get("POKE_API") or DEFAULT_BASE_URL,
            credentials_path=creds_path,
            enabled=bool(key),
            source=source,
        )

    def public_summary(self) -> dict[str, Any]:
        """Safe for tools/health output: says whether a key exists, never what it is."""
        return {
            "enabled": self.enabled,
            "base_url": self.base_url,
            "credential_source": (
                "BPG_POKE_API_KEY"
                if os.environ.get("BPG_POKE_API_KEY")
                else (
                    "POKE_API_KEY"
                    if os.environ.get("POKE_API_KEY")
                    else ("poke credentials file" if self.enabled else None)
                )
            ),
            "min_interval_seconds": self.min_interval_seconds,
            "max_per_hour": self.max_per_hour,
        }


def _read_credential(path: Path) -> str | None:
    """Read the token from the poke credentials file, defensively."""
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text("utf-8"))
    except (OSError, json.JSONDecodeError):
        log.warning("poke credentials unreadable", extra={"detail": str(path)})
        return None
    token = data.get("token")
    return token if isinstance(token, str) and token else None


class PokeClient:
    """Minimal HTTP client for the Poke inbound-message endpoint."""

    def __init__(self, settings: PokeSettings, timeout: float = 15.0) -> None:
        self.settings = settings
        self.timeout = timeout

    @property
    def configured(self) -> bool:
        return bool(self.settings.api_key)

    def send_message(self, message: str) -> dict[str, Any]:
        """POST a message to Poke. Raises a :class:`GateError` subclass on refusal."""
        if not self.configured:
            raise NotFoundError(
                "Poke notifications are not configured",
                detail=(
                    "Set BPG_POKE_API_KEY (or POKE_API_KEY), or run `poke login` so "
                    f"{self.settings.credentials_path or '~/.config/poke/credentials.json'} exists."
                ),
            )
        text = (message or "").strip()
        if not text:
            raise ValidationError("message must not be empty")
        if len(text) > MAX_MESSAGE_CHARS:
            text = text[: MAX_MESSAGE_CHARS - 15].rstrip() + " …[truncated]"

        body = json.dumps({"message": text}).encode("utf-8")
        # Fixed https endpoint from config; no user input reaches the URL.
        request = urllib.request.Request(
            url=f"{self.settings.base_url.rstrip('/')}/inbound/api-message",
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.settings.api_key}",
                "Content-Type": "application/json",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                payload = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:_ERROR_BODY_CAP]
            raise _http_error(exc.code, detail) from exc
        except urllib.error.URLError as exc:
            raise ExecutionError(
                "could not reach the Poke API", detail=f"{type(exc.reason).__name__}: {exc.reason}"
            ) from exc
        except TimeoutError as exc:
            raise ExecutionError("Poke API timed out", detail=f"after {self.timeout}s") from exc

        try:
            decoded = json.loads(payload) if payload.strip() else {}
        except json.JSONDecodeError:
            decoded = {"raw": payload[:_ERROR_BODY_CAP]}
        return {"sent": True, "status": 200, "chars": len(text), "response": decoded}


def _http_error(code: int, detail: str) -> Exception:
    if code in (401, 403):
        return ExecutionError(
            f"Poke rejected the API key (HTTP {code})",
            detail="Check BPG_POKE_API_KEY, or create a key at https://poke.com/kitchen/api-keys",
        )
    if code == 429:
        return ExecutionError(
            "Poke rate limited this client (HTTP 429)",
            detail="Lower notification frequency; raise BPG_POKE_MAX_PER_HOUR only if needed.",
        )
    if code == 400:
        return ValidationError("Poke rejected the message", detail=detail)
    return ExecutionError(f"Poke API error (HTTP {code})", detail=detail)


# --------------------------------------------------------------------- notifier
@dataclass(slots=True)
class _Stats:
    sent: int = 0
    dropped_rate: int = 0
    failed: int = 0
    last_error: str | None = None
    last_sent_monotonic: float | None = None


class PokeNotifier:
    """Queue-based, rate-limited sender running off the request/job threads."""

    def __init__(self, client: PokeClient) -> None:
        self.client = client
        self._queue: deque[tuple[str, str]] = deque()  # (job_id, message)
        # Sends already popped from the queue but not yet finished; flush() must
        # wait on these too, otherwise it reports "done" while a POST is in flight.
        self._in_flight = 0
        self._lock = threading.Lock()
        self._wake = threading.Condition(self._lock)
        self._window_started = time.monotonic()
        self._window_count = 0
        self._last_sent = 0.0
        self._stopped = False
        self.stats = _Stats()
        self._thread = threading.Thread(target=self._run, name="bpg-poke-notifier", daemon=True)
        self._thread.start()

    # -- public API ----------------------------------------------------
    def notify(self, message: str, job_id: str | None = None) -> dict[str, Any]:
        """Enqueue a message. Returns immediately; never blocks the caller."""
        if not self.client.configured:
            raise NotFoundError(
                "Poke notifications are not configured",
                detail="Set BPG_POKE_API_KEY or POKE_API_KEY, or run `poke login`.",
            )
        with self._lock:
            if self._stopped:
                raise ExecutionError("notifier is shut down")
            self._queue.append((job_id or "-", message))
            self._wake.notify()
            pending = len(self._queue)
        log.info(
            "poke notification queued", extra={"job_id": job_id or "-", "detail": str(pending)}
        )
        return {"queued": True, "pending": pending}

    def flush(self, timeout: float = 10.0) -> bool:
        """Wait until the queue is empty *and* no send is in flight."""
        deadline = time.monotonic() + timeout
        with self._lock:
            while self._queue or self._in_flight:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self._wake.wait(timeout=min(remaining, 0.05))
            return True

    def shutdown(self, *, timeout: float = 5.0) -> None:
        with self._lock:
            self._stopped = True
            self._wake.notify_all()
        self._thread.join(timeout=timeout)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "configured": self.client.configured,
                "pending": len(self._queue),
                "sent": self.stats.sent,
                "dropped_rate_limited": self.stats.dropped_rate,
                "failed": self.stats.failed,
                "last_error": self.stats.last_error,
                "window_count": self._window_count,
            }

    # -- worker --------------------------------------------------------
    def _run(self) -> None:
        while True:
            with self._lock:
                while not self._queue and not self._stopped:
                    self._wake.wait(timeout=1.0)
                if self._stopped and not self._queue:
                    return
                if not self._queue:
                    continue
                job_id, message = self._queue.popleft()
                self._in_flight += 1

            delay = self._throttle_locked()
            if delay is None:
                # Over the hourly cap: counted as dropped, nothing sent.
                with self._lock:
                    self._in_flight -= 1
                    self._wake.notify_all()
                continue
            if delay > 0:
                time.sleep(delay)

            try:
                self.client.send_message(message)
            except Exception as exc:  # never let a notification kill the worker
                with self._lock:
                    self.stats.failed += 1
                    self.stats.last_error = f"{type(exc).__name__}: {exc}"[:200]
                log.warning(
                    "poke notification failed", extra={"job_id": job_id, "detail": str(exc)[:120]}
                )
            else:
                with self._lock:
                    self.stats.sent += 1
                    self._last_sent = time.monotonic()
                log.info("poke notification sent", extra={"job_id": job_id})
            finally:
                with self._lock:
                    self._in_flight -= 1
                    self._wake.notify_all()

    def _throttle_locked(self) -> float | None:
        """Apply the hourly cap and minimum gap. Caller holds the lock.

        Returns the number of seconds to wait before sending, or ``None`` when the
        hourly cap is exhausted and the message must be dropped. Drops are counted
        so they are visible rather than silently swallowed.
        """
        settings = self.client.settings
        now = time.monotonic()
        if now - self._window_started >= 3600:
            self._window_started = now
            self._window_count = 0

        if self._window_count >= settings.max_per_hour:
            self.stats.dropped_rate += 1
            log.warning(
                "poke notification dropped",
                extra={"detail": f"hourly cap {settings.max_per_hour} reached"},
            )
            return None

        self._window_count += 1
        gap = settings.min_interval_seconds - (now - self._last_sent)
        return max(0.0, gap)


def build_summary(
    *,
    job_id: str,
    command: str,
    state: str,
    exit_code: int | None,
    signal_name: str | None,
    duration_seconds: float | None,
    stdout: str = "",
    stderr: str = "",
    max_tail_lines: int = 15,
) -> str:
    """Build a self-sufficient completion message.

    Intent: receiving this should remove the need to call ``get_job_status``, so it
    carries the outcome *and* a bounded output tail, with the job id kept only as a
    handle for deeper inspection.
    """
    lines = [
        f"job {job_id} — {state}",
        f"command: {command[:200]}",
    ]
    outcome = []
    if exit_code is not None:
        outcome.append(f"exit={exit_code}")
    if signal_name:
        outcome.append(f"signal={signal_name}")
    if duration_seconds is not None:
        outcome.append(f"{duration_seconds:.1f}s")
    if outcome:
        lines.append("result: " + ", ".join(outcome))

    def _tail(text: str, label: str) -> None:
        rows = [row for row in text.strip().splitlines() if row.strip()]
        if not rows:
            return
        lines.append(f"{label} (last {min(len(rows), max_tail_lines)} lines):")
        lines.extend(rows[-max_tail_lines:])

    _tail(stdout, "stdout")
    _tail(stderr, "stderr")
    lines.append(f"(full output: get_job_status job_id={job_id})")
    return "\n".join(lines)
