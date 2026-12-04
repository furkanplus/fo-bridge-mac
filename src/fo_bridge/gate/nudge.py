"""Periodic "wake up" nudges sent from this Mac to Poke.

Poke sometimes goes quiet mid-task: it finishes a tool call, has nothing queued,
and drifts off. This sends Poke a short prompt on an interval so it keeps working
instead of idling.

Design decisions worth stating:

* **Off by default.** A nudge loop is a recurring cost against Poke's quota and a
  recurring message to a human, so it only runs when someone starts it.
* **Durable.** An enabled loop is persisted and resumed at startup, because the
  whole point is surviving Poke's attention span -- it should not die with the
  process.
* **Backs off on failure.** If Poke's API is failing or rate-limiting, the interval
  grows (up to ``max_backoff``) rather than hammering a broken endpoint.
* **Bounded.** Interval floor and ceiling, message length cap.
* **Stoppable three ways:** the ``poke_nudge_stop`` tool, the management console,
  or deleting the state file.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import ValidationError
from .logging_setup import get_logger
from .poke import PokeClient
from .storage import atomic_write_json, ensure_private_dir

log = get_logger(__name__)

MIN_INTERVAL_SECONDS = 60
MAX_INTERVAL_SECONDS = 6 * 3600
MAX_MESSAGE_CHARS = 1_000

DEFAULT_MESSAGE = (
    "Continue any in-progress work on this Mac. If a job is running, check it with "
    "list_jobs or get_job_status. If you started something and it finished, report "
    "the result. If there is genuinely nothing left to do, say so plainly and stop."
)


@dataclass(frozen=True, slots=True)
class NudgeSettings:
    enabled: bool = False
    interval_seconds: float = 300.0
    message: str = DEFAULT_MESSAGE


@dataclass
class _State:
    running: bool = False
    interval_seconds: float = 300.0
    message: str = DEFAULT_MESSAGE
    current_interval: float = 300.0
    sent: int = 0
    failures: int = 0
    consecutive_failures: int = 0
    last_sent_monotonic: float | None = None
    last_sent_wall: float | None = None
    last_error: str | None = None
    resume_error: str | None = None
    started_wall: float | None = None


class NudgeLoop:
    """Sends a message to Poke on an interval, on its own thread."""

    def __init__(
        self,
        client: PokeClient,
        state_path: Path | None = None,
        settings: NudgeSettings | None = None,
    ) -> None:
        self.client = client
        self.state_path = state_path
        self._lock = threading.RLock()
        self._wake = threading.Condition(self._lock)
        self._stop_flag = False
        self._thread: threading.Thread | None = None
        self.state = _State()
        if settings is not None:
            self.state.running = settings.enabled
            self.state.interval_seconds = settings.interval_seconds
            self.state.current_interval = settings.interval_seconds
            self.state.message = settings.message

    # -- validation -----------------------------------------------------
    @staticmethod
    def _validate(interval_seconds: float, message: str) -> tuple[float, str]:
        if interval_seconds < MIN_INTERVAL_SECONDS:
            raise ValidationError(
                f"interval must be at least {MIN_INTERVAL_SECONDS}s, got {interval_seconds:g}s",
                detail="Use a longer interval rather than nudging Poke in a tight loop.",
            )
        if interval_seconds > MAX_INTERVAL_SECONDS:
            raise ValidationError(
                f"interval must be at most {MAX_INTERVAL_SECONDS}s, got {interval_seconds:g}s"
            )
        text = (message or "").strip()
        if not text:
            raise ValidationError("message must not be empty")
        if len(text) > MAX_MESSAGE_CHARS:
            raise ValidationError(f"message must be <= {MAX_MESSAGE_CHARS} characters")
        return float(interval_seconds), text

    def note_resume_failure(self, reason: str) -> None:
        """Record that an enabled loop could not be resumed at startup.

        Kept separate from ``last_error`` (which tracks send failures) because it
        means wake-ups have *stopped entirely*, and must stay visible until the
        operator fixes it.
        """
        with self._lock:
            self.state.running = False
            self.state.resume_error = reason[:200]

    # -- persistence ----------------------------------------------------
    def _persist(self) -> None:
        if self.state_path is None:
            return
        try:
            ensure_private_dir(self.state_path.parent)
            atomic_write_json(
                self.state_path,
                {
                    "enabled": self.state.running,
                    "interval_seconds": self.state.interval_seconds,
                    "message": self.state.message,
                },
            )
        except OSError:
            log.warning("nudge state write failed", extra={"detail": str(self.state_path)})

    def load(self) -> NudgeSettings:
        """Load persisted settings. Does not start the loop; call start() for that."""
        if self.state_path is None or not self.state_path.exists():
            return NudgeSettings()
        try:
            import json

            data = json.loads(self.state_path.read_text("utf-8"))
        except (OSError, ValueError):
            log.warning(
                "nudge state unreadable; starting idle", extra={"detail": str(self.state_path)}
            )
            return NudgeSettings()
        enabled = bool(data.get("enabled"))
        interval = float(data.get("interval_seconds") or 300.0)
        message = str(data.get("message") or DEFAULT_MESSAGE)
        try:
            interval, message = self._validate(interval, message)
        except ValidationError:
            log.warning("nudge state invalid; starting idle")
            return NudgeSettings()
        with self._lock:
            self.state.running = enabled
            self.state.interval_seconds = interval
            self.state.current_interval = interval
            self.state.message = message
        return NudgeSettings(enabled=enabled, interval_seconds=interval, message=message)

    # -- control --------------------------------------------------------
    def start(self, interval_seconds: float = 300.0, message: str = "") -> dict[str, Any]:
        if not self.client.configured:
            raise ValidationError(
                "Poke notifications are not configured, so a nudge cannot be sent",
                detail="Set BPG_POKE_API_KEY, POKE_API_KEY, or run `poke login`.",
            )
        interval, text = self._validate(interval_seconds, message or DEFAULT_MESSAGE)

        with self._lock:
            self.state.running = True
            self.state.interval_seconds = interval
            self.state.current_interval = interval
            self.state.message = text
            self.state.started_wall = time.time()
            self.state.consecutive_failures = 0
            self._stop_flag = False
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(
                    target=self._run, name="bpg-poke-nudge", daemon=True
                )
                self._thread.start()
            self._wake.notify_all()
        self._persist()
        log.info(
            "nudge loop started",
            extra={"detail": f"every {interval:g}s: {text[:80]}"},
        )
        return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            was_running = self.state.running
            self.state.running = False
            self._stop_flag = True
            self._wake.notify_all()
        self._persist()
        log.info("nudge loop stopped", extra={"detail": f"was_running={was_running}"})
        status = self.status()
        status["was_running"] = was_running
        return status

    def send_now(self) -> dict[str, Any]:
        """Send one nudge immediately, without changing the schedule."""
        with self._lock:
            text = self.state.message
        self._deliver(text)
        return self.status()

    def shutdown(self) -> None:
        """Stop the worker thread without forgetting that the loop is enabled.

        Calling stop() here would persist ``enabled: false``, so a server restart
        would silently never resume the nudge -- which defeats the entire point of
        making it durable. The enabled flag is only cleared by an explicit stop().
        """
        with self._lock:
            self._stop_flag = True
            self._wake.notify_all()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    # -- worker ---------------------------------------------------------
    def _run(self) -> None:
        while True:
            with self._lock:
                if self._stop_flag or not self.state.running:
                    return
                wait_for = max(0.0, self.state.current_interval - self._elapsed())
            with self._wake:
                if self._stop_flag or not self.state.running:
                    return
                self._wake.wait(timeout=wait_for)
            with self._lock:
                if self._stop_flag or not self.state.running:
                    return
                text = self.state.message
            self._deliver(text)

    def _elapsed(self) -> float:
        base = getattr(self, "_current_base", None)
        if base is None:
            return self.state.interval_seconds
        return time.monotonic() - base

    def _deliver(self, text: str) -> None:
        try:
            self.client.send_message(text)
        except Exception as exc:
            with self._lock:
                self.state.failures += 1
                self.state.consecutive_failures += 1
                self.state.last_error = f"{type(exc).__name__}: {exc}"[:200]
            log.warning("nudge send failed", extra={"detail": str(exc)[:120]})
        else:
            with self._lock:
                self.state.sent += 1
                self.state.consecutive_failures = 0
                self.state.last_error = None
                self.state.last_sent_monotonic = time.monotonic()
                self.state.last_sent_wall = time.time()
            log.info("nudge sent", extra={"detail": text[:80]})
        with self._lock:
            self._current_base = time.monotonic()
            # Grow the interval while the API is unhappy so a broken or rate-limited
            # endpoint is not hammered. Applied here so send_now() backs off too.
            self.state.current_interval = min(
                self.state.interval_seconds * (2**self.state.consecutive_failures),
                MAX_INTERVAL_SECONDS,
            )

    # -- reporting ------------------------------------------------------
    def status(self) -> dict[str, Any]:
        with self._lock:
            since = (
                round(time.monotonic() - self.state.last_sent_monotonic, 1)
                if self.state.last_sent_monotonic
                else None
            )
            return {
                "running": self.state.running,
                "interval_seconds": self.state.interval_seconds,
                "effective_interval_seconds": round(self.state.current_interval, 1),
                "message": self.state.message,
                "sent": self.state.sent,
                "failures": self.state.failures,
                "consecutive_failures": self.state.consecutive_failures,
                "last_sent_ago_seconds": since,
                "last_error": self.state.last_error,
                "resume_error": self.state.resume_error,
                "min_interval_seconds": MIN_INTERVAL_SECONDS,
                "max_interval_seconds": MAX_INTERVAL_SECONDS,
                "note": (
                    "Each nudge is a message to Poke and counts against its quota. "
                    "Stop it with poke_nudge_stop or from the console."
                ),
            }
