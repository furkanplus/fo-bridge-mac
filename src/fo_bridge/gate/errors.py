"""Error types mapped to actionable, safe MCP tool errors."""

from __future__ import annotations


class GateError(Exception):
    """Base class. Messages must never contain secrets or credentials."""

    def __init__(self, message: str, *, detail: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail

    def to_dict(self) -> dict[str, str]:
        out = {"error": self.message}
        if self.detail:
            out["detail"] = self.detail
        return out


class ValidationError(GateError):
    """Bad arguments: timeout, signal, cwd, argv, pagination."""


class PolicyError(GateError):
    """Refused by policy (e.g. shell mode disabled). Always explains the fix."""


class PathNotAllowedError(GateError):
    """Resolved path escapes the configured allowed roots."""


class NotFoundError(GateError):
    """Unknown job, session, or path."""


class ConflictError(GateError):
    """Resource limit reached (concurrency, sessions)."""


class ExecutionError(GateError):
    """The child process could not be started."""


class TransportError(GateError):
    """Authentication/transport level refusal."""
