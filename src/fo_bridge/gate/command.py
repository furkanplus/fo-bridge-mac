"""Command construction: argv-first, shell opt-in, with transparent policy.

The safe primary form is an explicit argument vector. Shell execution exists but
must be requested explicitly (``shell=True``) and can be disabled entirely via
``allow_shell=False``; when disabled the refusal explains exactly how to proceed.
Nothing is ever silently dropped or rewritten.
"""

from __future__ import annotations

import os
import shlex
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from .config import Config
from .errors import PolicyError, ValidationError
from .paths import resolve_within

# Environment variables never passed to children: they carry the remote transport
# bearer token and other secrets, and leaking them into job output would be a
# credential disclosure.
SECRET_ENV_HINTS = (
    "BPG_HTTP_BEARER_TOKEN",
    "BPG_CONFIG",
)

# Signals a client may request explicitly.
ALLOWED_SIGNALS = {
    "TERM": 15,
    "SIGTERM": 15,
    "INT": 2,
    "SIGINT": 2,
    "HUP": 1,
    "SIGHUP": 1,
    "QUIT": 3,
    "SIGQUIT": 3,
    "KILL": 9,
    "SIGKILL": 9,
    "USR1": 10,
    "SIGUSR1": 10,
    "USR2": 12,
    "SIGUSR2": 12,
}


@dataclass(slots=True)
class CommandSpec:
    """A fully validated, ready-to-spawn command."""

    argv: list[str]
    shell: bool
    cwd: Path
    env: dict[str, str] = field(default_factory=dict)
    summary: str = ""

    @property
    def display(self) -> str:
        return self.summary or (self.argv[0] if self.argv else "")

    def to_record(self) -> dict[str, object]:
        return {
            "argv": self.argv,
            "shell": self.shell,
            "cwd": str(self.cwd),
            "summary": self.summary,
        }


def _sanitize_env(base: dict[str, str] | None, extra: dict[str, str] | None) -> dict[str, str]:
    env = dict(base if base is not None else os.environ)
    for key in SECRET_ENV_HINTS:
        env.pop(key, None)
    if extra:
        for key, value in extra.items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise ValidationError("env overrides must map str -> str")
            if key in SECRET_ENV_HINTS:
                raise ValidationError(
                    f"refusing to set {key}: better-poke-gate strips this variable from child "
                    "processes to avoid credential disclosure"
                )
            env[key] = value
    return env


def _summarize(argv: list[str], shell: bool, limit: int = 200) -> str:
    text = shlex.join(argv) if not shell else " ".join(argv)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_command(
    config: Config,
    *,
    argv: list[str] | None = None,
    command: str | None = None,
    shell: bool = False,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> CommandSpec:
    """Validate and normalise a command request.

    Exactly one of ``argv`` / ``command`` must be supplied. ``command`` is a
    string form that is only interpreted by a shell when ``shell=True``;
    otherwise it is split with :func:`shlex.split` and executed directly, which
    keeps metacharacters out of the process table as anything but literals.
    """
    if bool(argv) == bool(command):
        raise ValidationError("provide exactly one of 'argv' (list) or 'command' (string)")

    # must_exist=True also enforces the allowed-roots containment check.
    workdir = resolve_within(cwd, config.allowed_roots, must_exist=True) if cwd else Path.cwd()
    if not workdir.is_dir():
        raise ValidationError(f"cwd is not a directory: {workdir}")

    if argv:
        if not isinstance(argv, list) or not all(isinstance(a, str) for a in argv):
            raise ValidationError("argv must be a list of strings")
        final_argv = list(argv)
        used_shell = False
    else:
        assert command is not None
        if not command.strip():
            raise ValidationError("command must not be empty")
        if shell:
            if not config.allow_shell:
                raise PolicyError(
                    "shell execution is disabled on this server",
                    detail=(
                        "Pass an argv list instead of a string, or start the server with "
                        "--allow-shell (BPG_ALLOW_SHELL=1) to enable shell mode explicitly."
                    ),
                )
            final_argv = [config.default_shell, "-c", command]
            if not config.allow_login_shell:
                final_argv.insert(1, "-f")  # skip user rc files for determinism
            used_shell = True
        else:
            try:
                final_argv = shlex.split(command)
            except ValueError as exc:
                raise ValidationError(f"could not parse command: {exc}") from exc
            if not final_argv:
                raise ValidationError("command parsed to an empty argument list")
            used_shell = False

    if not final_argv:
        raise ValidationError("empty argv")
    if "\x00" in "".join(final_argv):
        raise ValidationError("arguments must not contain NUL bytes")

    return CommandSpec(
        argv=final_argv,
        shell=used_shell,
        cwd=workdir,
        env=_sanitize_env(None, env),
        summary=_summarize(final_argv, used_shell),
    )


def resolve_executable(name: str, extra_roots: tuple[Path, ...] = ()) -> Path | None:
    """Locate an executable on PATH or as an absolute path inside allowed roots."""
    candidate = Path(name).expanduser()
    if candidate.is_absolute():
        return candidate if os.access(candidate, os.X_OK) else None
    found = shutil.which(name)
    if found:
        return Path(found)
    for root in extra_roots:
        local = _real_candidate(root / name)
        if local is not None and os.access(local, os.X_OK):
            return local
    return None


def _real_candidate(path: Path) -> Path | None:
    real = Path(os.path.realpath(str(path)))
    return real if real.is_file() else None


def validate_signal(signal: str) -> int:
    if not isinstance(signal, str):
        raise ValidationError("signal must be a string")
    key = signal.strip().upper()
    if key not in ALLOWED_SIGNALS:
        raise ValidationError(
            f"unsupported signal {signal!r}",
            detail="allowed: " + ", ".join(sorted(ALLOWED_SIGNALS)),
        )
    return ALLOWED_SIGNALS[key]


def validate_timeout(timeout: int, config: Config) -> int:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValidationError("timeout must be a number of seconds")
    value = int(timeout)
    if value <= 0:
        raise ValidationError(f"timeout must be > 0 (got {value})")
    if value > config.max_timeout:
        raise ValidationError(
            f"timeout {value}s exceeds this server's max_timeout of {config.max_timeout}s",
            detail="Raise max_timeout (BPG_MAX_TIMEOUT) if long jobs are intended.",
        )
    return value
