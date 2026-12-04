"""Configuration loading for better-poke-gate.

Settings come from (highest precedence first): explicit overrides, environment
variables prefixed ``BPG_``, then an optional JSON config file. Every value has a
safe default, and nothing here ever reads a secret: bearer tokens for the remote
transport are expected to arrive via environment or the macOS Keychain.
"""

from __future__ import annotations

import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path

ENV_PREFIX = "BPG_"

DEFAULT_STATE_DIR = Path.home() / ".local" / "state" / "better-poke-gate"


def _env_bool(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(raw: str, name: str, lo: int, hi: int) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc
    if not lo <= value <= hi:
        raise ValueError(f"{name} must be between {lo} and {hi}, got {value}")
    return value


@dataclass(frozen=True, slots=True)
class Config:
    """Immutable runtime configuration."""

    # --- storage -----------------------------------------------------------
    state_dir: Path = DEFAULT_STATE_DIR

    # --- filesystem roots --------------------------------------------------
    allowed_roots: tuple[Path, ...] = field(default_factory=lambda: (Path.cwd(),))

    # Opt-in escape hatch: let the file tools reach the whole filesystem. Kept as a
    # separate boolean rather than accepting "/" as a root, because "/" is easy to
    # type by accident and impossible to miss in a config dump afterwards. When set,
    # allowed_roots is forced to ("/",) at load time.
    allow_any_path: bool = False

    # --- job limits --------------------------------------------------------
    default_timeout: int = 600
    max_timeout: int = 86_400
    output_max_bytes: int = 1_048_576
    output_tail_max_bytes: int = 262_144
    max_jobs_retained: int = 500
    job_retention_seconds: int = 7 * 86_400
    max_concurrent_jobs: int = 32
    kill_grace_seconds: float = 5.0

    # --- read limits -------------------------------------------------------
    max_read_bytes: int = 1_048_576
    max_search_results: int = 200

    # --- poke notifications ------------------------------------------------
    notification_tail_lines: int = 15

    # --- opencode ----------------------------------------------------------
    opencode_binary: str = "opencode"
    model: str | None = None

    # --- transport ---------------------------------------------------------
    # Remote HTTP stays disabled unless explicitly enabled *and* a token is set.
    http_enabled: bool = False
    http_host: str = "127.0.0.1"
    http_port: int = 9121
    http_bearer_token: str | None = None
    # Escape hatch for reverse-tunnel deployments (e.g. `poke tunnel`), where the
    # only path to this port is a loopback relay that already authenticated
    # upstream, and the proxied client presents a token we cannot verify. Refused
    # unless the bind address is loopback, so it can never open a network port.
    http_allow_unauthenticated_loopback: bool = False

    # --- shells ------------------------------------------------------------
    allow_shell: bool = True
    default_shell: str = "/bin/zsh"
    allow_login_shell: bool = False

    # --- pty sessions ------------------------------------------------------
    max_sessions: int = 16
    session_scrollback_bytes: int = 262_144
    session_idle_timeout: int = 3600
    # "pty" (in-process; dies with the gate) or "tmux" (survives gate restarts).
    session_backend: str = "pty"

    # --- logging -----------------------------------------------------------
    log_level: str = "INFO"

    @property
    def jobs_dir(self) -> Path:
        return self.state_dir / "jobs"

    @property
    def sessions_dir(self) -> Path:
        return self.state_dir / "sessions"

    @property
    def log_path(self) -> Path | None:
        raw = os.environ.get(f"{ENV_PREFIX}LOG_FILE")
        return Path(raw).expanduser() if raw else None

    def public_summary(self) -> dict[str, object]:
        """Config summary safe to expose in tools/health output (no secrets)."""
        return {
            "state_dir": str(self.state_dir),
            "allowed_roots": [str(p) for p in self.allowed_roots],
            "allow_any_path": self.allow_any_path,
            "unrestricted_filesystem_warning": (
                "File tools can read and write ANY path on this Mac, including "
                "~/.config/poke/credentials.json, SSH keys and browser data. This is "
                "what allow_any_path means."
                if self.allow_any_path
                else None
            ),
            "default_timeout": self.default_timeout,
            "max_timeout": self.max_timeout,
            "output_max_bytes": self.output_max_bytes,
            "allow_shell": self.allow_shell,
            "http_enabled": self.http_enabled,
            "http_bind": f"{self.http_host}:{self.http_port}" if self.http_enabled else None,
            "remote_auth_configured": bool(self.http_bearer_token),
            "unauthenticated_loopback": (
                self.http_enabled
                and not self.http_bearer_token
                and self.http_allow_unauthenticated_loopback
            ),
            "opencode_binary": self.opencode_binary,
        }


# Addresses that cannot be reached from off-host.
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_ALLOWED_KEYS: Mapping[str, str] = {
    "state_dir": "path",
    "allowed_roots": "roots",
    "allow_any_path": "bool",
    "default_timeout": "int",
    "max_timeout": "int",
    "output_max_bytes": "int",
    "output_tail_max_bytes": "int",
    "max_jobs_retained": "int",
    "job_retention_seconds": "int",
    "max_concurrent_jobs": "int",
    "kill_grace_seconds": "float",
    "max_read_bytes": "int",
    "max_search_results": "int",
    "notification_tail_lines": "int",
    "opencode_binary": "str",
    "model": "str",
    "http_enabled": "bool",
    "http_host": "str",
    "http_port": "int",
    "http_bearer_token": "str",
    "http_allow_unauthenticated_loopback": "bool",
    "allow_shell": "bool",
    "default_shell": "str",
    "allow_login_shell": "bool",
    "max_sessions": "int",
    "session_scrollback_bytes": "int",
    "session_idle_timeout": "int",
    "session_backend": "str",
    "log_level": "str",
}


def _coerce(name: str, kind: str, value: object) -> object:
    if kind == "int":
        return _env_int(str(value), name, 1, 2**63 - 1)
    if kind == "float":
        return float(value)  # type: ignore[arg-type]
    if kind == "bool":
        if isinstance(value, bool):
            return value
        return _env_bool(str(value))
    if kind == "path":
        return Path(str(value)).expanduser().resolve()
    if kind == "roots":
        if isinstance(value, str):
            value = [value]
        if not isinstance(value, list):
            raise ValueError(f"{name} must be a list of paths")
        return tuple(Path(str(v)).expanduser().resolve() for v in value)
    if kind == "str":
        text = str(value)
        return text or None if name in {"model", "http_bearer_token"} else text
    raise ValueError(f"unknown config kind {kind}")  # pragma: no cover


def load_config(
    path: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    **overrides: object,
) -> Config:
    """Build a :class:`Config` from defaults, file, environment, then overrides.

    Keys in the file that are not recognised settings are ignored rather than
    fatal, so an example file can carry ``_comment`` documentation keys. A
    *recognised* key with an unusable value is still an error, because silently
    ignoring it would be a security-relevant surprise (e.g. a typo'd
    ``http_bearer_token``).
    """
    env = os.environ if env is None else env
    data: dict[str, object] = {}

    if path is None and env.get(f"{ENV_PREFIX}CONFIG"):
        path = env[f"{ENV_PREFIX}CONFIG"]
    if path is not None:
        config_path = Path(path).expanduser()
        if config_path.exists():
            try:
                raw = json.loads(config_path.read_text("utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"config file {config_path} is not valid JSON: {exc}") from exc
            if not isinstance(raw, dict):
                raise ValueError(f"config file {config_path} must contain a JSON object")
            data.update({k: v for k, v in raw.items() if k in _ALLOWED_KEYS})

    for key, kind in _ALLOWED_KEYS.items():
        env_key = f"{ENV_PREFIX}{key.upper()}"
        if env_key in env:
            data[key] = _coerce(key, kind, env[env_key])

    for key, value in overrides.items():
        if value is not None:
            if key not in _ALLOWED_KEYS:
                raise ValueError(f"unknown config override: {key}")
            data[key] = _coerce(key, _ALLOWED_KEYS[key], value)

    if data.get("allow_any_path"):
        # Widen rather than append: listing "/" alongside other roots is redundant and
        # would make the config dump look narrower than it is. Done before construction
        # because Config is frozen.
        data["allowed_roots"] = [Path("/")]

    config = Config(**data)  # type: ignore[arg-type]
    if not config.allowed_roots:
        raise ValueError("allowed_roots must contain at least one directory")
    if config.max_timeout < config.default_timeout:
        raise ValueError("max_timeout must be >= default_timeout")
    if config.http_enabled and not config.http_bearer_token:
        if not config.http_allow_unauthenticated_loopback:
            # Fail closed: an unauthenticated MCP endpoint is never started.
            raise ValueError(
                "http_enabled requires http_bearer_token (set BPG_HTTP_BEARER_TOKEN, load it "
                "from the macOS Keychain, or pass --http-bearer-token). Only a loopback bind "
                "may opt out via http_allow_unauthenticated_loopback."
            )
        if config.http_host not in LOOPBACK_HOSTS:
            # Never let this escape hatch turn into an open network port.
            raise ValueError(
                f"http_allow_unauthenticated_loopback requires a loopback bind address "
                f"(got {config.http_host!r}); a non-loopback MCP endpoint must authenticate"
            )
    return config


def with_state_dir(config: Config, state_dir: Path) -> Config:
    return replace(config, state_dir=state_dir.resolve())
