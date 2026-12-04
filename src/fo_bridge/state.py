"""Paths, secrets and the small append-only event logs."""
from __future__ import annotations

import json
import os
import secrets
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

STATE = Path(os.environ.get("FO_BRIDGE_STATE", Path.home() / ".local/state/fo-bridge"))
PROJECT = Path(__file__).resolve().parents[2]


def _load_config() -> dict[str, Any]:
    """state/config.json, written by install.sh: {"public_url": "https://...", "owner_name": "..."}."""
    try:
        d = json.loads((STATE / "config.json").read_text())
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _owner_name() -> str:
    try:
        import subprocess
        n = subprocess.run(["id", "-F"], capture_output=True, text=True, timeout=5).stdout.strip()
        return n.split()[0] if n else "the user"
    except Exception:  # noqa: BLE001
        return "the user"


CONFIG = _load_config()
# Public HTTPS base that forwards to 127.0.0.1:PUBLIC_PORT (Tailscale Funnel, Cloudflare Tunnel, ...).
PUBLIC_URL = (os.environ.get("FO_BRIDGE_PUBLIC_URL") or CONFIG.get("public_url") or "").rstrip("/")
OWNER = os.environ.get("FO_BRIDGE_OWNER") or CONFIG.get("owner_name") or _owner_name()
PUBLIC_PORT = int(os.environ.get("FO_BRIDGE_PUBLIC_PORT", "9131"))
LOCAL_PORT = int(os.environ.get("FO_BRIDGE_LOCAL_PORT", "9132"))
FO_MCP_URL = os.environ.get("FO_MCP_URL", "https://mcp.api.wajo.ai/fo")
STARTED = time.time()


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _ensure_dir() -> None:
    STATE.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(STATE, 0o700)  # screenshots, recordings, tool args live here


def atomic_write(p: Path, text: str, mode: int = 0o600) -> None:
    tmp = p.with_name(p.name + ".new")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, p)


def _secret_file(name: str, nbytes: int) -> str:
    _ensure_dir()
    p = STATE / name
    try:
        val = p.read_text().strip()
    except OSError:
        val = ""
    if len(val) < 16:  # missing, empty or torn: never fail open with an empty secret
        atomic_write(p, secrets.token_urlsafe(nbytes))
        val = p.read_text().strip()
    return val


def path_secret() -> str:
    return _secret_file("secret", 32)


def local_token() -> str:
    return _secret_file("local-token", 24)


def mcp_url() -> str:
    base = PUBLIC_URL or "https://<set public_url in config.json>"
    return f"{base}/{path_secret()}/mcp"


def is_paused() -> bool:
    """Paused file holds an optional epoch expiry ('0' = until resumed), so a timed pause survives restarts."""
    p = STATE / "paused"
    if not p.exists():
        return False
    try:
        until = float(p.read_text().split()[0])
    except (ValueError, IndexError, OSError):
        until = 0
    if until and time.time() > until:
        p.unlink(missing_ok=True)
        return False
    return True


def set_paused(flag: bool, seconds: float = 0) -> None:
    p = STATE / "paused"
    if flag:
        p.write_text(f"{time.time() + seconds if seconds else 0} {now()}")
    else:
        p.unlink(missing_ok=True)


class JsonlLog:
    """Bounded in-memory ring + append-only jsonl file (rotated at ~5 MB)."""

    def __init__(self, name: str, keep: int = 200) -> None:
        self.path = STATE / name
        self.ring: deque[dict[str, Any]] = deque(maxlen=keep)
        self.lock = threading.Lock()
        _ensure_dir()
        if self.path.exists():
            for line in self.path.read_text(errors="replace").splitlines()[-keep:]:
                try:
                    self.ring.append(json.loads(line))
                except ValueError:
                    pass

    def add(self, **item: Any) -> dict[str, Any]:
        item.setdefault("ts", now())
        with self.lock:
            self.ring.append(item)
            if self.path.exists() and self.path.stat().st_size > 5_000_000:
                self.path.replace(self.path.with_suffix(".1.jsonl"))
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a") as f:
                f.write(json.dumps(item, default=str) + "\n")
        return item

    def tail(self, n: int) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.ring)[-n:]


events = JsonlLog("events.jsonl")
inbox = JsonlLog("inbox.jsonl", keep=100)


def inbox_read_until() -> str:
    p = STATE / "inbox-read-until"
    return p.read_text().strip() if p.exists() else ""


def mark_inbox_read() -> None:
    (STATE / "inbox-read-until").write_text(now())


def inbox_items(n: int) -> list[dict]:
    """Inbox tail with `read` derived from the persisted marker (survives restarts)."""
    cut = inbox_read_until()
    return [dict(i, read=(i.get("read") is True) or (bool(cut) and str(i.get("ts", "")) <= cut))
            for i in inbox.tail(n)]


_LAST_REMOTE_T = 0.0


def mark_remote(client: str, method: str) -> None:
    """Remember the last real (non-selftest) MCP client, e.g. Wajo/Fo, so setup can show 'connected'."""
    global _LAST_REMOTE_T
    if time.time() - _LAST_REMOTE_T < 30:  # don't rewrite the file on every request
        return
    _LAST_REMOTE_T = time.time()
    atomic_write(STATE / "last-remote.json", json.dumps({"client": str(client)[:80], "method": method, "ts": now()}))


def _safe_json(p: Path):
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def setup_state() -> dict:
    import json as _j
    rem = STATE / "last-remote.json"
    last_hook = next((i.get("ts") for i in reversed(inbox.tail(50))), None)
    return {
        "onboarded": (STATE / "onboarded").exists(),
        "fo_to_mac": _safe_json(rem),
        "webhook_secret_set": (STATE / "webhook-secret").exists(),
        "last_webhook": last_hook,
    }
