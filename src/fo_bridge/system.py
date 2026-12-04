"""System-level tools: Spotlight, Shortcuts, quick controls, Music, webcam."""
from __future__ import annotations

import asyncio
import subprocess
from typing import Any

from mcp.server.mcpserver import Image
from mcp.types import TextContent

from . import state

MEDIA = state.STATE / "media"


def _run(argv: list[str], timeout: float = 60, input: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=input)


async def _arun(argv: list[str], timeout: float = 60, input: str | None = None):
    return await asyncio.to_thread(_run, argv, timeout, input)


def _res(r: subprocess.CompletedProcess) -> dict[str, Any]:
    return {"ok": r.returncode == 0, "out": r.stdout.strip()[-8000:], "err": r.stderr.strip()[-2000:] or None}


CONTROLS: dict[str, list[str]] = {
    "volume": ["osascript", "-e", "set volume output volume {v}"],
    "mute": ["osascript", "-e", "set volume output muted true"],
    "unmute": ["osascript", "-e", "set volume output muted false"],
    "dark_mode": ["osascript", "-e",
                  'tell application "System Events" to tell appearance preferences to set dark mode to {b}'],
    "lock_screen": ["osascript", "-e",
                    'tell application "System Events" to keystroke "q" using {control down, command down}'],
    "display_sleep": ["pmset", "displaysleepnow"],
    "keep_awake": ["caffeinate", "-d", "-i", "-t", "{v}"],  # seconds, runs in background
    "wifi": ["sh", "-c", "networksetup -setairportpower \"$(networksetup -listallhardwareports | "
             "awk '/Wi-Fi/{getline; print $2}')\" {onoff}"],
    "brightness_info": ["sh", "-c", "ioreg -c AppleBacklightDisplay | grep -i brightness | head -3"],
    "battery": ["pmset", "-g", "batt"],
    "network": ["sh", "-c", "networksetup -getinfo Wi-Fi; networksetup -getinfo Ethernet; "
                "curl -s -m 5 https://ifconfig.me; echo"],
    "disk": ["df", "-h"],
    "top": ["sh", "-c", "top -l 1 -n 15 -o cpu -stats pid,command,cpu,mem | tail -20"],
    "empty_trash_size": ["du", "-sh", str(state.Path.home() / ".Trash") if hasattr(state, "Path") else "~/.Trash"],
}


SHARES: dict[str, dict[str, Any]] = {}  # token -> {path, expires}


def prune_media(max_age_days: int = 7, max_bytes: int = 3_000_000_000) -> dict[str, Any]:
    """Delete old captures (screenshots, recordings, webcam) so the media dir can't grow forever."""
    import time
    if not MEDIA.exists():
        return {"deleted": 0}
    files = sorted((p for p in MEDIA.rglob("*") if p.is_file()), key=lambda p: p.stat().st_mtime)
    now, deleted, total = time.time(), 0, sum(p.stat().st_size for p in files)
    for p in files:
        old = now - p.stat().st_mtime > max_age_days * 86400
        if old or total > max_bytes:
            total -= p.stat().st_size
            p.unlink(missing_ok=True)
            deleted += 1
    return {"deleted": deleted, "bytes_left": total}


def register(server: Any) -> None:
    @server.tool(description="Make a file on this Mac downloadable by Fo (or anyone with the link) for a "
                 "limited time: returns an https URL (default 60 min, max 24h). Use it to fetch recordings, "
                 "screenshots, PDFs, etc. to attach to emails or messages.")
    async def share_file(path: str, ttl_minutes: int = 60) -> dict[str, Any]:
        import secrets
        import time
        p = state.Path(path).expanduser().resolve()
        if not p.is_file():
            raise ValueError(f"not a file: {p}")
        tok = secrets.token_urlsafe(18)
        exp = time.time() + max(1, min(int(ttl_minutes), 1440)) * 60
        SHARES[tok] = {"path": str(p), "expires": exp}
        for k in [k for k, v in SHARES.items() if v["expires"] < time.time()]:
            SHARES.pop(k, None)
        from urllib.parse import quote
        url = f"{state.PUBLIC_URL}/{state.path_secret()}/dl/{tok}/{quote(p.name)}"
        state.events.add(kind="system", name="share_file", summary=f"{p.name} for {ttl_minutes} min")
        return {"url": url, "bytes": p.stat().st_size, "expires_in_min": int((exp - time.time()) / 60)}

    @server.tool(description="Spotlight search across this Mac (files, documents, emails, apps). query is a "
                 "Spotlight query or plain words; folder limits the scope (e.g. '~/Documents'); kind e.g. "
                 "'pdf', 'image', 'presentation', 'folder', 'app'.")
    async def spotlight(query: str, folder: str = "", kind: str = "", limit: int = 30) -> dict[str, Any]:
        q = query + (f" kind:{kind}" if kind else "")
        argv = ["mdfind"] + (["-onlyin", str(state.Path.home() / folder[2:]) if folder.startswith("~/")
                              else folder] if folder else []) + [q]
        r = await _arun(argv, 60)
        paths = [p for p in r.stdout.splitlines() if p][: max(1, min(int(limit), 500))]
        return {"count": len(paths), "paths": paths}

    @server.tool(description="macOS Shortcuts app: action='list' shows all shortcuts; action='run' runs one by "
                 "name with optional text input and returns its output. Great for anything the user already "
                 "automated (HomeKit scenes, Focus modes, Notes, etc.).")
    async def shortcuts(action: str = "list", name: str = "", input_text: str = "") -> dict[str, Any]:
        if action == "list":
            return _res(await _arun(["shortcuts", "list"], 30))
        if not name:
            raise ValueError("run needs name")
        argv = ["shortcuts", "run", name]
        import secrets as _s
        MEDIA.mkdir(parents=True, exist_ok=True, mode=0o700)
        tag = _s.token_hex(4)
        if input_text:
            f = MEDIA / f"shortcut-input-{tag}.txt"
            f.write_text(input_text)
            argv += ["-i", str(f)]
        out = MEDIA / f"shortcut-output-{tag}.txt"
        r = await _arun([*argv, "-o", str(out)], 85)
        d = _res(r)
        if out.exists():
            d["output"] = out.read_text(errors="replace")[-20000:]
            out.unlink(missing_ok=True)
        return d

    @server.tool(description="Quick Mac controls/info. control: volume (value 0-100) | mute | unmute | "
                 "dark_mode (value on/off) | lock_screen | display_sleep | keep_awake (value seconds) | "
                 "wifi (value on/off) | battery | network (local + public IP) | disk | top (top CPU "
                 "processes) | brightness_info.")
    async def mac_control(control: str, value: str = "") -> dict[str, Any]:
        if control not in CONTROLS:
            raise ValueError(f"unknown control; choose from {sorted(CONTROLS)}")
        v = (value or "").strip().lower()
        if control in ("wifi", "dark_mode") and v not in ("on", "off", "true", "false", "1", "0", "dark", "light"):
            raise ValueError(f"{control} needs value on/off (got {value!r})")
        if control in ("volume", "keep_awake") and v and not v.isdigit():
            raise ValueError(f"{control} needs a number")
        argv = [a.format(v=v or "50", b="true" if v in ("on", "true", "1", "dark") else "false",
                         onoff="on" if v in ("on", "true", "1") else "off") for a in CONTROLS[control]]
        if control == "keep_awake":
            subprocess.Popen(argv, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return {"ok": True, "awake_for_s": v or "50"}
        return _res(await _arun(argv, 30))

    @server.tool(description="Control the Music app: action play | pause | next | previous | status | "
                 "play_search (query: song/artist/album in the library) | volume (value 0-100).")
    async def music(action: str = "status", query: str = "", value: int = 50) -> dict[str, Any]:
        scripts = {
            "play": 'tell application "Music" to play', "pause": 'tell application "Music" to pause',
            "next": 'tell application "Music" to next track',
            "previous": 'tell application "Music" to previous track',
            "volume": f'tell application "Music" to set sound volume to {int(value)}',
            "status": 'tell application "Music" to if player state is playing then return (name of current '
                      'track) & " — " & (artist of current track) & " [" & (player state as text) & "]"\n'
                      'tell application "Music" to return player state as text',
        }
        if action == "play_search":
            r = await _arun(["osascript", "-e", 'on run argv\ntell application "Music"\nset r to (search '
                             'library playlist 1 for item 1 of argv)\nif r is {} then return "no match"\n'
                             'play item 1 of r\nreturn (name of item 1 of r) & " — " & (artist of item 1 of r)\n'
                             'end tell\nend run', query], 60)
            return _res(r)
        if action not in scripts:
            raise ValueError(f"unknown action; choose from {sorted(scripts) + ['play_search']}")
        return _res(await _arun(["osascript", "-e", scripts[action]], 30))

    @server.tool(description="Take a photo with this Mac's webcam (if one is connected) and return it.")
    async def webcam_photo(device: str = "0") -> list[Any]:
        out = MEDIA / f"webcam-{state.now().replace(':', '')}.jpg"
        MEDIA.mkdir(parents=True, exist_ok=True)
        r = await _arun(["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "avfoundation", "-framerate",
                         "30", "-video_size", "1280x720", "-i", f"{device}:none", "-frames:v", "1", "-y",
                         str(out)], 40)
        if not out.exists():
            lst = await _arun(["ffmpeg", "-hide_banner", "-f", "avfoundation", "-list_devices", "true",
                               "-i", ""], 20)
            raise RuntimeError("no photo (no camera, or Camera permission for FoBridge): "
                               + r.stderr[-300:] + "\nDevices:\n" + lst.stderr[-800:])
        return [TextContent(type="text", text=f"saved: {out}"),
                Image(data=out.read_bytes(), format="jpeg").to_image_content()]
