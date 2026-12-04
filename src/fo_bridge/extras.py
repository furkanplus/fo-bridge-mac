"""Extra Mac tools on top of the vendored gate (fo_bridge.gate): senses (screen, mic), voice, notify, AppleScript."""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import Image
from mcp.types import TextContent

from . import state

MEDIA = state.STATE / "media"


INSTALL_HINT = {
    "ffmpeg": "brew install ffmpeg",
    "whisper": "brew install openai-whisper",
    "cua-driver": "see https://github.com/trycua/cua (CuaDriver) or re-run install.sh",
}


def _run(argv: list[str], timeout: float = 60, input: str | None = None) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=input)
    except FileNotFoundError:
        name = os.path.basename(argv[0])
        hint = INSTALL_HINT.get(name)
        raise RuntimeError(f"{name} is not installed on this Mac" + (f" ({hint})" if hint else "")) from None


async def _arun(argv: list[str], timeout: float = 60, input: str | None = None):
    return await asyncio.to_thread(_run, argv, timeout, input)


def _osa(script: str, timeout: float = 30) -> str:
    r = _run(["osascript", "-e", script], timeout)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip() or "osascript failed")
    return r.stdout.strip()


def _stamp(ext: str) -> Path:
    import secrets as _s
    MEDIA.mkdir(parents=True, exist_ok=True, mode=0o700)
    return MEDIA / f"{state.now().replace(':', '')}-{_s.token_hex(3)}.{ext}"


def register(server: Any) -> None:
    @server.tool(
        description="Take a screenshot of this Mac's screen and return it as an image. "
        "display: 1 = main display (0 = all displays stitched by macOS into separate files; "
        "only the first is returned). max_width downsizes to save tokens. Also saved to disk "
        "(path in the text part). For clicking/typing use the gui_* / cua tools.",
    )
    async def mac_screenshot(display: int = 1, max_width: int = 1600) -> list[Any]:
        max_width = max(200, min(int(max_width or 1600), 4000))
        out = _stamp("png")
        argv = ["screencapture", "-x", "-t", "png"]
        if display:
            argv += ["-D", str(display)]
        r = await _arun([*argv, str(out)], 30)
        if (r.returncode != 0 or not out.exists() or out.stat().st_size == 0) and display <= 1:
            # Fallback: cua-driver already holds Screen Recording.
            await asyncio.to_thread(ensure_cua_driver)
            r = await _arun(["cua-driver", "call", "get_desktop_state",
                             json.dumps({"screenshot_out_file": str(out)})], 60)
        if not out.exists() or out.stat().st_size == 0:
            raise RuntimeError(
                "screencapture failed (Screen Recording permission for FoBridge.app?): "
                + (r.stderr.strip() or "empty file")
            )
        jpg = out.with_suffix(".jpg")
        await _arun(["sips", "-s", "format", "jpeg", "-s", "formatOptions", "70",
                     "--resampleWidth", str(max_width), str(out), "--out", str(jpg)], 30)
        return [TextContent(type="text", text=f"saved: {out}"),
                Image(data=jpg.read_bytes(), format="jpeg").to_image_content()]

    @server.tool(
        description="Record audio from this Mac's microphone for N seconds (1-60; for longer use exec_command "
        "with ffmpeg) and, by "
        "default, transcribe it locally with Whisper. Returns transcript + wav path. "
        "language: e.g. 'tr', 'en' or '' for auto.",
    )
    async def mic_record(seconds: int = 10, transcribe: bool = True, language: str = "",
                         device: str = ":0") -> dict[str, Any]:
        seconds = max(1, min(int(seconds), 60))
        out = _stamp("wav")
        r = await _arun(["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "avfoundation",
                         "-i", device, "-t", str(seconds), "-ac", "1", "-ar", "16000", str(out)],
                        seconds + 30)
        if r.returncode != 0 or not out.exists():
            raise RuntimeError("mic capture failed (Microphone permission for FoBridge.app?): "
                               + r.stderr.strip()[-500:])
        res: dict[str, Any] = {"path": str(out), "seconds": seconds}
        if transcribe:
            res["transcript"] = await _transcribe(out, language)
        return res

    @server.tool(description="Transcribe an existing audio/video file on this Mac with local Whisper.")
    async def transcribe_file(path: str, language: str = "") -> dict[str, Any]:
        return {"path": path, "transcript": await _transcribe(Path(path).expanduser(), language)}

    @server.tool(
        description="Record the screen for N seconds (1-80) to a .mov file on this Mac. "
        "Returns the path (use file tools / send it on).",
    )
    async def screen_record(seconds: int = 10, with_audio: bool = False) -> dict[str, Any]:
        seconds = max(1, min(int(seconds), 80))
        out = _stamp("mov")
        argv = ["screencapture", "-x", "-v", "-V", str(seconds)]
        if with_audio:
            argv.append("-g")
        r = await _arun([*argv, str(out)], seconds + 30)
        if not out.exists():
            raise RuntimeError("screen recording failed: " + (r.stderr.strip() or "no file"))
        return {"path": str(out), "bytes": out.stat().st_size}

    @server.tool(
        description="Run a shell command (zsh -lc) on this Mac and WAIT for the result (max 85s: the tunnel "
        "drops calls after ~100s). "
        "Simplest way to use the terminal. For long/background work use exec_command + "
        "get_job_status, for interactive programs use create_session/write_session/read_session.",
    )
    async def run_shell(command: str, cwd: str = "~", timeout: int = 60) -> dict[str, Any]:
        timeout = max(1, min(int(timeout), 85))

        def go():
            # Temp files, not pipes: a backgrounded `cmd &` would hold a pipe open until the timeout.
            with tempfile.TemporaryFile() as fo, tempfile.TemporaryFile() as fe:
                p = subprocess.Popen(["/bin/zsh", "-lc", command], cwd=str(Path(cwd).expanduser()),
                                     stdin=subprocess.DEVNULL, stdout=fo, stderr=fe, start_new_session=True)
                try:
                    code, timed = p.wait(timeout), False
                except subprocess.TimeoutExpired:
                    os.killpg(p.pid, 15)
                    code, timed = None, True
                fo.seek(0)
                fe.seek(0)
                out = {"exit_code": code, "stdout": fo.read()[-30000:].decode(errors="replace"),
                       "stderr": fe.read()[-8000:].decode(errors="replace")}
                if timed:
                    out["timed_out"] = "killed after timeout; use exec_command for long work"
                return out
        return await asyncio.to_thread(go)

    @server.tool(description="Speak text aloud on this Mac's speakers (macOS `say`). "
                 "voice e.g. 'Yelda' (Turkish), 'Samantha'; empty = system default.")
    async def say(text: str, voice: str = "", rate: int = 0) -> dict[str, Any]:
        argv = ["say"] + (["-v", voice] if voice else []) + (["-r", str(rate)] if rate else [])
        r = await _arun(argv, 300, input=text)
        return {"ok": r.returncode == 0, "error": r.stderr.strip() or None}

    @server.tool(description="Show a macOS notification banner on this Mac (to whoever is at it).")
    async def notify_mac(message: str, title: str = "Fo") -> dict[str, Any]:
        await asyncio.to_thread(
            _osa, f"display notification {json.dumps(message)} with title {json.dumps(title)}")
        return {"ok": True}

    @server.tool(
        description="Run AppleScript (or JavaScript for Automation with language='js') on this "
        "Mac and return its output. Powerful: controls apps (Safari, Music, Finder, Messages, "
        "System Events keystrokes...).",
    )
    async def applescript(script: str, language: str = "applescript", timeout: int = 60) -> dict:
        argv = ["osascript"] + (["-l", "JavaScript"] if language.lower() in ("js", "jxa") else [])
        r = await _arun([*argv, "-e", script], timeout)
        return {"ok": r.returncode == 0, "stdout": r.stdout[-20000:], "stderr": r.stderr[-4000:]}

    @server.tool(description="Read (default) or set the macOS clipboard text.")
    async def mac_clipboard(set_text: str | None = None) -> dict[str, Any]:
        if set_text is not None:
            await _arun(["pbcopy"], 10, input=set_text)
            return {"ok": True}
        return {"text": (await _arun(["pbpaste"], 10)).stdout[-50000:]}

    @server.tool(description="Open a URL, file, folder or app on this Mac (macOS `open`). "
                 "app: optional application name to open it with.")
    async def mac_open(target: str, app: str = "") -> dict[str, Any]:
        r = await _arun(["open"] + (["-a", app] if app else []) + [target], 30)
        return {"ok": r.returncode == 0, "error": r.stderr.strip() or None}

    @server.tool(description="Quick snapshot of this Mac: frontmost app, open apps, battery, "
                 "Wi-Fi, volume, user idle seconds, uptime, disk free, current time.")
    async def mac_status() -> dict[str, Any]:
        return await asyncio.to_thread(_status)

    @server.tool(
        description="Control this Mac's GUI through cua-driver (has Accessibility + Screen Recording). "
        "tool='list' lists all cua-driver tools; tool='describe' with arguments={'name':X} shows one's "
        "schema. Typical flow: get_accessibility_tree / get_window_state (AX tree + screenshot, element "
        "tokens) -> click / type_text / press_key / hotkey / scroll / drag / invoke_menu / launch_app -> "
        "verify. get_desktop_state captures the whole screen. Pass a stable 'session' label in "
        "arguments across related calls.",
    )
    async def cua(tool: str, arguments: dict[str, Any] | None = None, timeout: int = 90) -> Any:
        await asyncio.to_thread(ensure_cua_driver)
        if tool == "list":
            r = await _arun(["cua-driver", "list-tools"], 30)
            return {"tools": r.stdout}
        if tool == "describe":
            r = await _arun(["cua-driver", "describe", str((arguments or {}).get("name", ""))], 30)
            return {"describe": r.stdout or r.stderr}
        args = dict(arguments or {})
        shot = None
        if tool in ("get_desktop_state", "get_window_state", "zoom") and "screenshot_out_file" not in args:
            shot = _stamp("png")
            args["screenshot_out_file"] = str(shot)
        r = await _arun(["cua-driver", "call", tool, json.dumps(args)], min(int(timeout), 600))
        out_text = (r.stdout or "")[-60000:]
        content: list[Any] = [TextContent(type="text", text=out_text or r.stderr[-4000:] or f"exit {r.returncode}")]
        if shot and shot.exists() and shot.stat().st_size:
            jpg = shot.with_suffix(".jpg")
            await _arun(["sips", "-s", "format", "jpeg", "-s", "formatOptions", "70",
                         "--resampleWidth", "1600", str(shot), "--out", str(jpg)], 30)
            if jpg.exists():
                content.append(Image(data=jpg.read_bytes(), format="jpeg").to_image_content())
        if r.returncode != 0:
            raise RuntimeError(f"cua-driver {tool} failed: {(r.stderr or r.stdout)[-2000:]}")
        return content

    @server.tool(description="Status of the Fo<->Mac bridge itself (paused?, recent activity).")
    async def fo_bridge_status() -> dict[str, Any]:
        return {"paused": state.is_paused(), "recent": state.events.tail(10),
                "media_dir": str(MEDIA)}


def ensure_cua_driver() -> bool:
    if not shutil.which("cua-driver"):
        return False
    """Start the CuaDriver daemon via LaunchServices (keeps its TCC identity) if it is down."""
    r = _run(["cua-driver", "status"], 15)
    if "is running" in r.stdout:
        return True
    _run(["open", "-g", "-a", "CuaDriver", "--args", "serve"], 15)
    for _ in range(10):
        if "is running" in _run(["cua-driver", "status"], 15).stdout:
            state.events.add(kind="system", name="cua_driver", summary="restarted CuaDriver daemon")
            return True
        import time
        time.sleep(1)
    state.events.add(kind="system", name="cua_driver", summary="CuaDriver daemon down", ok=False)
    return False


async def _transcribe(path: Path, language: str) -> str:
    whisper = shutil.which("whisper") or "/opt/homebrew/bin/whisper"
    with tempfile.TemporaryDirectory() as td:
        argv = [whisper, str(path), "--model", "turbo", "--output_format", "txt",
                "--output_dir", td, "--fp16", "False"]
        if language:
            argv += ["--language", language]
        r = await _arun(argv, 85)
        txt = list(Path(td).glob("*.txt"))
        if not txt:
            raise RuntimeError("whisper failed: " + r.stderr.strip()[-800:])
        return txt[0].read_text().strip()


def _status() -> dict[str, Any]:
    def sh(*a: str) -> str:
        try:
            return _run(list(a), 10).stdout.strip()
        except Exception as e:  # noqa: BLE001
            return f"err: {e}"

    out: dict[str, Any] = {"time": state.now()}
    try:
        out["frontmost"] = _osa('tell application "System Events" to get name of first '
                                'application process whose frontmost is true')
        out["apps"] = _osa('tell application "System Events" to get name of every application '
                           'process whose background only is false')
        out["volume"] = _osa("output volume of (get volume settings)")
    except Exception as e:  # noqa: BLE001
        out["applescript_error"] = str(e)
    out["battery"] = sh("pmset", "-g", "batt")
    out["ip"] = sh("ipconfig", "getifaddr", "en0") or sh("ipconfig", "getifaddr", "en1")
    idle = sh("ioreg", "-c", "IOHIDSystem")
    for line in idle.splitlines():
        if "HIDIdleTime" in line:
            out["idle_seconds"] = int(line.split("=")[-1].strip()) // 1_000_000_000
            break
    out["uptime"] = sh("uptime")
    out["disk"] = sh("df", "-h", "/")
    return out
