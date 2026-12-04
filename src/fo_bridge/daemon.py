"""fo-bridge daemon: public MCP for Fo (behind Cloudflare) + local control API."""
from __future__ import annotations

import argparse
import asyncio
import hmac
import json
import logging
import subprocess
import os
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse
from starlette.routing import Route

from . import __version__, apple, extras, state, system
from .fo_client import PENDING, beeper, fo

log = logging.getLogger("fo_bridge")
HEALTH = {"public_ok": None}

def _tz() -> str:
    try:
        return os.path.realpath("/etc/localtime").split("zoneinfo/")[1]
    except Exception:  # noqa: BLE001
        return "local time"


INSTRUCTIONS_EXTRA = (
    f"\n\nfo-bridge: this server is {state.OWNER}'s Mac (macOS, {_tz()}). You have full "
    "control: shell jobs (exec_command + get_job_status), interactive terminal sessions, files, "
    "GUI via the cua tool (cua-driver: accessibility tree, click, type, menus), plus mac_screenshot, "
    "mic_record (with transcript), screen_record, say, notify_mac, applescript, mac_clipboard, "
    "mac_open, mac_status; apps: notes, mail, calendar, reminders, contacts, imessage, beeper_call (WhatsApp/Telegram/Signal/Instagram via Beeper); system: spotlight, shortcuts, mac_control, music, webcam_photo, share_file (expiring download link for any Mac file); mac_permissions_check. Prefer jobs for anything longer than a few seconds. The user can pause "
    "you from the menubar; then tool calls fail with 'paused'."
)


# --------------------------------------------------------------------------- MCP side
CORE_TOOLS = [
    # terminal
    "run_shell", "exec_command", "get_job_status", "list_jobs", "kill_job",
    "create_session", "write_session", "read_session", "close_session", "list_sessions",
    # files
    "read_text_file", "write_text_file", "list_directory_contents", "search_file_contents", "stat_path_info",
    # GUI (cua-driver)
    "cua",
    # senses / mac
    "mac_screenshot", "mic_record", "transcribe_file", "screen_record", "say", "notify_mac",
    "applescript", "mac_clipboard", "mac_open", "mac_status", "fo_bridge_status", "health_check",
    # apps
    "notes", "mail", "calendar", "reminders", "contacts", "imessage", "beeper_call", "mac_permissions_check",
    # system
    "spotlight", "shortcuts", "mac_control", "music", "webcam_photo", "share_file",
]
def build_mcp():
    from .gate.config import load_config
    from .gate.server import Gate, build_server

    # Full GUI control through cua-driver (kill switch = pause in the menubar).
    os.environ.setdefault("BPG_GUI_ENABLED", "1")
    os.environ.setdefault("BPG_GUI_ALLOW_ALL", "1")
    cfg = load_config(None, state_dir=state.STATE / "gate", allow_any_path=True)
    # Never push to Poke: BPG's job notifier reads `poke login` creds by default, so Fo's
    # exec_command completions were landing in Poke (2026-12-04). Empty settings = no Poke key;
    # job completions are routed to Fo instead (_route_jobs_to_fo).
    from .gate.poke import PokeSettings
    gate = Gate(cfg, poke_settings=PokeSettings())
    server = build_server(cfg, gate)
    _route_jobs_to_fo(server, gate)
    try:
        server._mcp_server.instructions = (server._mcp_server.instructions or "") + INSTRUCTIONS_EXTRA
    except Exception:  # noqa: BLE001
        pass
    extras.register(server)
    apple.register(server)
    system.register(server)
    tf = state.STATE / "tools.txt"  # optional override: comma/newline separated, or *
    spec = tf.read_text() if tf.exists() else os.environ.get("FO_BRIDGE_TOOLS", ",".join(CORE_TOOLS))
    keep = [x.strip() for x in spec.replace("\n", ",").split(",") if x.strip()]
    for t in list(server._tool_manager.list_tools()) if hasattr(server, "_tool_manager") else []:
        if keep != ["*"] and t.name not in keep:
            server.remove_tool(t.name)
    from mcp.server.transport_security import TransportSecuritySettings

    app = server.streamable_http_app(
        host="127.0.0.1",
        streamable_http_path="/mcp",
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
        session_idle_timeout=3600.0,
    )
    return app, gate


class FoJobNotifier:
    """Job-completion pushes go to Fo (ask_fo, current conversation), never Poke.

    Called from BPG's reaper thread. Waits a bit first and skips the push if Fo already
    saw the finished state via get_job_status, so polling + push don't double up."""
    GRACE_S = 20

    def __init__(self) -> None:
        self.loop: asyncio.AbstractEventLoop | None = None
        self.seen: set[str] = set()

    def notify(self, message: str, job_id: str | None = None) -> None:
        if self.loop is None:
            raise RuntimeError("fo-bridge loop not ready")
        asyncio.run_coroutine_threadsafe(self._push(message, job_id), self.loop)

    async def _push(self, message: str, job_id: str | None) -> None:
        await asyncio.sleep(self.GRACE_S)
        if job_id and job_id in self.seen:
            state.events.add(kind="system", name="job_push_skipped", summary=f"{job_id} (Fo already polled it)")
            return
        if not fo.authorized:
            state.events.add(kind="system", name="job_push", summary="Fo not linked", ok=False)
            return
        text = (f"[Automated message from {state.OWNER}'s Mac (fo-bridge), not typed by {state.OWNER}] "
                "A background job you started with exec_command has finished:\n\n" + message[:1800] +
                f"\n\nContinue whatever this job was for; tell {state.OWNER} only if it matters to them.")
        try:
            await fo.send(text, wait_s=0)
        except Exception as e:  # noqa: BLE001
            log.warning("job push to Fo failed: %s", e)
            state.events.add(kind="system", name="job_push", summary=str(e)[:120], ok=False)


JOB_NOTIFIER = FoJobNotifier()
from .gate.storage import TERMINAL_STATES as _TERMINAL  # noqa: E402


def _route_jobs_to_fo(server, gate) -> None:
    """Point BPG's job notifier at Fo and fix the Poke wording in job tools."""
    import functools, inspect
    gate.jobs.notifier = JOB_NOTIFIER

    def fix(obj):
        if isinstance(obj, str):
            return obj.replace("pushed to Poke", "pushed to you (Fo) as a new message")
        if isinstance(obj, dict):
            return {k: fix(v) for k, v in obj.items()}
        return obj

    tm = getattr(server, "_tool_manager", None)
    for t in (tm.list_tools() if tm else []):
        params = inspect.signature(t.fn).parameters
        if "notify_on_completion" not in params and t.name != "get_job_status":
            continue
        fn = t.fn

        def post(k, r, _name=t.name):
            if _name == "get_job_status" and isinstance(r, dict) and r.get("state") in _TERMINAL:
                JOB_NOTIFIER.seen.add(str(k.get("job_id") or r.get("job_id")))
            return fix(r)

        def pre(k):
            if k.get("background") is False:  # foreground: caller already gets the result
                k["notify_on_completion"] = False
            return k
        has_notify = "notify_on_completion" in params
        if inspect.iscoroutinefunction(fn):
            @functools.wraps(fn)
            async def w(*a, _fn=fn, _hn=has_notify, _post=post, **k):
                return _post(k, await _fn(*a, **(pre(k) if _hn else k)))
        else:
            @functools.wraps(fn)
            def w(*a, _fn=fn, _hn=has_notify, _post=post, **k):
                return _post(k, _fn(*a, **(pre(k) if _hn else k)))
        t.fn = w
        t.description = (t.description or "").replace("Poke", "Fo")


def _summ(args: Any) -> str:
    s = json.dumps(args, ensure_ascii=False, default=str) if args else ""
    return s[:160]


async def _read_body(receive) -> bytes:
    body = b""
    while True:
        m = await receive()
        body += m.get("body", b"")
        if not m.get("more_body"):
            return body


async def _send_json(send, status: int, payload: Any) -> None:
    data = json.dumps(payload).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"),
                            (b"content-length", str(len(data)).encode())]})
    await send({"type": "http.response.body", "body": data})


class PublicApp:
    """/<secret>/mcp -> MCP, /<secret>/webhook -> Fo webhooks, /healthz; everything else 404."""

    def __init__(self, mcp_app) -> None:
        self.mcp = mcp_app
        self.prefix = "/" + state.path_secret()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.mcp(scope, receive, send)
        if scope["type"] != "http":
            return
        path: str = scope.get("path", "")
        ua = dict(scope.get("headers", [])).get(b"user-agent", b"").decode(errors="replace")[:60]
        log.debug("public %s %s ua=%s", scope.get("method"), path.replace(self.prefix, "/<secret>"), ua)
        if path == "/healthz":
            return await _send_json(send, 200, {"ok": True})
        if not (path == self.prefix or path.startswith(self.prefix + "/")) or not hmac.compare_digest(
            path[: len(self.prefix)], self.prefix
        ):
            return await _send_json(send, 404, {"error": "not found"})
        rest = path[len(self.prefix):] or "/"
        if rest.startswith("/webhook"):
            return await self._webhook(scope, receive, send)
        if rest.startswith("/dl/"):
            return await self._download(rest, send)
        if not rest.startswith("/mcp"):
            return await _send_json(send, 404, {"error": "not found"})

        scope = dict(scope, path=rest, raw_path=rest.encode())
        if scope["method"] != "POST":
            return await self.mcp(scope, receive, send)
        body = await _read_body(receive)
        msgs: list[dict] = []
        try:
            parsed = json.loads(body or b"null")
            msgs = parsed if isinstance(parsed, list) else [parsed] if isinstance(parsed, dict) else []
        except ValueError:
            pass
        tool_ev: dict | None = None
        for m in msgs:
            if not isinstance(m, dict):
                continue
            prm = m.get("params") if isinstance(m.get("params"), dict) else {}
            meta = prm.get("_meta") if isinstance(prm.get("_meta"), dict) else {}
            ci = meta.get("io.modelcontextprotocol/clientInfo") or prm.get("clientInfo") or {}
            ci = ci if isinstance(ci, dict) else {}
            if ci.get("name") and ci.get("name") != "selftest" and m.get("method") in (
                    "tools/call", "tools/list", "server/discover", "initialize"):
                state.mark_remote(ci.get("name"), m.get("method"))
            if m.get("method") == "tools/call":
                p = prm
                name = p.get("name", "?")
                if state.is_paused():
                    state.events.add(kind="tool", name=name, summary="BLOCKED (paused)", ok=False)
                    return await _send_json(send, 200, {
                        "jsonrpc": "2.0", "id": m.get("id"),
                        "result": {"isError": True, "content": [{"type": "text", "text":
                            f"Mac control is paused by the user (fo-bridge menubar). Ask {state.OWNER} to resume."}]}})
                tool_ev = state.events.add(kind="tool", name=name, summary=_summ(p.get("arguments")), ok=True)
            elif m.get("method") == "initialize":
                state.events.add(kind="system", name="mcp_connect", summary=f"{ci.get('name')} {ci.get('version')}")

        sent = False

        async def send_track(msg):
            # Flip the activity entry to failed when the tool result says isError (shown red in the menubar).
            if tool_ev is not None and msg["type"] == "http.response.body" and b'"isError":true' in msg.get("body", b""):
                tool_ev["ok"] = False
            await send(msg)

        async def replay():
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        return await self.mcp(scope, replay, send_track)

    async def _download(self, rest: str, send):
        tok = rest.split("/")[2] if rest.count("/") >= 2 else ""
        sh = system.SHARES.get(tok)
        if state.is_paused():
            return await _send_json(send, 503, {"error": "paused by the user"})
        if not sh or sh["expires"] < time.time() or not os.path.isfile(sh["path"]):
            return await _send_json(send, 404, {"error": "expired or unknown link"})
        import mimetypes
        size = os.path.getsize(sh["path"])
        ctype = mimetypes.guess_type(sh["path"])[0] or "application/octet-stream"
        from urllib.parse import quote
        base = os.path.basename(sh["path"])
        name = base.encode("ascii", "replace").decode().replace('"', "'")
        await send({"type": "http.response.start", "status": 200, "headers": [
            (b"content-type", ctype.encode()), (b"content-length", str(size).encode()),
            (b"content-disposition",
             f"attachment; filename=\"{name}\"; filename*=UTF-8''{quote(base)}".encode())]})
        with open(sh["path"], "rb") as f:
            while chunk := await asyncio.to_thread(f.read, 1 << 20):
                await send({"type": "http.response.body", "body": chunk, "more_body": True})
        await send({"type": "http.response.body", "body": b""})
        state.events.add(kind="system", name="download", summary=os.path.basename(sh["path"]))

    async def _webhook(self, scope, receive, send):
        body = await _read_body(receive)
        headers = {k.decode(): v.decode(errors="replace") for k, v in scope.get("headers", [])}
        try:
            data = json.loads(body)
        except ValueError:
            data = {"raw": body.decode(errors="replace")[:4000]}
        text = _find_text(data)
        verified = _verify_sig(headers, body)
        etype = str((data.get("type") or data.get("event")) if isinstance(data, dict) else "unknown")[:80]
        silent = not text
        if silent:  # e.g. a scheduled action that finished with closure "silent": no message
            text = _describe_silent(etype, data)
        state.inbox.add(type=etype, text=text, data=data, read=silent, verified=verified)
        if verified is False:
            log.warning("webhook signature/timestamp did NOT verify (accepted via path secret)")
        state.events.add(kind="webhook", name=str(etype), summary=(text or "")[:120], ok=True)
        if not silent:
            asyncio.get_running_loop().run_in_executor(None, _notify, "Fo", text)
        return await _send_json(send, 200, {"ok": True})


def _describe_silent(etype: str, data: Any) -> str:
    """One readable line for a webhook that carries no message text."""
    r = data.get("reply") if isinstance(data, dict) and isinstance(data.get("reply"), dict) else {}
    what = {"schedule.fired": "Scheduled action ran"}.get(etype, f"Fo event {etype}")
    bits = [b for b in (r.get("status"), f"closure {r['closure']}" if r.get("closure") else "",
                        f"via {r['channel']}" if r.get("channel") else "") if b]
    return f"{what}, no message" + (f" ({', '.join(bits)})" if bits else "")


def _find_text(obj: Any, depth: int = 0) -> str:
    """First non-empty string under a text-ish key, searched breadth-first."""
    if depth > 4:
        return ""
    if isinstance(obj, dict):
        for k in ("text", "reply", "message", "content", "body", "summary", "title"):
            v = obj.get(k)
            if isinstance(v, str) and v.strip():
                return v
        for v in obj.values():
            if isinstance(v, (dict, list)):
                t = _find_text(v, depth + 1)
                if t:
                    return t
    elif isinstance(obj, list):
        for v in obj:
            t = _find_text(v, depth + 1)
            if t:
                return t
    return ""


def _verify_sig(h: dict[str, str], body: bytes) -> bool | None:
    """Standard Webhooks: v1,base64(HMAC-SHA256(secret, id.ts.body)). None = no secret configured."""
    import base64
    import hashlib
    f = state.STATE / "webhook-secret"
    if not f.exists():
        return None
    secret = f.read_text().strip()
    try:
        key = base64.b64decode(secret.split("_", 1)[1]) if secret.startswith("whsec_") else secret.encode()
        if abs(time.time() - int(h.get("webhook-timestamp", "0"))) > 600:
            return False  # stale/replayed delivery
    except Exception:  # noqa: BLE001
        return False
    msg = f"{h.get('webhook-id', '')}.{h.get('webhook-timestamp', '')}.".encode() + body
    want = base64.b64encode(hmac.new(key, msg, hashlib.sha256).digest()).decode()
    for sig in h.get("webhook-signature", "").split():
        if hmac.compare_digest(sig.split(",", 1)[-1], want):
            return True
    return False


def _notify(title: str, msg: str) -> None:
    try:
        subprocess.run(["osascript", "-e", f"display notification {json.dumps(msg[:200])} "
                        f"with title {json.dumps(title)}"], timeout=10, capture_output=True)
    except Exception:  # noqa: BLE001
        pass


# --------------------------------------------------------------------------- local API
def _authed(req: Request) -> bool:
    tok = state.local_token()
    got = req.headers.get("x-fo-bridge-token", "")
    return bool(tok) and hmac.compare_digest(got.encode("utf-8", "replace"), tok.encode())


def guarded(fn):
    async def wrap(req: Request):
        if not _authed(req):
            return JSONResponse({"ok": False, "error": "unauthorized"}, 401)
        try:
            return await fn(req)
        except Exception as e:  # noqa: BLE001
            log.exception("local api error")
            return JSONResponse({"ok": False, "error": f"{type(e).__name__}: {e}"}, 500)
    return wrap


async def status(req: Request):
    url = state.mcp_url()
    return JSONResponse({
        "ok": True, "version": __version__, "uptime_s": int(time.time() - state.STARTED),
        "paused": state.is_paused(), "mcp_url": url,
        "mcp_url_masked": url.replace(state.path_secret(), "••••"),
        "public_ok": HEALTH["public_ok"],
        "fo": {"authorized": fo.authorized, "tools": [t["name"] for t in fo.tools], "error": fo.error},
        "perms": apple.CACHE,
        "setup": state.setup_state(),
        "beeper": {"authorized": beeper.authorized, "tools": [t["name"] for t in beeper.tools],
                   "error": beeper.error},
        "events": state.events.tail(30),
        "inbox_unread": sum(1 for i in state.inbox_items(100) if not i["read"]),
    })


async def pause(req: Request):
    try:
        secs = float(req.query_params.get("seconds") or 0)
    except ValueError:
        secs = 0
    state.set_paused(True, secs)
    state.events.add(kind="system", name="pause", summary="Mac control paused by user")
    return JSONResponse({"ok": True})


async def resume(req: Request):
    state.set_paused(False)
    state.events.add(kind="system", name="resume", summary="Mac control resumed")
    return JSONResponse({"ok": True})


async def fo_login(req: Request):
    cl = beeper if req.query_params.get("service") == "beeper" else fo

    async def run():
        try:
            await cl.refresh_tools(interactive=True)
            state.events.add(kind="system", name=f"{cl.name}_linked", summary=f"{len(cl.tools)} tools")
        except BaseException as e:  # noqa: BLE001
            subs = getattr(e, "exceptions", None) or [e]
            msg = "; ".join(f"{type(x).__name__}: {x}" for x in subs)
            log.warning("fo link failed: %s", msg)
            state.events.add(kind="system", name="fo_link_failed", summary=msg[:200], ok=False)
    asyncio.create_task(run())
    cl.auth_url = None
    for _ in range(40):
        await asyncio.sleep(0.25)
        if cl.auth_url or cl.tools:
            break
    return JSONResponse({"ok": True, "auth_url": cl.auth_url, "tools": [t["name"] for t in cl.tools]})


async def oauth_callback(req: Request):
    # Browser redirect target; it is loopback-only and carries the PKCE-bound code.
    from mcp.shared.auth import AuthorizationCodeResult
    q = req.query_params
    code = q.get("code")
    cl = PENDING[-1] if PENDING else None
    if cl and cl.pending and not cl.pending.done():
        if code:
            cl.pending.set_result(AuthorizationCodeResult(code=code, state=q.get("state"), iss=q.get("iss")))
        else:
            cl.pending.set_exception(RuntimeError(req.query_params.get("error", "no code")))
    return HTMLResponse(f"<h3>{cl.name if cl else 'Account'} linked to this Mac. You can close this tab.</h3>")


async def fo_send(req: Request):
    b = await req.json()
    text = (b.get("text") or "").strip()
    if not text:
        return JSONResponse({"ok": False, "error": "empty"}, 400)
    r = await fo.send(text, b.get("conversationId"), bool(b.get("new")))
    return JSONResponse({"ok": r["ok"], "reply": r["text"], "status": r["status"],
                         "conversationId": r["conversationId"], "structured": r["structured"]})


async def fo_call(req: Request):
    b = await req.json()
    return JSONResponse(await fo.call(b["tool"], b.get("arguments") or {}))


async def fo_tools(req: Request):
    if req.query_params.get("refresh"):
        await fo.refresh_tools()
    return JSONResponse({"tools": fo.tools, "error": fo.error})


async def get_inbox(req: Request):
    return JSONResponse({"items": state.inbox_items(int(req.query_params.get("n", 20)))})


async def inbox_read(req: Request):
    state.mark_inbox_read()
    return JSONResponse({"ok": True})


async def perms(req: Request):
    if req.query_params.get("refresh") or not apple.CACHE["checked_at"]:
        await asyncio.to_thread(apple.check_and_cache)
    return JSONResponse(apple.CACHE)


async def perms_fix(req: Request):
    item = (await req.json()).get("item", "")
    return JSONResponse(await asyncio.to_thread(apple.fix, item))


async def perms_loop() -> None:
    await asyncio.sleep(20)
    first = True
    while True:
        try:
            # Full check (launches apps, samples the mic) only at startup; then cheap probes every 6h.
            await asyncio.to_thread(apple.check_and_cache, 25, first)
            first = False
        except Exception:  # noqa: BLE001
            log.exception("permissions check failed")
        await asyncio.sleep(6 * 3600)


async def setup_page(req: Request):
    # Loopback-only page opened with a single-use nonce (minted with the token), so the token
    # itself never lands in the URL / browser history.
    n = req.query_params.get("n", "")
    if not n or SETUP_NONCES.pop(n, 0) < time.time():
        return PlainTextResponse("link expired: open it again from the FoBridge menubar (Setup assistant) "
                                 "or run `fo-bridge setup`", 401)
    html = (Path(__file__).parent / "setup.html").read_text()
    return HTMLResponse(html.replace("__TOKEN__", state.local_token())
                        .replace("__MCP_URL__", state.mcp_url())
                        .replace("__WEBHOOK_URL__", state.mcp_url()[:-4] + "/webhook"),
                        headers={"cache-control": "no-store", "referrer-policy": "no-referrer"})


SETUP_NONCES: dict[str, float] = {}


async def setup_nonce(req: Request):
    import secrets as _s
    n = _s.token_urlsafe(18)
    SETUP_NONCES[n] = time.time() + 120
    return JSONResponse({"url": f"http://127.0.0.1:{state.LOCAL_PORT}/setup?n={n}"})


async def setup_webhook_secret(req: Request):
    sec = ((await req.json()).get("secret") or "").strip()
    if not sec.startswith("whsec_") or len(sec) < 20:
        return JSONResponse({"ok": False, "error": "expected a whsec_... signing secret"}, 400)
    f = state.STATE / "webhook-secret"
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(sec)
    return JSONResponse({"ok": True})


async def setup_done(req: Request):
    (state.STATE / "onboarded").write_text(state.now())
    state.events.add(kind="system", name="setup_done", summary="setup assistant completed")
    return JSONResponse({"ok": True})


async def run_selftest(req: Request):
    r = await asyncio.to_thread(subprocess.run, [sys.executable, "-m", "fo_bridge.selftest"],
                                capture_output=True, text=True, timeout=900)
    return JSONResponse({"ok": r.returncode == 0, "output": r.stdout[-6000:] + r.stderr[-2000:]})


async def get_events(req: Request):
    return JSONResponse({"events": state.events.tail(int(req.query_params.get("n", 50)))})


def local_app() -> Starlette:
    g = guarded
    return Starlette(routes=[
        Route("/status", g(status)), Route("/events", g(get_events)),
        Route("/pause", g(pause), methods=["POST"]), Route("/resume", g(resume), methods=["POST"]),
        Route("/fo/login", g(fo_login), methods=["POST"]), Route("/fo/send", g(fo_send), methods=["POST"]),
        Route("/fo/call", g(fo_call), methods=["POST"]), Route("/fo/tools", g(fo_tools)),
        Route("/perms", g(perms)), Route("/perms/fix", g(perms_fix), methods=["POST"]), Route("/inbox", g(get_inbox)), Route("/inbox/read", g(inbox_read), methods=["POST"]),
        Route("/oauth/callback", oauth_callback), Route("/setup", setup_page),
        Route("/setup/webhook-secret", g(setup_webhook_secret), methods=["POST"]),
        Route("/setup/done", g(setup_done), methods=["POST"]),
        Route("/setup/nonce", g(setup_nonce), methods=["POST"]), Route("/selftest", g(run_selftest), methods=["POST"]),
        Route("/healthz", lambda r: PlainTextResponse("ok")),
    ])


# --------------------------------------------------------------------------- background
async def health_loop() -> None:
    url = f"{state.PUBLIC_URL}/healthz"
    async with httpx.AsyncClient(timeout=15) as c:
        while True:
            if not state.PUBLIC_URL:
                ok = False
            else:
                try:
                    ok = (await c.get(url)).status_code == 200
                except Exception:  # noqa: BLE001
                    ok = False
                ip = state.CONFIG.get("health_resolve_ip")
                if not ok and ip:
                    # Optional: a local resolver that negative-caches DNS can make a working tunnel
                    # look down; retry against a known edge IP (e.g. any Cloudflare IP for a proxied host).
                    from urllib.parse import urlsplit
                    host = urlsplit(state.PUBLIC_URL).hostname
                    r = await asyncio.to_thread(subprocess.run, [
                        "curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-m", "15",
                        "--resolve", f"{host}:443:{ip}", url], capture_output=True, text=True)
                    ok = r.stdout.strip() == "200"
            if ok != HEALTH["public_ok"]:
                state.events.add(kind="system", name="public_endpoint",
                                 summary="reachable" if ok else "UNREACHABLE", ok=ok)
            HEALTH["public_ok"] = ok
            # Alert once when Fo has been unable to reach the Mac for 10 minutes, and on recovery.
            if not ok:
                HEALTH.setdefault("down_since", time.time())
                if not HEALTH.get("alerted") and time.time() - HEALTH["down_since"] > 600:
                    HEALTH["alerted"] = True
                    await asyncio.to_thread(_notify, "FoBridge", "Fo can't reach this Mac for 10+ min "
                                            "(tunnel or internet down). Retrying automatically.")
            else:
                if HEALTH.get("alerted"):
                    await asyncio.to_thread(_notify, "FoBridge", "Fo can reach this Mac again.")
                HEALTH.pop("down_since", None)
                HEALTH.pop("alerted", None)
            _rotate_log_inplace()
            try:
                await asyncio.to_thread(extras.ensure_cua_driver)
                await asyncio.to_thread(system.prune_media)
            except Exception:  # noqa: BLE001
                pass
            await asyncio.sleep(60)


def _rotate_log_inplace(max_bytes: int = 20_000_000) -> None:
    """Long uptimes: truncate daemon.log in place (the supervisor's O_APPEND fd keeps working)."""
    p = state.PROJECT / "logs" / "daemon.log"
    try:
        if p.stat().st_size > max_bytes:
            data = p.read_bytes()[-2_000_000:]
            (p.parent / "daemon.log.1").write_bytes(data)
            os.truncate(p, 0)
    except OSError:
        pass


async def orphan_loop() -> None:
    """Exit if the FoBridge.app supervisor died (we'd be reparented to launchd, pid 1)."""
    if os.environ.get("FO_BRIDGE_STANDALONE") == "1":
        return
    while True:
        await asyncio.sleep(5)
        if os.getppid() == 1:
            log.warning("supervisor gone; exiting so the new supervisor can take over")
            os._exit(0)


async def fo_warm_loop() -> None:
    while True:
        for cl in (fo, beeper):
            if cl.authorized:
                try:
                    await cl.refresh_tools()
                except Exception:  # noqa: BLE001
                    pass
        await asyncio.sleep(1800)


def _kill_stale() -> None:
    """A crashed supervisor can orphan an old daemon that still holds the ports."""
    # Only this checkout's daemon (its own .venv path), so other installs on the Mac are left alone.
    import re
    exe = re.escape(str(state.PROJECT / ".venv" / "bin" / "fo-bridge"))
    r = subprocess.run(["pgrep", "-f", rf"^[^ ]*python[^ ]* {exe} serve$"], capture_output=True, text=True)
    pids = [p for p in map(int, r.stdout.split()) if p != os.getpid()]
    for pid in pids:
        try:
            os.kill(pid, 15)
        except OSError:
            pass
    for _ in range(50):
        alive = [p for p in pids if _alive(p)]
        if not alive:
            return
        time.sleep(0.1)
    for pid in alive:
        try:
            os.kill(pid, 9)
        except OSError:
            pass


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


async def serve() -> None:
    _kill_stale()
    mcp_app, gate = build_mcp()
    JOB_NOTIFIER.loop = asyncio.get_running_loop()
    servers = [
        uvicorn.Server(uvicorn.Config(PublicApp(mcp_app), host="127.0.0.1", port=state.PUBLIC_PORT,
                                      log_level="warning", access_log=False, timeout_keep_alive=75,
                                      timeout_graceful_shutdown=5)),
        uvicorn.Server(uvicorn.Config(local_app(), host="127.0.0.1", port=state.LOCAL_PORT,
                                      log_level="warning", access_log=False, lifespan="off",
                                      timeout_graceful_shutdown=5)),
    ]
    state.events.add(kind="system", name="daemon_start", summary=f"v{__version__}")
    bg = [asyncio.create_task(health_loop()), asyncio.create_task(fo_warm_loop()),
          asyncio.create_task(orphan_loop()), asyncio.create_task(perms_loop())]
    try:
        await asyncio.gather(*(s.serve() for s in servers))
    finally:
        for t in bg:
            t.cancel()
        gate.shutdown(kill_running=False)


# --------------------------------------------------------------------------- CLI
def _local(method: str, path: str, body: dict | None = None, timeout: float = 200) -> dict:
    r = httpx.request(method, f"http://127.0.0.1:{state.LOCAL_PORT}{path}", json=body,
                      headers={"x-fo-bridge-token": state.local_token()}, timeout=timeout)
    return r.json()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="fo-bridge")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve")
    sub.add_parser("url", help="print the MCP URL to paste into Fo (contains the secret)")
    sub.add_parser("status")
    lg = sub.add_parser("login", help="link an account: fo (default) or beeper (opens browser)")
    lg.add_argument("service", nargs="?", default="fo", choices=["fo", "beeper"])
    s = sub.add_parser("send", help="send a message to Fo")
    s.add_argument("text", nargs="+")
    c = sub.add_parser("call", help="call a Fo MCP tool")
    c.add_argument("tool")
    c.add_argument("json_args", nargs="?", default="{}")
    sub.add_parser("tools")
    pp = sub.add_parser("perms", help="macOS permissions check (may pop prompts); --fix ITEM|all")
    pp.add_argument("--fix", default="")
    sub.add_parser("selftest", help="call every read-only tool through the MCP endpoint")
    sub.add_parser("setup", help="open the setup assistant in the browser")
    sub.add_parser("mcp", help="stdio MCP server for local agents (ask_fo, fo_inbox, fo_bridge_health)")
    sub.add_parser("pause")
    sub.add_parser("resume")
    a = p.parse_args(argv)
    if a.cmd == "serve":
        logging.basicConfig(level=logging.INFO, stream=sys.stderr,
                            format="%(asctime)s %(levelname)s %(name)s %(message)s")
        for noisy in ("httpx", "httpx2", "httpcore", "mcp.client.streamable_http"):
            logging.getLogger(noisy).setLevel(logging.WARNING)
        state.path_secret(), state.local_token()
        asyncio.run(serve())
        return 0
    if a.cmd == "selftest":
        from .selftest import main as st
        return st()
    if a.cmd == "mcp":
        from .local_mcp import main as m
        return m()
    if a.cmd == "setup":
        subprocess.run(["open", _local("POST", "/setup/nonce")["url"]])
        return 0
    if a.cmd == "url":
        print(state.mcp_url())
        return 0
    out = {
        "status": lambda: _local("GET", "/status"),
        "login": lambda: _local("POST", f"/fo/login?service={a.service}"),
        "send": lambda: _local("POST", "/fo/send", {"text": " ".join(a.text)}),
        "call": lambda: _local("POST", "/fo/call", {"tool": a.tool, "arguments": json.loads(a.json_args)}),
        "tools": lambda: _local("GET", "/fo/tools?refresh=1"),
        "perms": lambda: _local("POST", "/perms/fix", {"item": a.fix}, timeout=600) if a.fix
        else _local("GET", "/perms?refresh=1", timeout=600),
        "pause": lambda: _local("POST", "/pause"),  # add ?seconds=N for a timed pause
        "resume": lambda: _local("POST", "/resume"),
    }[a.cmd]()
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
