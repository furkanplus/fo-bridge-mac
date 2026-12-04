"""Local management console.

A read-mostly web UI over the same state the tools use: what Poke ran, job output,
PTY sessions, the GUI audit trail, and the health of the gate itself.

Security design, driven by one fact about this deployment: **the Poke tunnel is a
generic HTTP reverse proxy to our MCP port**. It parses any HTTP request and
forwards it to ``localhost:<port>``. So anything served there is reachable *by
Poke*. A console that can read every command and kill every job must not live
there.

Therefore:

* **Separate port** (default 9122), **loopback only**, never pointed at by a tunnel.
* **Authentication off by default**, by operator decision, so the console is easy
  to reach over the tailnet. The bind address is therefore the real boundary: it
  stays loopback unless ``BPG_MANAGEMENT_HOST`` selects a Tailscale address. Set
  ``BPG_MANAGEMENT_AUTH=token`` (or ``token-url``) to require the secret again —
  the machinery is all still there.
* **Cookie session + CSRF token** on every mutating action, and an ``Origin``
  check, because a random web page in your browser can POST to 127.0.0.1.
* **Everything escaped and bounded.** Job commands and output are attacker-chosen
  (Poke picks them), so this is an XSS surface; a strict CSP is sent as well.

It runs in both stdio and HTTP modes, on its own thread and event loop.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import ipaddress
import json
import os
import secrets
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

from .config import Config
from .errors import ValidationError
from .fdwatch import snapshot as fd_snapshot
from .health import health
from .jobs import JobManager
from .logging_setup import get_logger
from .permissions import (
    PANE_TITLES,
    PROMPTABLE,
    check_status,
    fda_candidates,
    grants_report,
    gui_session_available,
    helper_grants,
    request_our_permissions,
    request_permission,
    request_permissions,
    revoke_permission,
)
from .sessions import SessionManager
from .storage import ensure_private_dir

log = get_logger(__name__)

# Pill classes for the per-binary grant table. "missing" is styled muted on purpose:
# it is not a refusal, just an absence, and should not look like one.
STATE_PILL = {"granted": "ok", "denied": "degraded", "missing": "muted"}

COOKIE_NAME = "bpg_session"
SESSION_TTL = 12 * 3600
MAX_PAGE_LINES = 200
MAX_PAGE_BYTES = 64_000

CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

# CGNAT range Tailscale allocates from (100.64.0.0/10) and its IPv6 ULA prefix.
TAILSCALE_V4 = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_V6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")

AUTH_MODES = ("token", "token-url", "none")


def tailscale_ip() -> str | None:
    """Discover this node's Tailscale IPv4, so the console can bind tailnet-only."""
    for binary in (
        "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
        "/usr/local/bin/tailscale",
        shutil.which("tailscale") or "",
    ):
        if not binary or not os.access(binary, os.X_OK):
            continue
        try:
            completed = subprocess.run(
                [binary, "status", "--json"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if completed.returncode != 0:
                continue
            data = json.loads(completed.stdout or "{}")
        except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
            continue
        for address in (data.get("Self") or {}).get("TailscaleIPs") or []:
            parsed = ipaddress.ip_address(address)
            if parsed.version == 4:
                return str(parsed)
    return None


def _is_reachable_target(host: str) -> bool:
    """Loopback and Tailscale addresses only, unless explicitly overridden."""
    if host in LOOPBACK_HOSTS:
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address in TAILSCALE_V4 or address in TAILSCALE_V6


@dataclass(frozen=True, slots=True)
class ManagementSettings:
    enabled: bool = True
    host: str = "127.0.0.1"
    port: int = 9122
    token: str | None = None
    token_path: Path | None = None
    # No authentication by default, by operator decision: the console is meant to
    # be reachable over the tailnet without a login step. The bind address is the
    # real boundary here, so keep it loopback unless BPG_MANAGEMENT_HOST says
    # otherwise. Set auth=token / token-url to require the secret again.
    auth: str = "none"
    csrf: bool = True
    # Extra origins allowed to submit forms, e.g. the HTTPS name Tailscale Serve
    # publishes this console on. Without this, serving the console through a
    # reverse proxy makes every toggle/kill/nudge POST fail the Origin check.
    extra_origins: tuple[str, ...] = ()

    @classmethod
    def from_env(cls, env: dict[str, str], state_dir: Path) -> ManagementSettings:
        state_dir = Path(state_dir)  # callers reasonably pass either

        def flag(name: str, default: bool) -> bool:
            raw = env.get(name)
            if raw is None:
                return default
            return raw.strip().lower() in {"1", "true", "yes", "on"}

        raw_host = (env.get("BPG_MANAGEMENT_HOST") or "127.0.0.1").strip()
        if raw_host == "auto":
            discovered = tailscale_ip()
            raw_host = discovered or "127.0.0.1"
        if not _is_reachable_target(raw_host) and not flag("BPG_MANAGEMENT_ALLOW_PUBLIC", False):
            # Fail closed: bind loopback or the tailnet address only. Reaching the
            # console from elsewhere is an SSH-tunnel or Tailscale problem, not
            # something to solve by binding every interface.
            raise ValueError(
                f"BPG_MANAGEMENT_HOST={raw_host!r} is neither loopback nor a Tailscale "
                "address. Use 127.0.0.1, the node's tailnet IP, 'auto', or set "
                "BPG_MANAGEMENT_ALLOW_PUBLIC=1 if you really mean it."
            )

        auth = (env.get("BPG_MANAGEMENT_AUTH") or "none").strip().lower()
        if auth not in AUTH_MODES:
            raise ValueError(f"BPG_MANAGEMENT_AUTH must be one of {AUTH_MODES}, got {auth!r}")

        token_path = Path(
            env.get("BPG_MANAGEMENT_TOKEN_FILE") or (state_dir / "management-token")
        ).expanduser()
        token = env.get("BPG_MANAGEMENT_TOKEN") or _read_or_create_token(token_path)
        return cls(
            enabled=flag("BPG_MANAGEMENT_ENABLED", True),
            host=raw_host,
            port=int(env.get("BPG_MANAGEMENT_PORT") or 9122),
            token=token,
            token_path=token_path,
            auth=auth,
            csrf=flag("BPG_MANAGEMENT_CSRF", True),
            extra_origins=tuple(
                o.strip().rstrip("/")
                for o in (env.get("BPG_MANAGEMENT_EXTRA_ORIGINS") or "").split(",")
                if o.strip()
            ),
        )

    @property
    def auth_required(self) -> bool:
        return self.auth in {"token", "token-url"}

    def public_summary(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "host": self.host,
            "port": self.port,
            "auth": self.auth,
            "auth_required": self.auth_required,
            "csrf": self.csrf,
            "extra_origins": list(self.extra_origins),
            "token_path": str(self.token_path) if self.token_path else None,
            "note": (
                "Authentication is OFF by default, so the bind address is the only boundary. "
                "Loopback unless BPG_MANAGEMENT_HOST selects a Tailscale address."
            ),
        }


def _read_or_create_token(path: Path) -> str | None:
    """Load the management token, generating and persisting one on first run."""
    try:
        if path.is_file():
            existing = path.read_text("utf-8").strip()
            if existing:
                return existing
        ensure_private_dir(path.parent)
        token = secrets.token_urlsafe(32)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(token)
        return token
    except OSError as exc:  # pragma: no cover - unwritable state dir
        log.warning(
            "could not persist management token", extra={"detail": f"{type(exc).__name__}: {exc}"}
        )
        return None


# ------------------------------------------------------------------ rendering
_STYLE = """
body{font:13px/1.5 -apple-system,BlinkMacSystemFont,sans-serif;margin:0;
background:#0f1115;color:#d7dae0}
header{padding:12px 20px;background:#161a22;border-bottom:1px solid #262c38;
display:flex;gap:18px;align-items:center;flex-wrap:wrap}
header b{color:#fff}
nav a{color:#7aa2f7;text-decoration:none;margin-right:14px}
main{padding:20px;max-width:1200px}
table{border-collapse:collapse;width:100%;margin:10px 0}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #262c38;vertical-align:top}
th{color:#8b94a7;font-weight:600;font-size:11px;
text-transform:uppercase}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
pre{background:#0a0c10;border:1px solid #262c38;border-radius:6px;
padding:10px;overflow:auto;white-space:pre-wrap;word-break:break-word;max-height:420px}
.card{background:#141821;border:1px solid #262c38;border-radius:8px;
padding:12px 16px;margin-bottom:14px}
.pill{display:inline-block;padding:1px 8px;border-radius:10px;font-size:11px;
background:#232a36;color:#9aa4b8}
.succeeded,.ok{background:#12351f;color:#5fd68a}
.failed,.degraded{background:#3a1a1a;color:#ff8f8f}
.running{background:#1b2b40;color:#7aa2f7}
.terminated,.expired{background:#2f2a17;color:#e3c168}
.muted{color:#7c8496;font-size:12px}
input,button{font:inherit;padding:6px 10px;border-radius:6px;
border:1px solid #2d3542;background:#0f1319;color:#d7dae0}
button{background:#1d2634;cursor:pointer}
button:hover{background:#27354a}
"""


def _esc(value: Any) -> str:
    """Escape everything. Job commands and output are Poke-chosen, i.e. untrusted."""
    return html.escape("" if value is None else str(value), quote=True)


def _when(epoch: object) -> str:
    """Epoch seconds -> local wall-clock time.

    Jobs record ``queued_wall`` / ``started_wall`` / ``ended_wall`` as floats. A duration
    tells you how long something took but not *when*, which is the thing you actually want
    when reading a list of jobs.

    Shows just the time for today and a date for anything else, since "11:42:03" is
    ambiguous the moment a list spans midnight. Returns "-" rather than inventing a value
    when the field is absent, which is the case for a job that never started.
    """
    try:
        value = float(epoch)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "-"
    if value <= 0:
        return "-"
    when = time.localtime(value)
    same_day = time.localtime()[:3] == when[:3]
    return time.strftime("%H:%M:%S" if same_day else "%d %b %H:%M:%S", when)


def _page(title: str, body: str, head_extra: str = "") -> str:
    """``head_extra`` carries a <meta http-equiv="refresh"> for pages that poll.

    A meta refresh rather than script: the console's CSP has no script-src, so inline JS is
    blocked, and a navigation is not something CSP can block.
    """
    nav = (
        "<header><b>better-poke-gate</b><nav>"
        "<a href='/'>dashboard</a><a href='/jobs'>jobs</a>"
        "<a href='/tools'>tools</a><a href='/sessions'>sessions</a>"
        "<a href='/coding'>coding</a>"
        "<a href='/permissions'>permissions</a>"
        "<a href='/audit'>gui audit</a>"
        "<a href='/settings'>settings</a></nav>"
        f"<span class='muted' style='margin-left:auto'>{_esc(title)}</span>"
        f"</header><main>{body}</main>"
    )
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        f"{head_extra}<title>{_esc(title)}</title><style>{_STYLE}</style></head>"
        f"<body>{nav}</body></html>"
    )


def _trunc(text: str) -> str:
    if len(text) > MAX_PAGE_BYTES:
        return text[:MAX_PAGE_BYTES] + f"\n… truncated ({len(text)} bytes total)"
    return text


# ---------------------------------------------------------------------- app
def build_app(config: Config, gate: Any) -> Any:
    """Build the Starlette app. Imported lazily so stdio-only users need no import."""
    from starlette.applications import Starlette
    from starlette.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
    from starlette.routing import Route

    settings: ManagementSettings = gate.management_settings
    secret = (settings.token or "").encode("utf-8")

    def make_cookie() -> tuple[str, str]:
        """Return (cookie value, csrf token). The payload is signed, not encrypted."""
        csrf = secrets.token_urlsafe(16)
        payload = f"{secrets.token_urlsafe(16)}.{int(time.time()) + SESSION_TTL}.{csrf}"
        signature = hmac.new(secret, payload.encode(), hashlib.sha256).hexdigest()[:32]
        return f"{payload}.{signature}", csrf

    def check_cookie(value: str | None) -> str | None:
        """Return the csrf token if the cookie is a valid, unexpired session."""
        if not value:
            return None
        parts = value.split(".")
        if len(parts) != 4:
            return None
        sid, expiry, csrf, signature = parts
        payload = f"{sid}.{expiry}.{csrf}"
        expected = hmac.new(secret, payload.encode(), hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(signature, expected):
            return None
        try:
            if int(expiry) < time.time():
                return None
        except ValueError:
            return None
        return csrf

    def session_csrf(request: Any) -> str | None:
        existing = check_cookie(request.cookies.get(COOKIE_NAME))
        if existing is not None:
            return existing
        # With auth off there is no cookie on the request yet; the middleware mints
        # one for this response. Render against that same value, otherwise the form
        # ships an empty token and every submission 403s.
        pending = getattr(request.state, "bpg_pending_session", None)
        return check_cookie(pending) if pending else None

    def origin_ok(request: Any, token_proven: bool = False) -> bool:
        """Reject cross-site form posts. DNS-rebinding defence for a local port.

        ``token_proven`` means the CSRF check already passed for this request, which is
        what licenses a null Origin. See the null branch below.

        The allowlist below is a belt-and-braces second opinion; the primary test is
        whether the request is *actually* same-origin, meaning the browser's Origin
        host:port matches the host it addressed. That is the definition, and it covers
        every way this console gets reached -- bare hostname, tailnet IP, explicit port,
        http or https -- without the operator having to enumerate them.

        DNS rebinding is still blocked, because that is precisely a case where the two
        disagree: an attacker's page at evil.com posting to this console sends
        Origin: https://evil.com with Host: localhost, which does not match.
        """
        origin = (request.headers.get("origin") or "").rstrip("/")
        if not origin:
            return True  # same-origin navigations may omit it

        if origin.lower() == "null":
            # A literal "null" Origin is sent by sandboxes, file:// pages, some privacy
            # modes and embedded browsers. It is also trivially forgeable, so it is NOT
            # accepted on its own -- but it is safe when the CSRF check has already
            # passed, because that is proof the request came from a context that had
            # this console's page.
            #
            # The chain: the session cookie is HttpOnly and SameSite=strict, so a
            # cross-site request does not carry it at all, and the CSRF token is an HMAC
            # bound to that session and unreadable cross-origin. A valid token therefore
            # cannot be produced by an attacker's page, however it obtained the "null"
            # origin. Without a valid token this stays refused.
            if token_proven:
                log.info("console form post with a null Origin", extra={"detail": "csrf verified"})
                return True
            log.warning(
                "console form post refused",
                extra={"detail": "origin=null with no valid CSRF token"},
            )
            request.state.rejected_origin = origin
            return False

        host = (request.headers.get("host") or "").rstrip("/")
        if host and urlsplit(origin).netloc.lower() == host.lower():
            return True

        allowed = {
            f"http://{settings.host}:{settings.port}",
            f"http://localhost:{settings.port}",
            # Reverse-proxied names, e.g. https://dash.example.ts.net when
            # Tailscale Serve fronts this console. Both schemes, because a browser given
            # a bare hostname defaults to http and was then refused on every form post.
            *settings.extra_origins,
        }
        for configured in settings.extra_origins:
            host_only = configured.split("://", 1)[-1]
            allowed.add(f"http://{host_only}")
            allowed.add(f"https://{host_only}")

        if origin in allowed:
            return True

        # Log what was actually refused. Two rounds of "it says origin" were spent
        # guessing at this before the origin was recorded anywhere.
        log.warning(
            "console form post refused",
            extra={
                "detail": f"origin={origin} host={host or '-'} "
                f"extra_origins={list(settings.extra_origins)}"
            },
        )
        request.state.rejected_origin = origin
        return False

    def require_auth(request: Any) -> Any:
        if not settings.auth_required or session_csrf(request):
            return None
        if request.headers.get("accept", "").startswith("application/json"):
            return JSONResponse({"error": "unauthenticated"}, status_code=401)
        return RedirectResponse("/login", status_code=303)

    def check_csrf(supplied: Any, expected: str | None) -> bool:
        """Compare a submitted CSRF token against the session's.

        Accepts either a query parameter or a form field, because the rendered
        forms POST a hidden input while API-ish callers use the query string.
        """
        token = expected or ""
        return bool(token) and hmac.compare_digest(str(supplied or ""), token)

    def authorize_mutation(request: Any, form: Any) -> str | None:
        """Authorise a mutating request. Returns an error string, or None if allowed.

        All four combinations of the two switches are handled explicitly, because
        ``auth=none`` (the default) means there may be no session cookie at all, and
        CSRF still needs something to bind a token to. When auth is off a session
        cookie is still issued by _SessionBootstrap -- purely as the CSRF anchor,
        not as a login.
        """
        csrf = session_csrf(request)
        if settings.auth_required and not csrf:
            return "unauthenticated"
        # Starts False on purpose: with CSRF switched off there is no evidence that this
        # request came from a same-origin context, and absence of a check must never read
        # as a passing check.
        token_proven = False
        if settings.csrf:
            supplied = form.get("csrf") if form is not None else None
            supplied = supplied or request.query_params.get("csrf")
            token_proven = check_csrf(supplied, csrf)
            if not token_proven:
                # Logged because the operator sees only "reload the page", which is no
                # help at all if the console is failing every submission in one browser.
                # A repeated CSRF refusal from the same client is a real bug, not a stale
                # tab, and this is the only way to tell them apart.
                log.warning(
                    "console form post refused",
                    extra={
                        "detail": f"csrf path={request.url.path} "
                        f"token_supplied={supplied is not None} "
                        f"session_present={csrf is not None} "
                        f"origin={request.headers.get('origin') or '-'} "
                        f"cookie={_has_cookie(request)} ua={_ua_family(request)}"
                    },
                )
                return "csrf"
        # Ordered deliberately: the CSRF result is what licenses a null Origin, so it
        # has to be known first.
        if not origin_ok(request, token_proven=token_proven):
            return "origin"
        return None

    # Only the three things authorize_mutation can actually return are policy denials.
    # Anything else is a bad request -- a typo'd tool name, an unparsable argument -- and
    # must not be reported as 403, which claims the caller was refused rather than wrong.
    def _denial_status(reason: str) -> int:
        return {"unauthenticated": 401, "csrf": 403, "origin": 403}.get(reason, 400)

    def _coding_card(gate: Any) -> str:
        listed = gate.coding.list()
        busy = sum(1 for item in listed["sessions"] if item["busy"])
        return (
            f"<div class='card'><b>coding sessions</b> {_esc(listed['count'])} · "
            f"{_esc(busy)} working — <a href='/coding'>view</a></div>"
        )

    def _fd_card(gate: Any) -> str:
        """Descriptor pressure on the dashboard.

        Worth a card because the failure mode is silent until it is not: accept() starts
        refusing connections and the tunnel only sees a 502. Seeing the number is the
        difference between "raise the limit" and "hunt a leak that does not exist".
        """
        snap = fd_snapshot()
        stuck = snap.get("stuck_at_launchd_default", False)
        state = "degraded" if (stuck or snap["at_risk"]) else "ok"
        note = snap["note"]
        pill = f"<span class='pill {state}'>{snap['open']} / {snap['soft_limit']}</span>"
        detail = (
            f"<div class='muted'>{_esc(note)}</div>"
            if stuck or snap["at_risk"]
            else "<div class='muted'>soft limit is a launchd grant, not the kernel ceiling</div>"
        )
        return (
            f"<div class='card'><b>file descriptors</b> {pill}"
            f"{detail}<a href='/api/health'>health json</a></div>"
        )

    def _has_cookie(request: Any) -> bool:
        return COOKIE_NAME in (request.headers.get("cookie") or "")

    def _ua_family(request: Any) -> str:
        """Which browser, coarsely. Safari-specific failures need to be attributable."""
        ua = (request.headers.get("user-agent") or "").lower()
        for name in ("safari", "chrome", "firefox", "edg/", "curl"):
            if name in ua:
                return name
        return "other"

    def _outcome_banner(request: Any) -> str:
        """Render the notice a button redirected back with.

        Shared by every page a button can return to. Without this, a redirect lands on a
        page that silently ignores the query string, which is the same as the button doing
        nothing -- which is exactly how this looked in Safari before.
        """
        notice = str(request.query_params.get("notice") or "")
        problem = str(request.query_params.get("error") or "")
        if problem:
            if problem.startswith("origin (null)"):
                why = (
                    "Your browser sent no usable origin for this request. That is normally a "
                    "privacy setting or a sandboxed/embedded browser. Reload once and click "
                    "again; if it keeps happening the console will have logged the detail."
                )
            elif problem.startswith("origin"):
                why = (
                    "This console refused the request as cross-site. Use the exact address "
                    "from your address bar, including https://."
                )
            else:
                why = {
                    "csrf": (
                        "The page was open too long, or the session changed. Reload the page "
                        "and click again."
                    ),
                    "unauthenticated": "Sign in first.",
                }.get(problem, problem)
            return (
                f"<div class='card degraded'><b>Refused: {_esc(problem)}</b>"
                f"<div>{_esc(why)}</div></div>"
            )
        if notice:
            return f"<div class='card'><b>Done</b><div>{_esc(notice)}</div></div>"
        return ""

    def wants_json(request: Any) -> bool:
        return request.headers.get("accept", "").startswith("application/json")

    def done(
        request: Any,
        back: str,
        notice: str,
        error: str | None = None,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        """Answer a console button the way the caller actually wants to be answered.

        Every button on this console is a browser form post, so the default is a redirect
        back to the page with a readable notice. Returning raw JSON instead navigates the
        operator off the console and leaves them staring at a payload, which is exactly how
        "the buttons don't work" presented in Safari. Callers sending
        Accept: application/json still get the full payload, because scripts depend on it.

        The HTTP status comes from the bare reason, before it is decorated for display:
        looking it up on the decorated string turned every refusal into a 400.
        """
        status = _denial_status(error) if error else 200
        shown = error
        if error == "origin":
            # Name the offending origin. This console is tailnet-only, and the operator is
            # the one who has to fix the address they are using.
            seen = getattr(request.state, "rejected_origin", "")
            if seen:
                shown = f"origin ({seen[:120]})"
        if wants_json(request):
            if error:
                return JSONResponse({"error": shown}, status_code=status)
            return JSONResponse({"ok": True, "notice": notice, **(payload or {})})
        params = {"error" if error else "notice": shown or notice}
        return RedirectResponse(f"{back}?{urlencode(params)}", status_code=303)

    jobs: JobManager = gate.jobs
    sessions: SessionManager = gate.sessions

    # ----------------------------------------------------------- auth routes
    async def login_form(request: Any) -> Any:
        if not settings.auth_required:
            return RedirectResponse("/", status_code=303)
        error = "That token was not accepted." if request.query_params.get("e") else ""
        return HTMLResponse(
            _page(
                "login",
                "<div class='card' style='max-width:420px'>"
                "<h2 style='margin-top:0'>Management console</h2>"
                f"<form method='post' action='/login'>"
                f"<p class='muted'>{_esc(error)}</p>"
                "<input type='password' name='token' placeholder='management token' "
                "autofocus style='width:100%'>"
                "<p><button type='submit'>Sign in</button></p></form>"
                "<p class='muted'>The token is in "
                "<code>&lt;state_dir&gt;/management-token</code> (mode 0600) or was "
                "printed to the server log at startup.</p></div>",
            )
        )

    async def login_submit(request: Any) -> Any:
        form = await request.form()
        supplied = str(form.get("token") or "")
        expected_token = settings.token or ""
        if not settings.auth_required or (
            expected_token and hmac.compare_digest(supplied, expected_token)
        ):
            cookie, _ = make_cookie()
            response = RedirectResponse("/", status_code=303)
            response.set_cookie(
                COOKIE_NAME,
                cookie,
                httponly=True,
                samesite="strict",
                max_age=SESSION_TTL,
                path="/",
            )
            return response
        return RedirectResponse("/login?e=1", status_code=303)

    async def logout(request: Any) -> Any:
        response = RedirectResponse("/login", status_code=303)
        response.delete_cookie(COOKIE_NAME, path="/")
        return response

    # --------------------------------------------------------- read routes
    async def auto_login(request: Any) -> Any:
        """Sign in from a ?token= URL, so bookmarks need no login form.

        This is the convenience option: one click from any tailnet device, but
        still requires the secret. Enabled by BPG_MANAGEMENT_AUTH=token-url.
        """
        if settings.auth != "token-url":
            return None
        supplied = str(request.query_params.get("token") or "")
        expected = settings.token or ""
        if not supplied or not expected or not hmac.compare_digest(supplied, expected):
            return None
        cookie, _ = make_cookie()
        response = RedirectResponse(str(request.url.remove_query_params("token")), status_code=303)
        response.set_cookie(
            COOKIE_NAME, cookie, httponly=True, samesite="strict", max_age=SESSION_TTL, path="/"
        )
        return response

    async def dashboard(request: Any) -> Any:
        if (redirect := await auto_login(request)) is not None:
            return redirect
        if (denied := require_auth(request)) is not None:
            return denied
        banner = _outcome_banner(request)
        report = health(config, jobs, sessions, gate.gui)
        stats = jobs.stats()
        listing = jobs.list_jobs(limit=10)
        counts = stats["by_state"]
        cards = (
            "".join(
                f"<div class='card'><div class='muted'>{_esc(state)}</div>"
                f"<div style='font-size:22px'>{count}</div></div>"
                for state, count in sorted(counts.items())
            )
            or "<div class='card muted'>no jobs recorded yet</div>"
        )
        rows = "".join(
            f"<tr><td><a href='/jobs/{_esc(job['job_id'])}'>{_esc(job['job_id'][:16])}</a></td>"
            f"<td><span class='pill {_esc(job['state'])}'>{_esc(job['state'])}</span></td>"
            f"<td><code>{_esc((job['command'] or '')[:70])}</code></td>"
            f"<td>{_esc(job['pid'])}</td><td>{_esc(job['exit_code'])}</td>"
            f"<td>{_esc(_when(job.get('started_wall')))}</td></tr>"
            for job in listing["jobs"]
        )
        checks = report["checks"]
        return HTMLResponse(
            _page(
                "dashboard",
                f"{banner}"
                f"<div class='card'><b>status</b> <span class='pill {_esc(report['status'])}'>"
                f"{_esc(report['status'])}</span> · uptime {_esc(report['uptime_seconds'])}s · "
                f"pid {_esc(report['pid'])} · live jobs {_esc(stats['live'])}</div>"
                f"<div style='display:flex;gap:12px;flex-wrap:wrap'>{cards}</div>"
                + _nudge_card(gate, request)
                + _fd_card(gate)
                + f"<div class='card'><b>tools</b> "
                f"{_esc(gate.tools.summary()['disabled_count'])} disabled of "
                f"{_esc(len(gate.tools.registered_tools()))} (disabled tools are hidden from "
                f"Poke after a gate restart) — <a href='/tools'>manage</a></div>"
                + _coding_card(gate)
                + "<div class='card'><b>recent jobs</b><table><tr><th>job</th><th>state</th>"
                f"<th>command</th><th>pid</th><th>exit</th><th>started</th></tr>"
                f"{rows}</table></div>"
                "<div class='card'><b>checks</b><table>"
                + "".join(
                    f"<tr><td>{_esc(name)}</td><td>"
                    f"<span class='pill {'ok' if value.get('ok', True) else 'degraded'}'>"
                    f"{'ok' if value.get('ok', True) else 'degraded'}</span>"
                    f"<div class='muted'>{_esc(str(value)[:220])}</div></td></tr>"
                    for name, value in checks.items()
                )
                + "</table></div>",
            )
        )

    async def jobs_page(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        banner = _outcome_banner(request)
        state = request.query_params.get("state")
        try:
            listing = jobs.list_jobs(state=state, limit=100)
        except ValidationError as exc:
            return HTMLResponse(_page("jobs", f"<div class='card'>{_esc(exc.message)}</div>"))
        rows = "".join(
            f"<tr><td><a href='/jobs/{_esc(job['job_id'])}'>{_esc(job['job_id'][:20])}</a></td>"
            f"<td><span class='pill {_esc(job['state'])}'>{_esc(job['state'])}</span></td>"
            f"<td><code>{_esc((job['command'] or '')[:80])}</code></td>"
            f"<td>{_esc(job['pid'])}</td><td>{_esc(job['exit_code'])}</td>"
            f"<td>{_esc(job['signal'])}</td>"
            f"<td>{_esc(_when(job.get('queued_wall')))}</td>"
            f"<td>{_esc(_when(job.get('started_wall')))}</td>"
            f"<td>{_esc(_when(job.get('ended_wall')))}</td>"
            f"<td>{_esc(round(job['duration_seconds'] or 0, 2))}s</td>"
            f"<td class='muted'>{_esc(job.get('label') or '')}</td></tr>"
            for job in listing["jobs"]
        )
        filters = " · ".join(
            f"<a href='/jobs?state={_esc(name)}'>{_esc(name)}</a>"
            for name in ("", "running", "succeeded", "failed", "terminated", "expired")
        )
        live = any(job.get("state") in {"queued", "running"} for job in listing["jobs"])
        refresh = "<meta http-equiv='refresh' content='5'>" if live else ""
        return HTMLResponse(
            _page(
                "jobs",
                f"{banner}"
                + (
                    "<div class='card muted'>live jobs running -- this page updates "
                    "itself every 5 seconds.</div>"
                    if live
                    else ""
                )
                + "<div class='card muted'>filter: "
                + f"{filters} · total {_esc(listing['total'])}</div>"
                "<table><tr><th>job</th><th>state</th><th>command</th><th>pid</th>"
                f"<th>exit</th><th>signal</th><th>queued</th><th>started</th>"
                f"<th>finished</th><th>duration</th><th>label</th></tr>{rows}</table>",
                head_extra=refresh,
            )
        )

    async def job_detail(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        job_id = request.path_params["job_id"]
        try:
            record = jobs.status(job_id, tail_lines=MAX_PAGE_LINES)
        except Exception as exc:
            return HTMLResponse(
                _page("job", f"<div class='card'>{_esc(getattr(exc, 'message', exc))}</div>"),
                status_code=404,
            )
        meta = "".join(
            f"<tr><td>{_esc(key)}</td><td><code>{_esc(record.get(key))}</code></td></tr>"
            for key in (
                "job_id",
                "state",
                "pid",
                "exit_code",
                "signal",
                "cwd",
                "queued_wall",
                "started_wall",
                "ended_wall",
                "duration_seconds",
                "notified",
                "timed_out",
            )
            if key in record
        )
        notify_note = ""
        if record.get("notify_on_completion"):
            notify_note = (
                f"<p class='muted'>pushed to Poke: {_esc(record.get('notified'))}"
                + (f" · {_esc(record.get('notify_error'))}" if record.get("notify_error") else "")
                + "</p>"
            )
        kill = ""
        if record.get("state") in {"running", "queued"}:
            csrf = session_csrf(request)
            kill = (
                f"<form method='post' action='/jobs/{_esc(job_id)}/kill'>"
                f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
                "<select name='signal'><option>TERM</option><option>KILL</option>"
                "<option>INT</option><option>HUP</option></select> "
                "<button type='submit'>kill process group</button></form>"
            )
        stdout = _trunc((record.get("stdout") or {}).get("text", ""))
        stderr = _trunc((record.get("stderr") or {}).get("text", ""))
        command = html.escape(str((record.get("command") or {}).get("summary", "")))
        live = record.get("state") in {"queued", "running"}
        refresh = "<meta http-equiv='refresh' content='5'>" if live else ""
        live_note = (
            "<div class='card muted'>still running -- this page updates itself.</div>"
            if live
            else ""
        )
        return HTMLResponse(
            _page(
                f"job {job_id[:16]}",
                f"{live_note}"
                f"<div class='card'><table>{meta}</table>{notify_note}{kill}</div>"
                f"<div class='card'><b>command</b><pre>{_esc(command)}</pre></div>"
                f"<div class='card'><b>stdout</b><pre>{_esc(stdout)}</pre></div>"
                f"<div class='card'><b>stderr</b><pre>{_esc(stderr)}</pre></div>"
                f"<div class='card muted'>json: "
                f"<a href='/api/jobs/{_esc(job_id)}'>/api/jobs/{_esc(job_id)}</a></div>",
                head_extra=refresh,
            )
        )

    async def sessions_page(request: Any) -> Any:
        banner = _outcome_banner(request)
        if (denied := require_auth(request)) is not None:
            return denied
        listed = sessions.list_sessions()
        csrf = session_csrf(request)
        rows = "".join(
            f"<tr><td>{_esc(item['session_id'])}</td>"
            f"<td><code>{_esc(' '.join(item['argv'])[:70])}</code></td>"
            f"<td>{_esc(item['pid'])}</td><td>{_esc(item['cols'])}x{_esc(item['rows'])}</td>"
            f"<td class='muted'>{_esc(item['created_wall'])}</td>"
            f"<td><form method='post' action='/sessions/{_esc(item['session_id'])}/close'>"
            f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
            "<button type='submit'>close</button></form></td></tr>"
            for item in listed["live"]
        )
        orphans = "".join(
            f"<tr><td>{_esc(item['session_id'])}</td><td class='muted'>"
            f"{_esc(item.get('reason', '')[:160])}</td>"
            f"<td><form method='post' action='/sessions/{_esc(item['session_id'])}/purge'>"
            f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
            "<button type='submit'>purge</button></form></td></tr>"
            for item in listed["orphaned"]
        )
        clear_orphans = ""
        if listed["orphaned"]:
            clear_orphans = (
                "<form method='post' action='/sessions/purge-all' style='margin:0 0 12px'>"
                f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
                f"<button type='submit'>purge all {len(listed['orphaned'])} orphaned</button>"
                "</form>"
                "<div class='muted'>These are records of PTY children that belonged to a "
                "previous gateway process. Nothing is running: they were dead before they "
                "became orphans, and only the record was left behind.</div>"
            )
        return HTMLResponse(
            _page(
                "sessions",
                f"{banner}"
                f"<div class='card muted'>backend {_esc(listed['backend'])} · live "
                f"{len(listed['live'])} · orphaned {len(listed['orphaned'])}"
                + (
                    " · tmux sessions survive gate restarts"
                    if listed["backend"] == "tmux"
                    else " · tmux is installed; set BPG_SESSION_BACKEND=tmux to use it"
                    if listed["tmux_available"]
                    else ""
                )
                + "</div>"
                "<table><tr><th>session</th><th>command</th><th>pid</th><th>size</th>"
                f"<th>created</th><th></th></tr>{rows}</table>"
                + clear_orphans
                + (
                    f"<h3>orphaned</h3><table><tr><th>session</th><th>why</th><th></th></tr>"
                    f"{orphans}</table>"
                    if orphans
                    else ""
                ),
            )
        )

    async def coding_page(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        listed = gate.coding.list()
        rows = "".join(
            f"<tr><td>{_esc(item['name'])}</td><td>{_esc(item['agent'])}</td>"
            f"<td><code>{_esc(item['cwd'])}</code></td><td>{_esc(item['turns'])}</td>"
            f"<td>{_esc('working' if item['busy'] else item['last_job_state'] or 'idle')}</td>"
            f"<td><a href='/jobs/{_esc(item['last_job_id'])}'>{_esc(item['last_job_id'])}</a></td></tr>"
            if item.get("last_job_id")
            else f"<tr><td>{_esc(item['name'])}</td><td>{_esc(item['agent'])}</td>"
            f"<td><code>{_esc(item['cwd'])}</code></td><td>0</td><td>idle</td><td></td></tr>"
            for item in listed["sessions"]
        )
        return HTMLResponse(
            _page(
                "coding sessions",
                "<div class='card muted'>Named OpenCode / Claude Code conversations Poke keeps "
                "prompting via code_session_prompt. Each prompt resumes the same conversation "
                "and runs as a durable job.</div>"
                "<table><tr><th>name</th><th>agent</th><th>cwd</th><th>turns</th>"
                f"<th>state</th><th>last job</th></tr>{rows}</table>",
            )
        )

    async def audit_page(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        entries = gate.gui.audit.tail(int(request.query_params.get("limit") or 100))
        rows = "".join(
            f"<tr><td class='muted'>{_esc(entry.get('ts'))}</td><td>{_esc(entry.get('tool'))}</td>"
            f"<td><span class='pill {_esc(entry.get('outcome'))}'>"
            f"{_esc(entry.get('outcome'))}</span></td>"
            f"<td>{_esc(entry.get('duration_ms'))}ms</td>"
            f"<td class='muted'>{_esc(', '.join(entry.get('argument_keys') or []))}</td></tr>"
            for entry in entries
        )
        include_values = gate.gui.settings.audit_args
        return HTMLResponse(
            _page(
                "gui audit",
                f"<div class='card muted'>argument values are "
                f"{'INCLUDED' if include_values else 'redacted'} in the audit log.</div>"
                "<table><tr><th>when</th><th>tool</th><th>outcome</th><th>took</th>"
                f"<th>arguments</th></tr>{rows}</table>",
            )
        )

    async def settings_page(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        poke = gate.poke_settings.public_summary()
        gui = gate.gui.settings.public_summary()
        notifier = gate.notifier.snapshot()

        def block(values: dict[str, Any]) -> str:
            return "".join(
                f"<tr><td>{_esc(k)}</td><td><code>{_esc(v)}</code></td></tr>"
                for k, v in values.items()
            )

        return HTMLResponse(
            _page(
                "settings",
                "<div class='card'><b>poke notifications</b><table>"
                f"{block(poke)}</table></div>"
                "<div class='card'><b>poke nudge</b><table>"
                f"{block({k: v for k, v in gate.nudge.status().items() if k != 'note'})}"
                "</table></div>"
                "<div class='card'><b>notifier</b><table>"
                f"{block(notifier)}</table></div>"
                "<div class='card'><b>gui control</b><table>"
                f"{block({k: v for k, v in gui.items() if 'note' not in k})}</table></div>"
                f"<div class='card muted'>Secrets are never shown here. Poke credentials "
                f"are reported as present/absent only.<br>console auth: "
                f"<b>{_esc(gate.management_settings.auth)}</b> · csrf: "
                f"{'on' if gate.management_settings.csrf else 'OFF'} · bound to "
                f"{_esc(gate.management_settings.host)}:{_esc(gate.management_settings.port)}"
                "</div>",
            )
        )

    def _nudge_card(gate: Any, request: Any) -> str:
        state = gate.nudge.status()
        running = state["running"]
        badge = (
            f"<span class='pill ok'>running · every {int(state['interval_seconds'] // 60)}m</span>"
            if running
            else "<span class='pill degraded'>stopped</span>"
        )
        details = (
            f"<div class='muted'>sent {_esc(state['sent'])} · failures "
            f"{_esc(state['failures'])}"
            + (f" · last error {_esc(state['last_error'][:80])}" if state["last_error"] else "")
            + "</div>"
        )
        if running:
            action = (
                "<form method='post' action='/nudge/stop'>"
                f"<input type='hidden' name='csrf' value='{_esc(session_csrf(request))}'>"
                "<button type='submit'>stop nudging</button></form>"
            )
        else:
            action = (
                "<form method='post' action='/nudge/start'>"
                f"<input type='hidden' name='csrf' value='{_esc(session_csrf(request))}'>"
                "<input type='number' name='minutes' value='5' min='1' max='360' "
                "style='width:80px'> minutes "
                "<button type='submit'>start nudging Poke</button></form>"
            )
        return (
            f"<div class='card'><b>Poke nudge</b> {badge} {details}"
            f"<div class='muted'>{_esc(state['message'][:160])}</div>{action}</div>"
        )

    # --------------------------------------------------- macos permissions
    async def permissions_page(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        # A permission request in flight. The page reloads itself while one is pending so
        # the operator does not have to sit watching a spinner, and sees the result the
        # moment macOS records a decision.
        helper = helper_grants()
        inflight = gate.permission_task.status()

        # A pending task whose permission is already recorded as granted is not something
        # to keep waiting on. Trust the record over the task's own progress.
        pending_kind = inflight.get("kind") or ""
        if (
            inflight["pending"]
            and pending_kind in PROMPTABLE
            and helper["grants"].get(pending_kind) == "granted"
        ):
            inflight = {**inflight, "pending": False}

        # Computed after the override above, so a request that is already recorded as
        # granted stops polling instead of reloading every 3s for the rest of its timeout.
        refresh = "<meta http-equiv='refresh' content='3'>" if inflight["pending"] else ""

        banner = _outcome_banner(request)

        if inflight["pending"]:
            waited = inflight.get("elapsed_seconds")
            banner = (
                f"<div class='card'><b>Waiting for you</b>"
                f"<div>macOS has a permission dialog open for "
                f"<b>{_esc(inflight.get('kind') or '')}</b>. Click Allow or Not Now — this "
                f"page updates itself"
                + (f" (waiting {waited}s)." if waited is not None else ".")
                + "</div></div>"
            )
        elif inflight["result"] is not None:
            outcome = inflight["result"]
            if outcome.get("prompted") is False:
                reason = outcome.get("reason")
                if reason:
                    body = reason
                else:
                    # A raw LaunchServices OSStatus tells the operator nothing actionable.
                    detail = str(outcome.get("error") or "")
                    hint = (
                        " The helper app could not be launched. It is rebuilt and re-signed on "
                        "each request, and LaunchServices sometimes refuses the relaunch; "
                        "trying again usually works."
                        if "open" in detail.lower() or "-171" in detail
                        else ""
                    )
                    body = f"macOS was not asked: {detail}.{hint}"
                banner = f"<div class='card degraded'><b>No prompt</b><div>{_esc(body)}</div></div>"
            else:
                recorded = outcome.get("recorded", "unknown")
                granted = outcome.get("granted") is True
                extra = (
                    " (the helper disagreed; the TCC record is authoritative)"
                    if outcome.get("helper_disagreed")
                    else ""
                )
                timed = (
                    " The dialog may still be open; click Allow then this page will catch up."
                    if outcome.get("timed_out")
                    else ""
                )
                banner = (
                    f"<div class='card'><b>{'Granted' if granted else 'Result'}</b>"
                    f"<div>{_esc(inflight.get('kind') or '')} is now "
                    f"<b>{_esc(recorded)}</b>.{_esc(extra)}{_esc(timed)}</div></div>"
                )
        status = check_status(gate.gui.settings.binary).to_dict()
        status["fda_candidates"] = [
            {"label": label, "path": str(path) if path else None}
            for label, path in fda_candidates()
        ]
        probe = gate.permissions
        # Refresh on view when the switch is on, so a grant made in System Settings
        # shows up here without a restart or a second click.
        probe_result = probe.refresh_if_stale() if probe.enabled else probe.last_result
        rows = "".join(
            f"<tr><td>{_esc(label)}</td>"
            f"<td><span class='pill {'ok' if status[key] else 'degraded'}'>"
            f"{'granted' if status[key] else 'not granted'}</span></td></tr>"
            for key, label in (
                ("accessibility", "Accessibility"),
                ("screen_recording", "Screen Recording"),
                ("full_disk_access", "Full Disk Access (probed)"),
            )
        )
        csrf = session_csrf(request)
        buttons = "".join(
            f"<form method='post' action='/macos/permissions' style='display:inline'>"
            f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
            f"<input type='hidden' name='kind' value='{_esc(kind)}'>"
            f"<button type='submit'>{_esc(label)}</button></form> "
            for kind, label in (
                ("full_disk_access", "open Full Disk Access"),
                ("accessibility", "open Accessibility"),
                ("screen_recording", "open Screen Recording"),
                ("all", "open all panes"),
            )
        )
        candidates = "".join(
            f"<tr><td>{_esc(item['label'])}</td>"
            f"<td><code>{_esc(item['path'] or 'your terminal')}</code></td></tr>"
            for item in status.get("fda_candidates", [])
        )
        csrf = session_csrf(request)
        switch = (
            "<form method='post' action='/macos/probe'>"
            f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
            "<input type='hidden' name='enabled' value='0'>"
            "<button type='submit'>stop probing</button></form>"
            if probe.enabled
            else "<form method='post' action='/macos/probe'>"
            f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
            "<input type='hidden' name='enabled' value='1'>"
            "<button type='submit'>try to access Mac features &amp; disk</button></form>"
        )

        if probe_result is None:
            probe_table = (
                "<div class='muted'>Not probed yet. Turn the switch on to attempt each "
                "protected location and list what macOS blocks.</div>"
            )
        else:
            opened = probe_result.get("opened_panes") or []
            probe_table = (
                f"<div class='muted'>probed {_esc(probe_result['probed_at'])} - "
                f"{probe_result['denied_count']} denied, "
                f"{probe_result['readable_count']} readable</div><table>"
                + "".join(
                    "<tr>"
                    f"<td>{_esc(item['label'])}</td>"
                    f"<td><span class='pill {pill_class(item)}'>"
                    f"{_esc(item['result'])}</span></td>"
                    f"<td>{_esc(PANE_TITLES.get(item['pane'], item['pane']))}</td>"
                    f"<td><code>{_esc(item['path'])}</code></td>"
                    "</tr>"
                    for item in probe_result["results"]
                )
                + "</table>"
                + (
                    "<div class='muted'>opened: "
                    + ", ".join(_esc(o["pane"]) for o in opened if o["opened"])
                    + "</div>"
                    if opened
                    else ""
                )
            )
        notes = "".join(f"<li>{_esc(note)}</li>" for note in status.get("notes", []))

        # The onboarding checklist: ask macOS for real, then show what it decided.
        session = gui_session_available()
        csrf_now = session_csrf(request)
        labels = {
            "accessibility": "Accessibility",
            "screen_recording": "Screen Recording",
            "full_disk_access": "Full Disk Access",
        }
        checklist = ""
        for kind, (_service, promptable) in sorted(PROMPTABLE.items()):
            state = helper["grants"].get(kind, "unknown")
            if promptable:
                request_cell = (
                    "<form method='post' action='/macos/permission/request' "
                    "style='display:inline'>"
                    f"<input type='hidden' name='csrf' value='{_esc(csrf_now)}'>"
                    f"<input type='hidden' name='kind' value='{_esc(kind)}'>"
                    "<button type='submit'>request</button></form>"
                )
            else:
                request_cell = (
                    "<form method='post' action='/macos/permissions' "
                    "style='display:inline'>"
                    f"<input type='hidden' name='csrf' value='{_esc(csrf_now)}'>"
                    "<input type='hidden' name='kind' value='full_disk_access'>"
                    "<button type='submit'>open pane</button></form>"
                )
            revoke_cell = (
                "<form method='post' action='/macos/permission/revoke' "
                "style='display:inline'>"
                f"<input type='hidden' name='csrf' value='{_esc(csrf_now)}'>"
                f"<input type='hidden' name='kind' value='{_esc(kind)}'>"
                "<button type='submit'>revoke</button></form>"
            )
            how = (
                "macOS shows its own dialog; you click Allow"
                if promptable
                else "no prompt API exists — use the System Settings '+' button"
            )
            checklist += (
                "<tr>"
                f"<td>{_esc(labels[kind])}"
                f"<div class='muted'>{_esc(how)}</div></td>"
                f"<td><span class='pill {STATE_PILL.get(state, 'muted')}'>{_esc(state)}</span>"
                "</td>"
                f"<td>{request_cell} {revoke_cell}</td>"
                "</tr>"
            )

        # Progress goes in the row the operator is looking at.
        inflight_note = ""
        if inflight["pending"]:
            inflight_note = (
                f"<div class='muted'>in flight: {_esc(inflight.get('kind') or '')} "
                f"({inflight.get('elapsed_seconds')}s) - click Allow in the macOS dialog</div>"
            )
        elif inflight.get("error"):
            inflight_note = (
                f"<div class='muted'>last attempt failed: {_esc(inflight['error'])}</div>"
            )

        session_note = ""
        if session.get("note"):
            session_note = f"<div class='card degraded'>{_esc(session['note'])}</div>"

        # Per-binary grants for our own software, straight from the TCC access table.
        report = grants_report()
        if report.get("readable"):
            service_names = sorted(
                {name for proc in report["processes"] for name in proc.get("grants", {})}
            )
            header = "".join(f"<th>{_esc(n.replace('_', ' '))}</th>" for n in service_names)
            rows = ""
            for proc in report["processes"]:
                states = [proc["grants"].get(n, {}).get("state", "-") for n in service_names]
                cells = "".join(
                    f"<td><span class='pill {STATE_PILL.get(state, 'muted')}'>"
                    f"{_esc(state)}</span></td>"
                    for state in states
                )
                client = proc.get("client") or "unresolved"
                short = client.replace(str(Path.home()) + "/", "~/")
                rows += (
                    f"<tr><td>{_esc(proc['label'])}<div class='muted'><code>"
                    f"{_esc(short)}</code></div></td>{cells}</tr>"
                )
            own_table = f"<table><tr><th>binary</th>{header}</tr>{rows}</table>"
            # Only surface what is not already granted. Listing five "granted" pills per
            # binary buries the one row that needs attention.
            gaps = sorted(
                {
                    (proc["label"], name)
                    for proc in report["processes"]
                    for name, entry in proc.get("grants", {}).items()
                    if entry["state"] == "denied"
                }
            )
            if gaps:
                own_note = (
                    "Not granted: "
                    + ", ".join(f"{name} on {label}" for label, name in gaps)
                    + ". Fix these from Permission setup above."
                )
            else:
                own_note = (
                    "Everything these binaries need is already granted. A TCC grant is "
                    "still not the same as being able to use it: Screen Recording is granted "
                    "to the gateway, yet it cannot capture from launchd, because capture "
                    "needs a GUI session. That is why GUI control is delegated to "
                    "CuaDriver.app rather than done in-process."
                )
                # This card is a report, not an onboarding flow. Granting happens in Permission
        # setup above, which is the only thing that can actually raise a prompt. Keeping a
        # second, weaker "request" button here used to invite clicks that could not work.
        own_button = (
            "<a href='#permission-setup' class='muted'>change these in Permission setup &rarr;</a>"
            if any(
                entry["state"] == "denied"
                for proc in report.get("processes", [])
                for entry in proc.get("grants", {}).values()
            )
            else ""
        )

        return HTMLResponse(
            _page(
                "macos permissions",
                f"<div class='card'><b>Current status</b><table>{rows}</table>"
                f"<div class='muted'>No API can grant these. The buttons only open the "
                f"System Settings pane so you can approve; you still click '+'.</div>"
                f"<p>{buttons}</p></div>"
                f"<div class='card'><b>Bins to add for Full Disk Access</b>"
                f"<table>{candidates}</table></div>"
                f"<div class='card'><b>Permissions already held by our binaries</b>"
                f"{own_table}"
                f"<div class='muted'>{own_note}</div>"
                f"<p>{own_button}</p>"
                f"<div class='muted'>A report, read from the live TCC access table. These "
                f"are the gateway interpreter, the tunnel's node and CuaDriver.app - each a "
                f"separate TCC identity. Permissions requested through Permission setup land "
                f"on the helper bundle instead, because macOS will not prompt for the "
                f"gateway: it has no bundle, no signature and no GUI session.</div></div>"
                f"{banner}"
                f"{session_note}"
                f"<div class='card' id='permission-setup'><b>Permission setup</b>{inflight_note}"
                f"<table><tr><th>permission</th><th>state</th><th></th></tr>{checklist}</table>"
                f"<div class='muted'>Permissions are held by a tiny signed helper app "
                f"(<code>{_esc(helper['bundle_id'])}</code>) because macOS only prompts for a "
                f"signed bundle in a GUI session — which the gateway, running under launchd, "
                f"is not. Built: {'yes' if helper['built'] else 'no'}. "
                f"Revoke uses <code>tccutil reset</code>, which can only remove a grant, "
                f"never add one.</div></div>"
                f"<div class='card'><b>Try to access Mac features &amp; disk</b>"
                f"<p>{switch}</p>"
                f"<div class='muted'>macOS raises no approval dialog for a background "
                f"process, so nothing pops up by itself. This attempts each location, lists "
                f"what is denied, and opens the pane that governs it - you then approve in "
                f"System Settings.</div>"
                f"{probe_table}</div>"
                f"<div class='card muted'><b>Notes</b><ul>{notes}</ul></div>",
                head_extra=refresh,
            )
        )

    async def request_permission_route(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/permissions", "", denial)
        kind = str(form.get("kind") or "accessibility")
        if kind not in PROMPTABLE:
            return done(request, "/permissions", "", f"unknown permission: {kind}")
        # Background it: the dialog can take minutes and the page must not hang on it.
        started = gate.permission_task.start("permission", kind, lambda: request_permission(kind))
        return done(
            request,
            "/permissions",
            f"{kind}: macOS prompt raised."
            if started
            else f"{kind}: a request is already running.",
        )

    async def revoke_permission_route(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/permissions", "", denial)
        kind = str(form.get("kind") or "accessibility")
        try:
            result = revoke_permission(kind)
        except ValueError as exc:
            return done(request, "/permissions", "", str(exc))
        state = helper_grants()["grants"].get(kind, "unknown")
        return done(
            request,
            "/permissions",
            f"{kind}: revoke {'succeeded' if result['revoked'] else 'failed'} "
            f"({result['detail']}); now {state}.",
        )

    async def request_ours_route(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/permissions", "", denial)
        started = gate.permission_task.start("ours", "all", lambda: request_our_permissions())
        return done(
            request,
            "/permissions",
            "Checking and opening the relevant panes"
            if started
            else "A permission request is already running.",
        )

    def pill_class(item: dict[str, Any]) -> str:
        granted = item.get("granted")
        if granted is True:
            return "ok"
        if granted is False:
            return "degraded"
        return "muted"

    async def set_probe_route(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/permissions", "", denial)
        enabled = str(form.get("enabled")) == "1"
        gate.permissions.set_enabled(enabled)
        # Turning it on probes immediately, so the page has something to show and the
        # user lands straight on whatever needs approving.
        result = gate.permissions.run_and_open() if enabled else gate.permissions.last_result
        return done(
            request,
            "/permissions",
            f"Probe is now {'on' if enabled else 'off'}"
            + (
                f": {result['denied_count']} denied, {result['readable_count']} readable."
                if result
                else "."
            ),
            payload={"enabled": enabled, "probe": result},
        )

    async def run_probe_route(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        return JSONResponse(gate.permissions.run_and_open())

    async def request_permissions_route(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/permissions", "", denial)
        kind = str(form.get("kind") or "all")
        try:
            result = request_permissions(kind)
        except ValueError as exc:
            return done(request, "/permissions", "", str(exc))
        opened = [p["pane"] for p in result["panes"] if p["opened"]]
        return done(
            request,
            "/permissions",
            f"Opened {', '.join(opened) if opened else 'nothing'}. "
            "Nothing was granted -- approve it in System Settings.",
            payload=result,
        )

    async def nudge_start(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/", "", denial)
        try:
            minutes = float(form.get("minutes") or 5)
            message = str(form.get("message") or "")
            status = gate.nudge.start(minutes * 60.0, message)
        except Exception as exc:
            return done(request, "/", "", getattr(exc, "message", str(exc)))
        return done(
            request,
            "/",
            f"Nudging Poke for {int(float(form.get('minutes') or 5))} minutes.",
            payload=status,
        )

    async def nudge_stop(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/", "", denial)
        return done(request, "/", "Stopped nudging Poke.", payload=gate.nudge.stop())

    # ------------------------------------------------------------ tool toggles
    async def tools_page(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        banner = _outcome_banner(request)
        rows = gate.tools.table()
        csrf = session_csrf(request)
        enabled_count = sum(1 for row in rows if row["enabled"])
        body = "".join(
            f"<tr><td><code>{_esc(row['tool'])}</code></td>"
            f"<td><span class='pill {'ok' if row['enabled'] else 'degraded'}'>"
            f"{'on' if row['enabled'] else 'OFF'}</span></td>"
            f"<td><form method='post' action='/tools/toggle'>"
            f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
            f"<input type='hidden' name='tool' value='{_esc(row['tool'])}'>"
            f"<input type='hidden' name='enabled' value='"
            f"{'0' if row['enabled'] else '1'}'>"
            f"<button type='submit'>{'disable' if row['enabled'] else 'enable'}</button>"
            f"</form></td></tr>"
            for row in rows
        )
        bulk = ""
        if csrf:
            bulk = (
                "<form method='post' action='/tools/bulk'>"
                f"<input type='hidden' name='csrf' value='{_esc(csrf)}'>"
                "<select name='enabled'><option value='1'>enable</option>"
                "<option value='0'>disable</option></select> "
                "<button type='submit' name='scope' value='all'>apply to all</button> "
                "<button type='submit' name='scope' value='disabled'>"
                "re-enable all off</button></form>"
            )
        recent = "".join(
            f"<tr><td class='muted'>{_esc(entry.get('ts'))}</td>"
            f"<td><code>{_esc(entry.get('tool'))}</code></td>"
            f"<td>{'enabled' if entry.get('enabled') else 'disabled'}</td>"
            f"<td class='muted'>{_esc(entry.get('source'))}</td></tr>"
            for entry in gate.tools.recent_toggles(10)
        )
        return HTMLResponse(
            _page(
                "tools",
                f"{banner}"
                f"<div class='card'><b>{enabled_count} of {len(rows)} enabled</b>"
                f"<div class='muted'>Disabling refuses calls immediately, and the tool is removed "
                f"from Poke's tool list at the next gate restart (so it costs no context). "
                f"Re-enabling a hidden tool needs a gate restart too."
                f"{' ' + _bulk_note() if not settings.csrf else ''}</div>{bulk}</div>"
                "<table><tr><th>tool</th><th>state</th><th></th></tr>"
                f"{body}</table>"
                + (f"<h3>recent toggles</h3><table>{recent}</table>" if recent else ""),
            )
        )

    def _bulk_note() -> str:
        return "<b>CSRF is off</b>, so any page in your browser can submit these forms."

    async def toggle_tool(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/tools", "", denial)
        try:
            changed = gate.tools.set_enabled(
                str(form.get("tool") or ""),
                str(form.get("enabled")) == "1",
            )
        except Exception as exc:
            return done(request, "/tools", "", getattr(exc, "message", str(exc)))
        tool = str(form.get("tool") or "")
        verb = "enabled" if str(form.get("enabled")) == "1" else "disabled"
        return done(
            request,
            "/tools",
            f"{tool} {verb}."
            + ("" if changed else " That was already the state, so nothing changed."),
            payload={"changed": changed, "tools": gate.tools.summary()},
        )

    async def bulk_tools(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/tools", "", denial)
        enabled = str(form.get("enabled")) == "1"
        scope = str(form.get("scope") or "all")
        names = (
            gate.tools.disabled_tools() if scope == "disabled" else gate.tools.registered_tools()
        )
        changed = gate.tools.set_bulk(names, enabled)
        return done(
            request,
            "/tools",
            f"{changed} tool(s) {'enabled' if enabled else 'disabled'} in {scope}.",
            payload={"changed": changed, "tools": gate.tools.summary()},
        )

    # ----------------------------------------------------------- mutations
    async def kill_job(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/jobs", "", denial)
        signal = str(form.get("signal") or "TERM")
        job_id = request.path_params["job_id"]
        try:
            result = jobs.kill(job_id, signal)
        except Exception as exc:
            return done(request, "/jobs", "", getattr(exc, "message", str(exc)))
        return done(request, "/jobs", f"Signalled {signal} to {job_id}.", payload=result)

    async def close_session(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/sessions", "", denial)
        session_id = request.path_params["session_id"]
        try:
            result = sessions.close(session_id)
        except Exception as exc:
            return done(request, "/sessions", "", getattr(exc, "message", str(exc)))
        return done(request, "/sessions", f"Closed session {session_id}.", payload=result)

    async def prune(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/jobs", "", denial)
        removed = jobs.prune()
        return done(
            request,
            "/jobs",
            f"Pruned {removed} finished job(s).",
            payload={"removed": removed},
        )

    # ----------------------------------------------------------- json api
    async def purge_orphan(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/sessions", "", denial)
        session_id = request.path_params["session_id"]
        try:
            result = sessions.cleanup_orphans(session_id)
        except Exception as exc:
            return done(request, "/sessions", "", getattr(exc, "message", str(exc)))
        return done(request, "/sessions", f"Purged orphaned record {session_id}.", payload=result)

    async def purge_all_orphans(request: Any) -> Any:
        form = await request.form()
        if (denial := authorize_mutation(request, form)) is not None:
            return done(request, "/sessions", "", denial)
        result = sessions.clear_all_orphans()
        return done(
            request,
            "/sessions",
            f"Purged {result['purged']} orphaned session record(s).",
            payload=result,
        )

    async def api_job(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        try:
            return JSONResponse(jobs.status(request.path_params["job_id"], tail_lines=200))
        except Exception as exc:
            return JSONResponse({"error": getattr(exc, "message", str(exc))}, status_code=404)

    async def api_tools(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        return JSONResponse({"tools": gate.tools.table(), **gate.tools.summary()})

    async def api_permission_setup(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        return JSONResponse(
            {
                **helper_grants(),
                "gui_session": gui_session_available(),
                "in_flight": gate.permission_task.status(),
            }
        )

    async def api_our_permissions(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        return JSONResponse(grants_report())

    async def api_probe_permissions(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        return JSONResponse(gate.permissions.run())

    async def api_permissions(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        return JSONResponse(check_status(gate.gui.settings.binary).to_dict())

    async def api_health(request: Any) -> Any:
        if (denied := require_auth(request)) is not None:
            return denied
        return JSONResponse(health(config, jobs, sessions, gate.gui))

    routes = [
        Route("/login", login_form),
        Route("/login", login_submit, methods=["POST"]),
        Route("/logout", logout),
        Route("/", dashboard),
        Route("/jobs", jobs_page),
        Route("/jobs/{job_id}", job_detail),
        Route("/jobs/{job_id}/kill", kill_job, methods=["POST"]),
        Route("/sessions", sessions_page),
        Route("/sessions/{session_id}/close", close_session, methods=["POST"]),
        Route("/sessions/{session_id}/purge", purge_orphan, methods=["POST"]),
        Route("/sessions/purge-all", purge_all_orphans, methods=["POST"]),
        Route("/permissions", permissions_page),
        Route("/macos/permissions", request_permissions_route, methods=["POST"]),
        Route("/macos/permissions/ours", request_ours_route, methods=["POST"]),
        Route("/macos/permission/request", request_permission_route, methods=["POST"]),
        Route("/macos/permission/revoke", revoke_permission_route, methods=["POST"]),
        Route("/macos/probe", set_probe_route, methods=["POST"]),
        Route("/macos/probe/run", run_probe_route, methods=["POST"]),
        Route("/nudge/start", nudge_start, methods=["POST"]),
        Route("/nudge/stop", nudge_stop, methods=["POST"]),
        Route("/tools", tools_page),
        Route("/tools/toggle", toggle_tool, methods=["POST"]),
        Route("/tools/bulk", bulk_tools, methods=["POST"]),
        Route("/coding", coding_page),
        Route("/audit", audit_page),
        Route("/settings", settings_page),
        Route("/prune", prune, methods=["POST"]),
        Route("/api/health", api_health),
        Route("/api/tools", api_tools),
        Route("/api/permissions", api_permissions),
        Route("/api/permissions/probe", api_probe_permissions),
        Route("/api/permissions/binaries", api_our_permissions),
        Route("/api/permissions/setup", api_permission_setup),
        Route("/api/jobs/{job_id}", api_job),
    ]

    class _SessionBootstrap:
        """Guarantee a session cookie so CSRF has an anchor even when auth is off.

        With BPG_MANAGEMENT_AUTH=none there is no login, so a visitor would have no
        cookie and therefore no token to validate against -- every toggle would 403.
        This issues a session cookie on any response that lacks one. It is not an
        auth gate (auth is off by decision); it only makes the CSRF check possible.

        It must ONLY run when authentication is off. When a token is required, a
        session may come from a successful login and nothing else -- minting one
        here would hand a valid session to anyone who asked, defeating the token.
        """

        def __init__(self, app: Any) -> None:
            self.app = app

        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            if scope["type"] != "http" or not settings.csrf or settings.auth_required:
                await self.app(scope, receive, send)
                return
            raw = {k.decode(): v.decode() for k, v in (scope.get("headers") or [])}
            existing = None
            for part in raw.get("cookie", "").split(";"):
                name, _, value = part.strip().partition("=")
                if name == COOKIE_NAME:
                    existing = value
            if check_cookie(existing) is not None:
                await self.app(scope, receive, send)
                return

            value, _ = make_cookie()
            scope.setdefault("state", {})["bpg_pending_session"] = value
            inner_send = send

            async def send_wrapper(message: Any) -> None:
                if message["type"] == "http.response.start":
                    message.setdefault("headers", []).append(
                        (
                            b"set-cookie",
                            f"{COOKIE_NAME}={value}; HttpOnly; SameSite=strict; "
                            f"Path=/; Max-Age={SESSION_TTL}".encode("latin-1"),
                        )
                    )
                await inner_send(message)

            await self.app(scope, receive, send_wrapper)

    # A browser can end up on an action URL with a plain GET (reload after a slow form post,
    # Back/Forward, session restore -- all seen in Safari behind the HTTPS proxy). Those routes
    # are POST-only, so the answer used to be a bare "405 Method Not Allowed" page with no
    # navigation: a dead end where nothing can be clicked. Send the browser back to the page
    # the button lives on instead.
    def _action_home(path: str) -> str:
        if path.startswith("/jobs/"):
            return path.rsplit("/", 1)[0] or "/jobs"
        for prefix, home in (
            ("/tools", "/tools"),
            ("/sessions", "/sessions"),
            ("/macos", "/permissions"),
            ("/nudge", "/"),
            ("/prune", "/jobs"),
        ):
            if path.startswith(prefix):
                return home
        return "/"

    async def _method_not_allowed(request: Any, exc: Exception) -> Any:
        if request.method in ("GET", "HEAD"):
            return RedirectResponse(_action_home(request.url.path), status_code=303)
        return PlainTextResponse("Method Not Allowed", status_code=405)

    app = Starlette(routes=routes, exception_handlers={405: _method_not_allowed})
    app.add_middleware(_HeaderMiddleware, headers={"Content-Security-Policy": CSP})
    app.add_middleware(_SessionBootstrap)
    return app


class _HeaderMiddleware:
    """Adds the security headers every response needs."""

    def __init__(self, app: Any, headers: dict[str, str] | None = None) -> None:
        self.app = app
        self.headers = headers or {}

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        inner_send = send

        async def send_wrapper(message: Any) -> None:
            if message["type"] == "http.response.start":
                for key, value in self.headers.items():
                    message.setdefault("headers", []).append(
                        (key.encode("latin-1"), value.encode("latin-1"))
                    )
                message["headers"].extend(
                    [
                        (b"x-content-type-options", b"nosniff"),
                        (b"referrer-policy", b"no-referrer"),
                        (b"cache-control", b"no-store"),
                    ]
                )
            await inner_send(message)

        await self.app(scope, receive, send_wrapper)


class ManagementServer:
    """Runs the console on its own thread and event loop."""

    def __init__(self, config: Config, gate: Any, settings: ManagementSettings) -> None:
        self.config = config
        self.gate = gate
        self.settings = settings
        self._thread: threading.Thread | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self.started = threading.Event()
        self.error: str | None = None

    @property
    def url(self) -> str:
        return f"http://{self.settings.host}:{self.settings.port}/"

    def start(self) -> bool:
        """Start the console. Returns False if it could not bind."""
        if not self.settings.enabled or not self.settings.token:
            return False
        import uvicorn

        app = build_app(self.config, self.gate)

        def run() -> None:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            self._loop = loop
            config = uvicorn.Config(
                app,
                host=self.settings.host,
                port=self.settings.port,
                log_level="warning",
                access_log=False,
                lifespan="off",
                # uvicorn's default (5s) closes idle keep-alive connections far sooner than the
                # reverse proxy in front (tailscale serve) expects. The proxy then sends the
                # next request, typically a form POST, down a connection that was just closed:
                # Safari stalls for seconds on the action URL and looks frozen. Must outlive
                # the proxy's idle timeout.
                timeout_keep_alive=300,
            )
            server = uvicorn.Server(config)
            try:
                self.started.set()
                loop.run_until_complete(server.serve())
            except OSError as exc:
                self.error = f"{type(exc).__name__}: {exc}"
                log.warning("management console failed to bind", extra={"detail": self.error})
            finally:
                try:
                    loop.run_until_complete(loop.shutdown_asyncgens())
                finally:
                    loop.close()

        self._thread = threading.Thread(target=run, name="bpg-management", daemon=True)
        self._thread.start()
        self.started.wait(timeout=5)
        if self.error:
            return False
        log.info(
            "management console listening",
            extra={"detail": f"{self.url} auth={self.settings.auth} csrf={self.settings.csrf}"},
        )
        return True

    def stop(self) -> None:
        if self._loop is not None and self._loop.is_running():
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=3)
