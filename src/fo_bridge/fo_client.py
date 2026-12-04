"""Mac -> Fo: OAuth MCP client for https://mcp.api.wajo.ai/fo."""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from urllib.parse import urlsplit
import subprocess
from typing import Any

import httpx2
from mcp.client.auth import OAuthClientProvider
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.auth import OAuthClientInformationFull, OAuthClientMetadata, OAuthToken

from . import state

log = logging.getLogger("fo_bridge.fo")
REDIRECT = f"http://127.0.0.1:{state.LOCAL_PORT}/oauth/callback"
TOKFILE = state.STATE / "fo-oauth.json"
PENDING: list = []  # clients waiting for the shared /oauth/callback


class FileStorage:
    def __init__(self, path=None) -> None:
        self.path = path or TOKFILE

    def _load(self) -> dict[str, Any]:
        try:
            return json.loads(self.path.read_text())
        except (OSError, ValueError):
            return {}

    def _save(self, data: dict[str, Any]) -> None:
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(data, f)
        tmp.replace(self.path)

    async def get_tokens(self) -> OAuthToken | None:
        t = self._load().get("tokens")
        return OAuthToken.model_validate(t) if t else None

    async def set_tokens(self, tokens: OAuthToken) -> None:
        d = self._load()
        d["tokens"] = tokens.model_dump(mode="json", exclude_none=True)
        d["expires_at"] = time.time() + float(d["tokens"].get("expires_in") or 3600)
        self._save(d)

    async def get_client_info(self) -> OAuthClientInformationFull | None:
        c = self._load().get("client")
        return OAuthClientInformationFull.model_validate(c) if c else None

    async def set_client_info(self, info: OAuthClientInformationFull) -> None:
        d = self._load()
        d["client"] = info.model_dump(mode="json", exclude_none=True)
        self._save(d)


class McpOAuthClient:
    def __init__(self, name: str = "fo", url: str = state.FO_MCP_URL,
                 client_name: str = "Fo Mac Bridge") -> None:
        self.name, self.url, self.client_name = name, url, client_name
        self._alerted = 0.0
        self.storage = FileStorage(state.STATE / f"{name}-oauth.json")
        self.pending: asyncio.Future | None = None
        self.auth_url: str | None = None
        self.tools: list[dict[str, Any]] = []
        self.error: str | None = None
        self.interactive = False
        self.lock = asyncio.Lock()

    @property
    def authorized(self) -> bool:
        return bool(self.storage._load().get("tokens"))

    async def _redirect(self, url: str) -> None:
        if not self.interactive:
            raise RuntimeError(f"{self.name} needs (re)authorization: run `fo-bridge login {self.name}`")
        self.auth_url = url
        state.events.add(kind="system", name=f"{self.name}_oauth", summary="opening browser for sign-in")
        subprocess.Popen(["open", url])

    async def _callback(self):
        loop = asyncio.get_running_loop()
        self.pending = loop.create_future()
        PENDING.append(self)
        try:
            return await asyncio.wait_for(self.pending, 600)
        finally:
            self.pending = None
            PENDING.remove(self)

    def _provider(self) -> OAuthClientProvider:
        return OAuthClientProvider(
            server_url=self.url,
            client_metadata=OAuthClientMetadata(
                client_name=self.client_name,
                redirect_uris=[REDIRECT],
                grant_types=["authorization_code", "refresh_token"],
                response_types=["code"],
                token_endpoint_auth_method="none",
            ),
            storage=self.storage,
            redirect_handler=self._redirect,
            callback_handler=self._callback,
        )

    async def _ensure_fresh(self, force: bool = False) -> None:
        """Refresh the access token ourselves (the SDK re-runs the browser flow on expiry instead)."""
        d = self.storage._load()
        tok = d.get("tokens") or {}
        if not tok.get("refresh_token") or not d.get("client"):
            return
        if not force and d.get("expires_at", 0) - 300 > time.time():
            return
        origin = "{0.scheme}://{0.netloc}".format(urlsplit(self.url))
        async with httpx2.AsyncClient(timeout=20) as c:
            meta = (await c.get(origin + "/.well-known/oauth-authorization-server")).json()
            form = {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"],
                    "client_id": d["client"]["client_id"], "resource": self.url}
            if d["client"].get("client_secret"):
                form["client_secret"] = d["client"]["client_secret"]
            r = await c.post(meta["token_endpoint"], data=form)
        if r.status_code != 200:
            self.error = f"token refresh failed: HTTP {r.status_code} {r.text[:200]}"
            state.events.add(kind="system", name=f"{self.name}_refresh_failed", summary=self.error, ok=False)
            if time.time() - self._alerted > 3600:  # at most hourly
                self._alerted = time.time()
                subprocess.run(["osascript", "-e", f'display notification "{self.name} link expired: open '
                                f'FoBridge > Setup assistant and press Link again." with title "FoBridge"'],
                               capture_output=True, timeout=10)
            return
        new = {k: v for k, v in r.json().items() if v is not None}
        new.setdefault("refresh_token", tok["refresh_token"])
        await self.storage.set_tokens(OAuthToken.model_validate(new))
        log.info("%s token refreshed", self.name)

    async def _session(self, fn):
        try:
            await self._ensure_fresh()
        except Exception as e:  # noqa: BLE001
            log.warning("%s refresh error: %s", self.name, e)
        async with httpx2.AsyncClient(auth=self._provider(), timeout=httpx2.Timeout(180, connect=20)) as http, \
                streamable_http_client(self.url, http_client=http) as streams:
            read, write = streams[0], streams[1]
            async with ClientSession(read, write) as s:
                await s.initialize()
                return await fn(s)

    async def refresh_tools(self, interactive: bool = False) -> list[dict[str, Any]]:
        async with self.lock:
            self.interactive = interactive
            try:
                res = await self._session(lambda s: s.list_tools())
                self.tools = [{"name": t.name, "description": (t.description or "")[:300],
                               "schema": t.input_schema if hasattr(t, "input_schema") else
                               getattr(t, "inputSchema", None)} for t in res.tools]
                self.error = None
            except Exception as e:  # noqa: BLE001
                self.error = f"{type(e).__name__}: {e}"
                log.warning("fo tools refresh failed: %s", self.error)
                raise
            finally:
                self.interactive = False
        return self.tools

    async def call(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        async with self.lock:
            async def go(s: ClientSession):
                return await s.call_tool(name, args)
            r = await self._session(go)
        texts = [c.text for c in r.content if getattr(c, "type", "") == "text"]
        sc = getattr(r, "structured_content", None) or getattr(r, "structuredContent", None)
        return {"ok": not getattr(r, "is_error", getattr(r, "isError", False)),
                "text": "\n".join(texts), "structured": sc}

    @staticmethod
    def _parse(r: dict[str, Any]) -> dict[str, Any]:
        d = r.get("structured")
        if not isinstance(d, dict):
            try:
                d = json.loads(r.get("text") or "{}")
            except ValueError:
                d = {}
        return d if isinstance(d, dict) else {}

    async def send(self, text: str, conversation_id: str | None = None, new: bool = False,
                   wait_s: int = 170) -> dict[str, Any]:
        """ask_fo, then poll get_fo_reply until complete/failed or wait_s elapses."""
        args: dict[str, Any] = {"message": text}
        if conversation_id:
            args["conversationId"] = conversation_id
        elif new:
            args["newConversation"] = True
        state.events.add(kind="fo_send", name="ask_fo", summary=text[:120], ok=True)
        r = await self.call("ask_fo", args)
        d = self._parse(r)
        cid = d.get("conversationId") or conversation_id
        loop = asyncio.get_running_loop()
        deadline = loop.time() + wait_s
        while d.get("status") == "working" and loop.time() < deadline:
            r = await self.call("get_fo_reply", {"conversationId": cid, "waitSeconds": 40} if cid
                                else {"waitSeconds": 40})
            nd = self._parse(r)
            if not r["ok"] or not nd:
                d = {"status": "failed", "reply": r.get("text") or "get_fo_reply failed"}
                break
            d = nd
            cid = d.get("conversationId") or cid
        reply = d.get("reply") or d.get("message") or d.get("text") or r.get("text")
        state.events.add(kind="fo_send", name="fo_reply", summary=str(reply)[:120],
                         ok=d.get("status") != "failed")
        return {"ok": r["ok"] and d.get("status") != "failed", "text": reply,
                "structured": d, "status": d.get("status"), "conversationId": cid}


fo = McpOAuthClient()
beeper = McpOAuthClient("beeper", os.environ.get("BEEPER_MCP_URL", "http://127.0.0.1:23373/v0/mcp"),
                        "Fo Mac Bridge")
