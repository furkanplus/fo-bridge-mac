"""`fo-bridge mcp`: stdio MCP server so local agents (Claude Code, opencode, ...) can talk to Fo.

It goes through the running daemon's local API (token from the state dir), so OAuth and token refresh
stay in one place. Register e.g.:  claude mcp add fo-bridge -- ~/Projects/fo-bridge/.venv/bin/fo-bridge mcp
"""
from __future__ import annotations

from typing import Any

import httpx
from mcp.server.mcpserver import MCPServer

from . import state

server = MCPServer(name="fo-bridge-local", instructions=(
    "Talk to the user's Fo assistant (wajo.ai): Fo can email, call, text, book, buy and research in the real "
    "world. ask_fo waits for Fo's reply. fo_inbox shows messages Fo pushed to this Mac."))


def _api(method: str, path: str, body: dict | None = None, timeout: float = 240) -> Any:
    r = httpx.request(method, f"http://127.0.0.1:{state.LOCAL_PORT}{path}", json=body, timeout=timeout,
                      headers={"x-fo-bridge-token": state.local_token()})
    r.raise_for_status()
    return r.json()


@server.tool(description="Send a request to Fo and wait (up to ~3 min) for the reply. Pass conversation_id from "
             "a previous reply to continue that thread; new=true starts a fresh conversation.")
def ask_fo(message: str, conversation_id: str = "", new: bool = False) -> dict[str, Any]:
    body: dict[str, Any] = {"text": message}
    if conversation_id:
        body["conversationId"] = conversation_id
    elif new:
        body["new"] = True
    r = _api("POST", "/fo/send", body)
    return {"ok": r.get("ok"), "status": r.get("status"), "reply": r.get("reply"),
            "conversation_id": r.get("conversationId")}


@server.tool(description="Messages Fo pushed to this Mac (reminders firing, proactive messages), newest last.")
def fo_inbox(limit: int = 10) -> list[dict[str, Any]]:
    return [{"ts": i.get("ts"), "type": i.get("type"), "text": i.get("text"), "read": i.get("read")}
            for i in _api("GET", f"/inbox?n={max(1, min(int(limit), 50))}")["items"]]


@server.tool(description="Bridge status: is Fo linked, can Fo reach this Mac, is Mac control paused.")
def fo_bridge_health() -> dict[str, Any]:
    s = _api("GET", "/status", timeout=20)
    return {"paused": s["paused"], "fo_linked": s["fo"]["authorized"], "fo_error": s["fo"]["error"],
            "public_ok": s["public_ok"], "missing_permissions": (s.get("perms") or {}).get("missing")}


def main() -> int:
    server.run(transport="stdio")
    return 0
