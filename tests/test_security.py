"""Security-critical behaviour of fo-bridge, run against an isolated state dir (no network, no daemon)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import importlib
import json
import time

import pytest
from starlette.testclient import TestClient


@pytest.fixture()
def mods(tmp_path, monkeypatch):
    monkeypatch.setenv("FO_BRIDGE_STATE", str(tmp_path / "state"))
    import fo_bridge.state as state
    importlib.reload(state)
    import fo_bridge.system as system
    import fo_bridge.daemon as daemon
    importlib.reload(system)
    importlib.reload(daemon)
    return state, daemon, system


def _dummy_mcp():
    async def app(scope, receive, send):
        if scope["type"] == "lifespan":
            return
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b'{"reached":"mcp"}'})
    return app


def test_secret_never_empty_and_state_private(mods):
    state, _, _ = mods
    (state.STATE / "secret").write_text("")  # torn write
    s = state.path_secret()
    assert len(s) >= 16
    assert oct(state.STATE.stat().st_mode & 0o777) == "0o700"
    assert oct((state.STATE / "secret").stat().st_mode & 0o777) == "0o600"


def test_public_app_requires_exact_secret(mods):
    state, daemon, _ = mods
    c = TestClient(daemon.PublicApp(_dummy_mcp()))
    sec = state.path_secret()
    assert c.get("/healthz").status_code == 200
    assert c.post("/mcp", json={}).status_code == 404
    assert c.post("//mcp", json={}).status_code == 404
    assert c.post(f"/{sec[:-1]}/mcp", json={}).status_code == 404
    assert c.post(f"/{sec}x/mcp", json={}).status_code == 404
    assert c.post(f"/{sec}/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).json() == {"reached": "mcp"}


def test_pause_blocks_tool_calls_and_expires(mods):
    state, daemon, _ = mods
    c = TestClient(daemon.PublicApp(_dummy_mcp()))
    url = f"/{state.path_secret()}/mcp"
    call = {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "run_shell", "arguments": {}}}
    state.set_paused(True, 1)
    r = c.post(url, json=call).json()
    assert r["result"]["isError"] and "paused" in r["result"]["content"][0]["text"]
    time.sleep(1.2)
    assert not state.is_paused()
    assert c.post(url, json=call).json() == {"reached": "mcp"}


def test_local_api_auth(mods):
    state, daemon, _ = mods
    c = TestClient(daemon.local_app())
    assert c.get("/status").status_code == 401
    assert c.get("/status", headers={"x-fo-bridge-token": ""}).status_code == 401
    assert c.get("/status", headers={"x-fo-bridge-token": "wrong"}).status_code == 401
    assert c.get("/setup?t=" + state.local_token()).status_code == 401  # token in URL no longer accepted
    n = c.post("/setup/nonce", headers={"x-fo-bridge-token": state.local_token()}).json()["url"].split("n=")[1]
    assert c.get(f"/setup?n={n}").status_code == 200
    assert c.get(f"/setup?n={n}").status_code == 401  # single use


def _sign(secret_b64: str, wid: str, ts: str, body: bytes) -> str:
    key = base64.b64decode(secret_b64)
    return "v1," + base64.b64encode(hmac.new(key, f"{wid}.{ts}.".encode() + body, hashlib.sha256).digest()).decode()


def test_webhook_signature(mods):
    state, daemon, _ = mods
    raw = base64.b64encode(b"k" * 24).decode()
    (state.STATE / "webhook-secret").write_text("whsec_" + raw)
    body = b'{"type":"x"}'
    now = str(int(time.time()))
    good = {"webhook-id": "e1", "webhook-timestamp": now, "webhook-signature": _sign(raw, "e1", now, body)}
    assert daemon._verify_sig(good, body) is True
    assert daemon._verify_sig({**good, "webhook-signature": "v1,AAAA"}, body) is False
    old = str(int(time.time()) - 3600)
    assert daemon._verify_sig({**good, "webhook-timestamp": old,
                               "webhook-signature": _sign(raw, "e1", old, body)}, body) is False
    (state.STATE / "webhook-secret").write_text("whsec_!!notbase64!!")
    assert daemon._verify_sig(good, body) is False  # no exception


def test_download_links(mods, tmp_path):
    state, daemon, system = mods
    f = tmp_path / "şarkı.txt"
    f.write_text("hello")
    system.SHARES["tok"] = {"path": str(f), "expires": time.time() + 60}
    system.SHARES["old"] = {"path": str(f), "expires": time.time() - 1}
    c = TestClient(daemon.PublicApp(_dummy_mcp()))
    base = f"/{state.path_secret()}/dl"
    r = c.get(f"{base}/tok/x")
    assert r.status_code == 200 and r.content == b"hello" and "UTF-8''" in r.headers["content-disposition"]
    assert c.get(f"{base}/old/x").status_code == 404
    assert c.get(f"{base}/nope/x").status_code == 404
    state.set_paused(True)
    assert c.get(f"{base}/tok/x").status_code == 503


def test_inbox_read_persists(mods):
    state, _, _ = mods
    state.inbox.add(type="t", text="a", read=False)
    assert [i["read"] for i in state.inbox_items(5)] == [False]
    time.sleep(1.1)
    state.mark_inbox_read()
    assert [i["read"] for i in state.inbox_items(5)] == [True]
