"""`fo-bridge selftest`: call every read-only tool through the real MCP endpoint and report."""
from __future__ import annotations

import asyncio
import time

from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from . import state

CASES = [
    ("health_check", {}), ("mac_status", {}), ("run_shell", {"command": "echo ok"}),
    ("list_directory_contents", {"path": str(state.PROJECT)}), ("mac_screenshot", {"max_width": 300}),
    ("cua", {"tool": "get_screen_size"}), ("notes", {"action": "folders"}),
    ("calendar", {"action": "calendars"}), ("reminders", {"action": "lists"}),
    ("contacts", {"query": "a", "limit": 1}), ("mail", {"action": "accounts"}),
    ("imessage", {"action": "recent", "limit": 1}), ("beeper_call", {"tool": "get_accounts"}),
    ("spotlight", {"query": "README", "folder": str(state.PROJECT), "limit": 1}),
    ("shortcuts", {"action": "list"}), ("mac_control", {"control": "battery"}),
    ("music", {"action": "status"}), ("share_file", {"path": str(state.PROJECT / "README.md"), "ttl_minutes": 1}),
    ("fo_bridge_status", {}),
]


async def run() -> int:
    url = f"http://127.0.0.1:{state.PUBLIC_PORT}/{state.path_secret()}/mcp"
    fails = 0
    async with streamable_http_client(url) as streams, ClientSession(streams[0], streams[1]) as s:
        await s.initialize()
        tools = {t.name for t in (await s.list_tools()).tools}
        print(f"{len(tools)} tools exposed")
        for name, args in CASES:
            if name not in tools:
                print(f"SKIP {name} (not exposed)")
                continue
            t0 = time.time()
            try:
                r = await asyncio.wait_for(s.call_tool(name, args), 300)
                err = getattr(r, "is_error", getattr(r, "isError", False))
                txt = next((c.text for c in r.content if getattr(c, "type", "") == "text"), "")
            except Exception as e:  # noqa: BLE001
                err, txt = True, f"{type(e).__name__}: {e}"
            fails += bool(err)
            print(f"{'FAIL' if err else 'OK  '} {name:<24} {time.time() - t0:5.1f}s  "
                  f"{txt[:90].replace(chr(10), ' ') if err else ''}")
    print("ALL OK" if not fails else f"{fails} FAILED")
    return 1 if fails else 0


def main() -> int:
    return asyncio.run(run())


if __name__ == "__main__":
    raise SystemExit(main())
