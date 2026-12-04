# fo-bridge guide

This walks you from nothing to "Fo can use my Mac, and my Mac can talk to Fo". It takes about
15 minutes, most of it clicking Allow in Wajo and macOS.

1. [Before you start](#1-before-you-start)
2. [Run the installer](#2-run-the-installer)
3. [Give the bridge a public address](#3-give-the-bridge-a-public-address)
4. [Connect Fo in the setup assistant](#4-connect-fo-in-the-setup-assistant)
5. [macOS permissions](#5-macos-permissions)
6. [Try it](#6-try-it)
7. [Updating and uninstalling](#7-updating-and-uninstalling)
8. [Troubleshooting](#8-troubleshooting)
9. [FAQ](#9-faq)

## 1. Before you start

You need:

- A Mac on **macOS 14 (Sonoma) or newer**. It should stay on and logged in while you want Fo to use it
  (a Mac mini or a desktop is ideal; a laptop works while it's awake).
- A **Wajo account** with Fo.
- **Git** and Apple's **Command Line Tools**. If you don't have them, the installer opens Apple's
  installer for you; run it again afterwards.
- One way to reach the Mac from the internet over HTTPS (step 3):
  - **Tailscale** (free, no domain needed): install it from <https://tailscale.com/download/mac> and sign in.
  - or a **Cloudflare Tunnel** on a domain you own.

Optional extras:

- [Homebrew](https://brew.sh): lets the installer add `ffmpeg` and `whisper` for microphone/screen
  recording and transcripts.
- [CuaDriver](https://github.com/trycua/cua): lets Fo move the mouse, type and read app windows.
- [Beeper Desktop](https://www.beeper.com): lets Fo read and send WhatsApp, Telegram, Signal and more.

## 2. Run the installer

```bash
git clone https://github.com/furkanplus/fo-bridge-mac.git ~/fo-bridge
~/fo-bridge/install.sh
```

You can put the folder anywhere; the app remembers where it was built. The installer:

1. checks macOS, the Command Line Tools, `uv` (offers to install it) and that ports 9131/9132 are free;
2. installs the Python daemon into `~/fo-bridge/.venv`;
3. builds `FoBridge.app` (the menubar app);
4. asks how Fo reaches this Mac (next step);
5. offers `ffmpeg` + `whisper` via Homebrew and tells you whether CuaDriver is installed;
6. adds a login item so the bridge starts with your Mac and restarts if it crashes;
7. opens the setup assistant.

A FoBridge icon appears in the menubar.

## 3. Give the bridge a public address

Fo runs in the cloud, so it needs an `https://` address that forwards to `127.0.0.1:9131` on your Mac.
The installer asks which option you want; you can change it later with `./install.sh --reconfigure`.

**Option 1: Tailscale Funnel (recommended if you have no domain).**
Pick `1`. The installer runs `tailscale funnel --bg 9131` and saves your Mac's address, something like
`https://your-mac.tail1234.ts.net`. If Tailscale says Funnel isn't enabled for your network, open the
link it prints, allow Funnel, and run `./install.sh --reconfigure`.

**Option 2: Cloudflare Tunnel (your own domain).**
Pick `2` and enter a hostname such as `fo.example.com`. Then, with
[cloudflared](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) set up,
add to your tunnel's config:

```yaml
ingress:
  - hostname: fo.example.com
    service: http://localhost:9131
  # ...your other rules, then the catch-all:
  - service: http_status:404
```

and run `cloudflared tunnel route dns <your-tunnel> fo.example.com`.

**Option 3: anything else** that gives a stable HTTPS URL forwarding to port 9131 (ngrok with a
reserved domain, a reverse proxy, ...). Type the base URL.

Apart from a `/healthz` check, only paths containing the random secret do anything; everything else returns 404.

## 4. Connect Fo in the setup assistant

The setup assistant opens in your browser after install (later: menubar → **Setup assistant…**, or
`~/fo-bridge/.venv/bin/fo-bridge setup`). Each step turns green when it works.

1. **Bridge running and reachable.** Green once your public address from step 3 answers.
2. **Fo can control this Mac.** In Wajo go to **Settings → Connections → Add MCP → Enter manually**,
   paste the URL the assistant shows (it contains your secret), name it e.g. **My Mac**, and press
   Connect. If Wajo says it couldn't add it, wait a few seconds and try again.
3. **This Mac can talk to Fo.** Press the button; a Wajo page opens; press **Allow**. This lets the
   bridge send Fo messages (menubar, CLI, job-finished notices). Tokens refresh on their own.
4. **Fo can reach out to this Mac (webhook).** In Wajo go to **Settings → Fo MCP → Webhooks → Add
   webhook**, paste the webhook URL from the assistant, choose scheduled actions and proactive
   messages, then copy the webhook's **signing secret** back into the assistant so deliveries are
   verified.
5. **Beeper (optional).** With Beeper Desktop running, press the button and approve **Fo Mac Bridge**
   in Beeper.
6. **macOS permissions.** See the next section.
7. **Test everything.** Runs a self-test of the read-only tools and sends Fo a short check message.

## 5. macOS permissions

macOS asks before an app can use the microphone, screen, camera, your calendars, or control other
apps. All of these belong to **FoBridge** (the menubar app), so you grant each one once.

- The assistant and menubar → **Permissions** show what's missing; **Fix** opens the right System
  Settings pane or triggers the prompt.
- **Full Disk Access** (for reading iMessage history) and **Screen Recording** must be switched on by
  hand in System Settings → Privacy & Security. Toggling them restarts FoBridge; that's expected.
- Automation prompts ("FoBridge wants to control Notes/Mail/Music…") appear the first time Fo uses
  that app. Click **Allow**.
- GUI control goes through CuaDriver, which has its own Accessibility and Screen Recording grants.

If you rebuild the app with the default ad-hoc signing, macOS may ask again. See *Development* in
the README for a stable signing identity.

## 6. Try it

In Fo (iMessage, the app, wherever you talk to it):

- "What's running on my Mac right now? Take a screenshot."
- "Find the PDF I downloaded yesterday and send me a link to it."
- "Run `brew upgrade` on my Mac and tell me when it's done." (a background job; when it finishes,
  the bridge tells Fo, and Fo tells you if it matters)
- "Add a reminder for tomorrow 9:00 to call the bank."

From the Mac:

```bash
~/fo-bridge/.venv/bin/fo-bridge send "What's on my calendar tomorrow?"
```

or type into **Message Fo** in the menubar. To let another local agent (Claude Code, etc.) talk to Fo,
register `~/fo-bridge/.venv/bin/fo-bridge mcp` as a stdio MCP server; it offers `ask_fo`,
`fo_inbox` and `fo_bridge_health`.

**Kill switch:** menubar → turn off *Allow Fo to control this Mac*, or *Pause for 1 hour*
(`fo-bridge pause` / `resume`). While paused every tool call is refused.

## 7. Updating and uninstalling

Update:

```bash
cd ~/fo-bridge && git pull && ./install.sh
```

Your secret URL, tokens and settings live in `~/.local/state/fo-bridge/` and survive updates, so Wajo
needs no changes. If an update adds tools, press **Refresh** on the connection in Wajo → Settings →
Connections (Wajo caches the tool list).

Uninstall:

```bash
~/fo-bridge/uninstall.sh            # stop and remove the login item, keep settings
~/fo-bridge/uninstall.sh --purge    # also delete secrets, tokens, inbox and recordings
```

Then remove the connection and the webhook in Wajo, delete the folder, and if you used Tailscale
Funnel: `tailscale funnel --https=443 off`.

## 8. Troubleshooting

| Symptom | What to do |
|---|---|
| Step 1 stays red ("not reachable") | Check the tunnel: `curl https://<your-address>/healthz` should print `{"ok": true}`. Tailscale: is the app signed in and Funnel allowed? Cloudflare: is `cloudflared` running with the ingress rule? New DNS names can take a few minutes. |
| Wajo can't add the MCP connection | Make sure step 1 is green, copy the whole URL (with the secret), try again after a few seconds. |
| Fo says a tool doesn't exist | Wajo → Settings → Connections → hover your Mac → **Refresh**. |
| "paused by the user" | The kill switch is on: menubar → allow control, or `fo-bridge resume`. |
| "Link expired" notification | The Fo login needs redoing: menubar → **Link Fo account**, or `fo-bridge login`. |
| "ffmpeg/whisper/cua-driver is not installed" | Install the optional tool (see section 1), nothing to restart. |
| Calendar/Contacts errors right after a restart | macOS was still launching the app; ask again. |
| Something else | `fo-bridge status`, `fo-bridge selftest`, and the logs in `~/fo-bridge/logs/daemon.log`. |

## 9. FAQ

**Is this official?** No. It's a community project that uses Wajo's public features (custom MCP
connections, the Fo MCP server, webhooks).

**What can Fo see?** Whatever its tools can reach: your files, apps and screen, as you. Nothing is sent
anywhere unless Fo calls a tool, and every call is listed in the menubar's activity.

**Does my Mac need to be on?** Yes, and logged in. The bridge starts at login and restarts itself.

**Can I limit what Fo can do?** Yes: put the tool names you want in
`~/.local/state/fo-bridge/tools.txt` (comma or newline separated), restart from the menubar, and
refresh the connection in Wajo. The default list is `CORE_TOOLS` in
`src/fo_bridge/daemon.py`.

**Where are my secrets?** Only in `~/.local/state/fo-bridge/` (owner-only permissions). The repo folder
never holds them, so it's safe to keep it in git.
