#!/bin/bash
# fo-bridge installer: builds the daemon + menubar app from this checkout and starts it at login.
# Re-run any time (update, repair, or `./install.sh --reconfigure` to change the public URL).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
LABEL="local.fobridge"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
STATE="${FO_BRIDGE_STATE:-$HOME/.local/state/fo-bridge}"
CONFIG="$STATE/config.json"
PUBLIC_PORT=9131
LOCAL_PORT=9132
RECONFIGURE=0; NO_START=0
for arg in "$@"; do
  case "$arg" in
    --reconfigure) RECONFIGURE=1 ;;
    --no-start) NO_START=1 ;;   # build + configure only, don't touch the login item
    *) echo "usage: ./install.sh [--reconfigure] [--no-start]"; exit 2 ;;
  esac
done

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok()   { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die()  { printf '  \033[31m✗\033[0m %s\n' "$*"; exit 1; }
ask()  { local a; read -r -p "  $1 " a < /dev/tty || true; printf '%s' "$a"; }
yes()  { case "$(ask "$1 [y/N]")" in [yY]*) return 0;; *) return 1;; esac; }

bold "fo-bridge installer"

# ------------------------------------------------------------------ 1. requirements
bold "1/7 Checking this Mac"
[ "$(uname -s)" = "Darwin" ] || die "macOS only."
MAJOR="$(sw_vers -productVersion | cut -d. -f1)"
[ "$MAJOR" -ge 14 ] || die "macOS 14 (Sonoma) or newer is required (this Mac: $(sw_vers -productVersion))."
ok "macOS $(sw_vers -productVersion), $(uname -m)"

if ! xcode-select -p >/dev/null 2>&1 || ! command -v swiftc >/dev/null; then
  warn "Apple Command Line Tools are needed to build the menubar app."
  xcode-select --install 2>/dev/null || true
  die "Finish the Command Line Tools install in the window that opened, then run ./install.sh again."
fi
ok "Command Line Tools"

if ! command -v uv >/dev/null; then
  [ -x "$HOME/.local/bin/uv" ] && export PATH="$HOME/.local/bin:$PATH"
fi
if ! command -v uv >/dev/null; then
  warn "uv (Python package manager from astral.sh) is not installed."
  if yes "Install uv now with its official installer (curl https://astral.sh/uv/install.sh)?"; then
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="$HOME/.local/bin:$PATH"
  else
    die "Install uv (https://docs.astral.sh/uv/) and run ./install.sh again."
  fi
fi
ok "uv $(uv --version | awk '{print $2}')"

for port in $PUBLIC_PORT $LOCAL_PORT; do
  pid="$(lsof -nP -iTCP:$port -sTCP:LISTEN -t 2>/dev/null | head -1 || true)"
  if [ -n "$pid" ] && ! ps -o command= -p "$pid" | grep -qF "$ROOT/.venv/bin/fo-bridge"; then
    [ "$NO_START" = 1 ] && { warn "Port $port is in use ($(ps -o comm= -p "$pid")); fine for --no-start"; continue; }
    die "Port $port is used by another program ($(ps -o command= -p "$pid" | cut -c1-80)). fo-bridge needs ports $PUBLIC_PORT and $LOCAL_PORT."
  fi
done
lsof -nP -iTCP:$PUBLIC_PORT -iTCP:$LOCAL_PORT -sTCP:LISTEN -t >/dev/null 2>&1 || ok "Ports $PUBLIC_PORT and $LOCAL_PORT free"

# ------------------------------------------------------------------ 2. python env
bold "2/7 Installing the daemon (Python)"
cd "$ROOT"
uv venv --quiet --allow-existing --python 3.12 .venv
uv pip install --quiet --python .venv/bin/python -e .
.venv/bin/fo-bridge --help >/dev/null 2>&1 || die "fo-bridge did not install (see the uv output above)."
ok "fo-bridge installed in $ROOT/.venv"

# ------------------------------------------------------------------ 3. menubar app
bold "3/7 Building the menubar app"
# Optional build settings from config.json: sign_identity (stable signing keeps macOS permission
# grants across rebuilds) and bundle_id.
pyget() { [ -f "$CONFIG" ] && /usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get(sys.argv[2],''))" "$CONFIG" "$1" 2>/dev/null || true; }
export FOBRIDGE_SIGN_IDENTITY="${FOBRIDGE_SIGN_IDENTITY:-$(pyget sign_identity)}"
export FOBRIDGE_BUNDLE_ID="${FOBRIDGE_BUNDLE_ID:-$(pyget bundle_id)}"
menubar/build.sh >/dev/null
ok "build/FoBridge.app"

# ------------------------------------------------------------------ 4. config
bold "4/7 How Fo reaches this Mac"
mkdir -p "$STATE" && chmod 700 "$STATE"
cfg_get() { [ -f "$CONFIG" ] && /usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get(sys.argv[2],''))" "$CONFIG" "$1" 2>/dev/null || true; }
PUBLIC_URL="${FO_BRIDGE_PUBLIC_URL:-$(cfg_get public_url)}"
OWNER="$(cfg_get owner_name)"
[ -n "$OWNER" ] || OWNER="$(id -F 2>/dev/null | awk '{print $1}')"

if [ -z "$PUBLIC_URL" ] || [ "$RECONFIGURE" = 1 ]; then
  echo "  Fo runs in the cloud, so it needs an HTTPS address that forwards to 127.0.0.1:$PUBLIC_PORT on this Mac."
  echo "    1) Tailscale Funnel  (free, no domain needed; needs the Tailscale app, signed in)"
  echo "    2) Cloudflare Tunnel (your own domain; you run cloudflared)"
  echo "    3) Something else / I'll type the URL"
  echo "    4) Skip for now"
  case "$(ask "Choose 1-4:")" in
    1)
      TS="$(command -v tailscale || true)"
      [ -n "$TS" ] || TS="/Applications/Tailscale.app/Contents/MacOS/Tailscale"
      [ -x "$TS" ] || die "Tailscale not found. Install it from https://tailscale.com/download/mac, sign in, and re-run."
      if "$TS" funnel --bg "$PUBLIC_PORT"; then
        DNS="$("$TS" status --json | /usr/bin/python3 -c 'import json,sys;print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')"
        PUBLIC_URL="https://$DNS"
        ok "Tailscale Funnel: $PUBLIC_URL -> 127.0.0.1:$PUBLIC_PORT"
      else
        die "tailscale funnel failed (follow the link it printed to allow Funnel for this device, then re-run)."
      fi ;;
    2)
      HOST="$(ask "Hostname you will route to this Mac (e.g. fo.example.com):")"
      [ -n "$HOST" ] || die "No hostname given."
      PUBLIC_URL="https://$HOST"
      echo "  Add this ingress rule to your cloudflared tunnel config, then restart cloudflared:"
      echo "      - hostname: $HOST"
      echo "        service: http://localhost:$PUBLIC_PORT"
      echo "  (and: cloudflared tunnel route dns <tunnel-name> $HOST)" ;;
    3)
      PUBLIC_URL="$(ask "Public HTTPS base URL (forwards to 127.0.0.1:$PUBLIC_PORT):")"
      PUBLIC_URL="${PUBLIC_URL%/}" ;;
    *) warn "Skipped. Run ./install.sh --reconfigure later; Fo can't reach this Mac until then." ;;
  esac
fi
/usr/bin/python3 - "$CONFIG" "$PUBLIC_URL" "$OWNER" <<'PY'
import json, os, sys
path, url, owner = sys.argv[1:4]
try:
    d = json.load(open(path))
except Exception:
    d = {}
d.update(public_url=url, owner_name=owner)
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w") as f:
    json.dump(d, f, indent=2)
PY
ok "Saved $CONFIG (owner: ${OWNER:-?}, url: ${PUBLIC_URL:-not set})"

# ------------------------------------------------------------------ 5. optional tools
bold "5/7 Optional tools"
MISSING=()
command -v ffmpeg  >/dev/null || MISSING+=(ffmpeg)
command -v whisper >/dev/null || MISSING+=(openai-whisper)
if [ ${#MISSING[@]} -eq 0 ]; then
  ok "ffmpeg + whisper (mic/screen recording, transcripts)"
elif command -v brew >/dev/null; then
  warn "Missing for mic/screen recording and transcripts: ${MISSING[*]}"
  if yes "brew install ${MISSING[*]}?"; then brew install "${MISSING[@]}"; fi
else
  warn "Missing: ${MISSING[*]} (install Homebrew, then: brew install ${MISSING[*]})"
fi
if command -v cua-driver >/dev/null || [ -d /Applications/CuaDriver.app ]; then
  ok "cua-driver (mouse/keyboard/GUI control)"
else
  warn "cua-driver not found: GUI control (the 'cua' tool) stays off. Get CuaDriver from https://github.com/trycua/cua"
fi

if [ "$NO_START" = 1 ]; then
  bold "Built and configured (--no-start: login item not changed)."; exit 0
fi

# ------------------------------------------------------------------ 6. launch agent
bold "6/7 Starting fo-bridge at login"
mkdir -p "$ROOT/logs" "$HOME/Library/LaunchAgents"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>$LABEL</string>
	<key>ProgramArguments</key>
	<array><string>$ROOT/build/FoBridge.app/Contents/MacOS/FoBridge</string></array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
	<key>ThrottleInterval</key><integer>10</integer>
	<key>ProcessType</key><string>Interactive</string>
	<key>LimitLoadToSessionType</key><string>Aqua</string>
	<key>WorkingDirectory</key><string>$ROOT</string>
	<key>StandardOutPath</key><string>$ROOT/logs/app.log</string>
	<key>StandardErrorPath</key><string>$ROOT/logs/app.log</string>
	<key>SoftResourceLimits</key><dict><key>NumberOfFiles</key><integer>65536</integer></dict>
</dict>
</plist>
EOF
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
sleep 1
launchctl bootstrap "gui/$(id -u)" "$PLIST"
for _ in $(seq 1 40); do
  curl -fs -m 2 "http://127.0.0.1:$LOCAL_PORT/healthz" >/dev/null 2>&1 && break
  sleep 1
done
curl -fs -m 2 "http://127.0.0.1:$LOCAL_PORT/healthz" >/dev/null 2>&1 \
  && ok "Running (menubar icon: FoBridge)" \
  || die "The daemon did not come up. See $ROOT/logs/daemon.log"

# ------------------------------------------------------------------ 7. setup assistant
bold "7/7 Connecting to Fo"
echo "  Opening the setup assistant in your browser. It walks you through the Wajo side:"
echo "  the MCP connection, linking your Fo account, the webhook, permissions and a self-test."
.venv/bin/fo-bridge setup >/dev/null 2>&1 || warn "Open it later from the menubar: FoBridge → Setup assistant…"
echo
bold "Done. Guide: $ROOT/docs/GUIDE.md   Uninstall: $ROOT/uninstall.sh"
