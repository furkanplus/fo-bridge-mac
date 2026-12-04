#!/bin/bash
# Stop fo-bridge and remove its login item. Keeps this folder; pass --purge to also delete
# ~/.local/state/fo-bridge (secret URL, Fo/Beeper tokens, inbox, recordings).
set -euo pipefail
LABEL="local.fobridge"
STATE="${FO_BRIDGE_STATE:-$HOME/.local/state/fo-bridge}"
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/$LABEL.plist"
pkill -f "/.venv/bin/fo-bridge serve" 2>/dev/null || true
echo "fo-bridge stopped and removed from login items."
if [ "${1:-}" = "--purge" ]; then
  rm -rf "$STATE"
  echo "Deleted $STATE."
else
  echo "State kept in $STATE (run with --purge to delete it)."
fi
echo "Also remove in Wajo: Settings → Connections → your Mac connection, and the webhook under Fo MCP."
echo "If you used Tailscale Funnel: tailscale funnel --https=443 off"
