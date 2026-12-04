# Notes for AI coding agents working on fo-bridge

- This repo is public. Never commit anything machine- or person-specific: names, domains, home
  paths, tunnel names, tokens, secrets, logs, recordings. Per-install values go in
  `~/.local/state/fo-bridge/config.json` (see README "Settings"); secrets live only in
  `~/.local/state/fo-bridge/`.
- Keep runtime state out of the repo (`.venv/`, `build/`, `logs/` are gitignored).
- After changing Python: `.venv/bin/python -m pytest -q tests`, then restart with
  `launchctl kickstart -k gui/$(id -u)/local.fobridge`. After changing Swift: `./install.sh`.
- Starting a second `fo-bridge serve` from another checkout is safe; it only kills stale copies of itself.
- If you add or rename tools, tell the user to press Refresh on the connection in Wajo.
