"""Better Poke Gate: a durable macOS MCP gateway.

Design commitments (see README for the full rationale):

* Long work returns a job id promptly and continues independently of any MCP
  request or tunnel connection.
* argv-first execution; a shell is used only when explicitly requested.
* No client-side command suppression: nothing is silently dropped, and every
  refusal names the policy or limit that caused it.
"""

from __future__ import annotations

__version__ = "0.1.0"

__all__ = ["__version__"]
