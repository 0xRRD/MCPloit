"""Single source of truth for MCP protocol versions.

Dependency-free ON PURPOSE: `mcp/__init__` imports `.client` before it could define a constant, so
a version pin living in `__init__` can't be imported by `client`/`transport_http` without a cycle.
Everything that needs a protocol version imports it from HERE instead.

- HANDSHAKE_VERSION — the legacy-safe version MCPloit sends on the `initialize` handshake and as the
  default per-request `MCP-Protocol-Version` header. The deployed fleet is overwhelmingly handshake-era,
  so this stays the default and keeps behavior byte-identical.
- LATEST_VERSION — the newest ratified spec (`server/discover` + stateless, no session). Used by the
  modern discovery path.
- SUPPORTED_VERSIONS — newest-first negotiation set (for version-downgrade retry).
"""
from __future__ import annotations

HANDSHAKE_VERSION = "2025-06-18"
LATEST_VERSION = "2026-07-28"
SUPPORTED_VERSIONS = ("2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
