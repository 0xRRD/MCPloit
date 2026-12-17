"""Minimal MCP client (zero third-party deps).

Transports: stdio (subprocess, newline-delimited JSON-RPC), Streamable HTTP
(POST -> json or SSE), and legacy HTTP+SSE (GET -> endpoint event -> POST).
"""
from .versions import HANDSHAKE_VERSION, LATEST_VERSION, SUPPORTED_VERSIONS  # noqa: F401
from .client import MCPClient, MCPError, connect_stdio, connect_http  # noqa: F401

PROTOCOL_VERSION = HANDSHAKE_VERSION   # back-compat alias -> single source in versions.py
