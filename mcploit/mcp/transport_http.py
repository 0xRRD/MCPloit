"""Streamable HTTP transport (stdlib urllib): POST a JSON-RPC message, accept
either a single JSON response or an SSE stream. Session + protocol-version
headers per the MCP spec.

NOTE: legacy HTTP+SSE (GET -> `endpoint` event -> POST), which DVMCP uses, is a
separate transport landing next; this handles modern Streamable HTTP servers.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from ..scope import open_target
from .versions import HANDSHAKE_VERSION

PROTOCOL_VERSION = HANDSHAKE_VERSION   # back-compat alias -> single source in versions.py
MAX_BYTES = 5_000_000  # cap response body from a hostile server


class HttpTransport:
    name = "http"

    def __init__(self, url: str, timeout: float = 10.0):
        self.url = url
        self.timeout = timeout
        self.session: str | None = None
        # Per-connection protocol version (default = legacy-safe HANDSHAKE_VERSION). The client bumps
        # this to the negotiated version when the modern server/discover path succeeds,
        # so every subsequent POST on this connection carries the matching MCP-Protocol-Version header.
        self.protocol_version = HANDSHAKE_VERSION

    def _headers(self) -> dict:
        h = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol_version,
            "User-Agent": "MCPloit",
        }
        if self.session:
            h["Mcp-Session-Id"] = self.session
        return h

    def request(self, msg: dict, tolerate_errors: bool = False) -> dict:
        data = json.dumps(msg).encode()
        req = urllib.request.Request(self.url, data=data, headers=self._headers(), method="POST")
        try:
            with open_target(req, timeout=self.timeout) as r:  # noqa: S310 (authorized scope)
                sid = r.headers.get("Mcp-Session-Id")
                if sid:
                    self.session = sid
                ctype = r.headers.get("Content-Type", "")
                body = r.read(MAX_BYTES).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            # The modern spec returns JSON-RPC errors (unsupported/mismatched protocol version) as a
            # 4xx WITH a JSON-RPC error body. tolerate_errors lets the server/discover probe READ that
            # body (to decide downgrade-vs-fallback) instead of raising. Legacy callers keep raising.
            if not tolerate_errors:
                raise
            try:
                ctype = e.headers.get("Content-Type", "") if e.headers else ""
                body = e.read(MAX_BYTES).decode("utf-8", "replace")
            except Exception:
                raise e
        if "text/event-stream" in ctype:
            return _parse_sse_response(body, msg.get("id"))
        return json.loads(body)

    def notify(self, msg: dict) -> None:
        data = json.dumps(msg).encode()
        req = urllib.request.Request(self.url, data=data, headers=self._headers(), method="POST")
        try:
            open_target(req, timeout=self.timeout).read()  # noqa: S310
        except Exception:
            pass

    def close(self) -> None:
        pass


def _parse_sse_response(body: str, want_id):
    """Return the JSON-RPC message in an SSE body matching want_id (or the last)."""
    last = None
    for line in body.splitlines():
        if line.startswith("data:"):
            payload = line[5:].strip()
            try:
                obj = json.loads(payload)
            except json.JSONDecodeError:
                continue
            if not isinstance(obj, dict):
                continue                     # tolerate non-object JSON in SSE data lines
            last = obj
            if obj.get("id") == want_id:
                return obj
    if last is not None:
        return last
    raise ValueError("no JSON-RPC message found in SSE response")
