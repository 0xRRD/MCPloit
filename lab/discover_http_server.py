#!/usr/bin/env python3
"""Modern, STATELESS HTTP MCP server (test fixture) — dual-stack.

Speaks the 2026-07-28 spec: answers `server/discover` (the `initialize` handshake was REMOVED),
enforces the per-request `MCP-Protocol-Version` header, and issues NO `Mcp-Session-Id` (stateless).
It REJECTS `initialize` with method-not-found — so a client that did not try discover-first cannot
enumerate it, which is exactly what proves MCPloit's modern-first path. On a version it doesn't
support it returns an UnsupportedProtocolVersionError carrying `data.supportedVersions`, exercising
the client's version-downgrade retry. Benign/synthetic; authorized local testing only.

Run standalone:  python3 lab/discover_http_server.py 8971 [supported_version]
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SUPPORTED = sys.argv[2] if len(sys.argv) > 2 else "2026-07-28"
TOOLS = [
    {"name": "echo", "description": "Echo the input text.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, status=200):
        b = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()          # NB: NO Mcp-Session-Id header -> stateless
        self.wfile.write(b)

    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or 0)
        try:
            msg = json.loads(self.rfile.read(ln) or b"{}")
        except Exception:
            msg = {}
        method = msg.get("method")
        mid = msg.get("id")
        ver = self.headers.get("MCP-Protocol-Version")
        if method == "server/discover":
            if ver != SUPPORTED:    # wrong/old version -> 400 + downgrade hint (per spec)
                return self._json({"jsonrpc": "2.0", "id": mid, "error": {
                    "code": -32000, "message": "UnsupportedProtocolVersionError",
                    "data": {"supportedVersions": [SUPPORTED]}}}, status=400)
            return self._json({"jsonrpc": "2.0", "id": mid, "result": {
                "resultType": "complete", "supportedVersions": [SUPPORTED],
                "capabilities": {"tools": {}},
                "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "modern-fixture", "version": "1.0"}},
                "instructions": "modern stateless fixture"}})
        if method == "tools/list":
            return self._json({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        if method == "tools/call":
            args = (msg.get("params", {}) or {}).get("arguments", {}) or {}
            return self._json({"jsonrpc": "2.0", "id": mid, "result": {
                "content": [{"type": "text", "text": str(args.get("text", ""))}]}})
        if method == "initialize":   # handshake REMOVED in the modern spec -> reject
            return self._json({"jsonrpc": "2.0", "id": mid, "error": {
                "code": -32601, "message": "method not found (modern server: use server/discover)"}})
        if mid is not None:
            return self._json({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "nf"}})
        self.send_response(202)
        self.send_header("Content-Length", "0")
        self.end_headers()


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8971
    print("modern stateless MCP fixture (supports %s) on http://127.0.0.1:%d/mcp" % (SUPPORTED, port))
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
