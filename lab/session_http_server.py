#!/usr/bin/env python3
"""Weak-session Streamable-HTTP MCP fixture for the mcp.session check.

Assigns a SEQUENTIAL, guessable `Mcp-Session-Id` ("sess-1", "sess-2", …) on each initialize
— exactly the predictable-session-ID weakness mcp.session must detect. Minimal JSON-RPC over
HTTP: enough to initialize and list tools. Benign/synthetic; authorized testing.

Run:  python3 lab/session_http_server.py 8933
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    counter = [0]

    def log_message(self, *a):
        pass

    def do_GET(self):
        # Streamable HTTP uses GET only for the optional server->client SSE stream; a minimal
        # server declines it cleanly (405) rather than erroring, so discovery stays clean.
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        try:
            msg = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            msg = {}
        method, mid = msg.get("method"), msg.get("id")
        sid = None
        if method == "initialize":
            Handler.counter[0] += 1
            sid = "sess-%d" % Handler.counter[0]                 # SEQUENTIAL (predictable)
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                      "serverInfo": {"name": "sesssrv", "version": "1"}}
        elif method == "tools/list":
            result = {"tools": []}
        else:
            result = {}
        body = json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if sid:
            self.send_header("Mcp-Session-Id", sid)              # assigned only at initialize
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)   # client ignores the body for notifications; length must match


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8933
    print("weak-session fixture on http://127.0.0.1:%d" % port)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
