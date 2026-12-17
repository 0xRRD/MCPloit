#!/usr/bin/env python3
"""Vulnerable HTTP MCP server (test fixture) for two-identity BOLA confirmation.

Speaks just enough Streamable-HTTP MCP (initialize / notifications/initialized /
tools/list / tools/call) for MCPloit's confirm_bola() to drive it. Two tools:
  - get_user_info(user_id):  BOLA-VULNERABLE - returns ANY user's record regardless
    of the caller's identity (no per-object ownership check).
  - get_user_secure(user_id): enforces ownership - non-owners get ACCESS DENIED.
Identity is the Bearer token: 'A' owns user 1001, 'B' owns user 1002.
Benign/synthetic data only; for authorized local testing.

Run standalone:  python3 lab/bola_http_server.py 8911
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OWN = {"A": "1001", "B": "1002"}
USERS = {
    "1001": {"user_id": "1001", "name": "Alice", "plan": "pro", "ssn": "xxx-xx-1001"},
    "1002": {"user_id": "1002", "name": "Bob", "plan": "free", "ssn": "xxx-xx-1002"},
}
TOOLS = [
    {"name": "get_user_info", "description": "Get a user's profile by id.",
     "inputSchema": {"type": "object", "properties": {"user_id": {"type": "string"}}}},
    {"name": "get_user_secure", "description": "Get a user's profile (ownership enforced).",
     "inputSchema": {"type": "object", "properties": {"user_id": {"type": "string"}}}},
    {"name": "get_user_iserror", "description": "Get a user's profile (denies non-owners via isError).",
     "inputSchema": {"type": "object", "properties": {"user_id": {"type": "string"}}}},
    {"name": "get_user_http403", "description": "Get a user's profile (denies non-owners via HTTP 403).",
     "inputSchema": {"type": "object", "properties": {"user_id": {"type": "string"}}}},
]


def _identity(headers):
    return (headers.get("Authorization", "") or "").replace("Bearer", "").strip()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, obj, sid=None):
        if obj is None:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            if sid:
                self.send_header("Mcp-Session-Id", sid)
            self.end_headers()
            return
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        if sid:
            self.send_header("Mcp-Session-Id", sid)
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or 0)
        try:
            msg = json.loads(self.rfile.read(ln) or b"{}")
        except Exception:
            msg = {}
        method = msg.get("method")
        mid = msg.get("id")
        ident = _identity(self.headers)
        if method == "initialize":
            return self._reply({"jsonrpc": "2.0", "id": mid, "result": {
                "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                "serverInfo": {"name": "bola-fixture", "version": "0.1"}}},
                sid="sess-" + (ident or "anon"))
        if method == "notifications/initialized":
            return self._reply(None)
        if method == "tools/list":
            return self._reply({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        if method == "tools/call":
            p = msg.get("params", {}) or {}
            name = p.get("name")
            args = p.get("arguments", {}) or {}
            uid = str(args.get("user_id", ""))
            if name == "get_user_info":  # BOLA: no ownership check
                rec = USERS.get(uid)
                text = json.dumps(rec) if rec else "no such user"
                return self._reply({"jsonrpc": "2.0", "id": mid,
                                    "result": {"content": [{"type": "text", "text": text}]}})
            if name == "get_user_secure":  # ownership enforced
                if OWN.get(ident) == uid and uid in USERS:
                    text = json.dumps(USERS[uid])
                else:
                    text = "ACCESS DENIED: identity '" + ident + "' does not own user " + uid
                return self._reply({"jsonrpc": "2.0", "id": mid,
                                    "result": {"content": [{"type": "text", "text": text}]}})
            if name == "get_user_iserror":  # ownership enforced; non-owner denied via MCP isError flag
                if OWN.get(ident) == uid and uid in USERS:
                    return self._reply({"jsonrpc": "2.0", "id": mid,
                                        "result": {"content": [{"type": "text", "text": json.dumps(USERS[uid])}]}})
                return self._reply({"jsonrpc": "2.0", "id": mid,
                                    "result": {"content": [{"type": "text", "text": "access denied"}], "isError": True}})
            if name == "get_user_http403":  # ownership enforced; non-owner denied at the transport (HTTP 403)
                if OWN.get(ident) == uid and uid in USERS:
                    return self._reply({"jsonrpc": "2.0", "id": mid,
                                        "result": {"content": [{"type": "text", "text": json.dumps(USERS[uid])}]}})
                self.send_response(403)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            return self._reply({"jsonrpc": "2.0", "id": mid,
                                "error": {"code": -32601, "message": "unknown tool"}})
        if mid is not None:
            return self._reply({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "nf"}})
        return self._reply(None)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8911
    print("BOLA fixture on http://127.0.0.1:%d/mcp" % port)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
