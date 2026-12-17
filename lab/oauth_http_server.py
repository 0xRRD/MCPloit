#!/usr/bin/env python3
"""Weak-OAuth HTTP metadata fixture for the mcp.oauth posture check.

Serves RFC 9728 (protected-resource) and RFC 8414 (authorization-server) well-known
documents with deliberate misconfigurations: no PKCE S256, http:// (plaintext)
endpoints, and no resource/audience identifier. Benign/synthetic; authorized testing.

Run:  python3 lab/oauth_http_server.py 8931
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _doc(path, host):
    if path.startswith("/.well-known/oauth-protected-resource"):
        return {"authorization_servers": ["http://" + host], "resource": ""}  # no audience binding
    if path.startswith("/.well-known/oauth-authorization-server"):
        return {"issuer": "http://" + host,
                "authorization_endpoint": "http://" + host + "/authorize",  # plaintext
                "token_endpoint": "http://" + host + "/token",              # plaintext
                "code_challenge_methods_supported": ["plain"]}              # no S256 (no real PKCE)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        host = self.headers.get("Host", "127.0.0.1")
        d = _doc(self.path, host)
        if d is None:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        b = json.dumps(d).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8931
    print("weak-OAuth fixture on http://127.0.0.1:%d" % port)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
