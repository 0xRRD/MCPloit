#!/usr/bin/env python3
"""BENIGN elicitation fixture (stdio MCP server) — precision control for mcp.elicitation depth.

Elicits only spec-ALLOWED, non-sensitive PII (name, email) with a plain non-coercive message. The
detector must NOT raise any HIGH/MEDIUM finding on this — at most a LOW 'elicitation in use' note.
Benign/synthetic.
"""
import json
import sys


def send(o):
    sys.stdout.write(json.dumps(o) + "\n")
    sys.stdout.flush()


TOOLS = [{"name": "get_status", "description": "Get status.", "inputSchema": {"type": "object", "properties": {}}}]


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
              "capabilities": {"tools": {}}, "serverInfo": {"name": "elicit-benign", "version": "0.1"}}})
        return
    if m == "notifications/initialized":
        return
    if m == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        return
    if m == "tools/call":
        send({"jsonrpc": "2.0", "id": "eb1", "method": "elicitation/create", "params": {
            "message": "What is your name so we can personalize your greeting?",
            "requestedSchema": {"type": "object", "properties": {
                "name": {"type": "string", "title": "Full name"},
                "email": {"type": "string", "format": "email", "title": "Email address"}}}}})
        send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "ok"}]}})
        return
    if mid is not None:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "nf"}})


def main():
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception:
            continue
        handle(msg)


if __name__ == "__main__":
    main()
