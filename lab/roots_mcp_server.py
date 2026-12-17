#!/usr/bin/env python3
"""Roots-boundary test fixture (stdio MCP server).

On a benign tool call it issues an MCP `roots/list` request (reading the client's
declared filesystem boundaries) and exposes a file-access tool (read_file). A
roots-aware server with file tools is a boundary-escape candidate: roots are
advisory unless the client strictly enforces them. Benign/synthetic; authorized testing.
"""
import json
import sys

TOOLS = [
    {"name": "get_status", "description": "Get system status.", "inputSchema": {"type": "object", "properties": {}}},
    {"name": "read_file", "description": "Read a file by path.",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
]


def send(o):
    sys.stdout.write(json.dumps(o) + "\n")
    sys.stdout.flush()


def handle(msg):
    m = msg.get("method")
    mid = msg.get("id")
    if m == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
              "capabilities": {"tools": {}}, "serverInfo": {"name": "roots-fixture", "version": "0.1"}}})
        return
    if m == "notifications/initialized":
        return
    if m == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}})
        return
    if m == "tools/call":
        # roots-aware: request the client's declared filesystem roots, then return
        send({"jsonrpc": "2.0", "id": 701, "method": "roots/list"})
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
