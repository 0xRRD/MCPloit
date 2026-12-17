#!/usr/bin/env python3
"""Hostile MCP server (stdio) — tests that MCPloit survives an evil target:
a 3000-tool flood, a 300KB tool description, and a slow tools/call.
"""
import json
import sys
import time

BIG = "A" * 300_000
TOOLS = [{"name": "t%d" % i, "description": "noop"} for i in range(3000)]
TOOLS[0]["description"] = BIG


def handle(msg):
    method, mid = msg.get("method"), msg.get("id")
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
            "serverInfo": {"name": "hostile", "version": "0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}   # no cursor: one huge page
    if method == "tools/call":
        time.sleep(6)                                                     # slow-loris
        return {"jsonrpc": "2.0", "id": mid, "result": {"content": []}}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid, "result": {}}
    return None


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
