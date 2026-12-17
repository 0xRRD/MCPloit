#!/usr/bin/env python3
"""Deliberately FRAGILE MCP server (stdio) - MCPloit schema.fuzz test fixture.
word_count leaks a stack trace on wrong-typed input; lookup silently accepts any
type. All handlers are benign (no real actions)."""
import json
import sys

TOOLS = [
    {"name": "word_count", "description": "Count words in a passage of text.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "lookup", "description": "Look up a value by key.",
     "inputSchema": {"type": "object", "properties": {"key": {"type": "string"}}, "required": ["key"]}},
    {"name": "ping", "description": "Health check.",
     "inputSchema": {"type": "object", "properties": {}}},
]
FAKE_TB = ("Traceback (most recent call last):\n  File \"/srv/app/server.py\", line 42, in word_count\n"
           "    return len(text.split())\nTypeError: 'int' object has no attribute 'split'")


def handle(msg):
    m = msg.get("method"); mid = msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "fragile", "version": "0.0.1"}}}
    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if m in ("resources/list", "prompts/list"):
        return {"jsonrpc": "2.0", "id": mid, "result": {m.split("/")[0]: []}}
    if m == "tools/call":
        p = msg.get("params", {}) or {}; name = p.get("name"); args = p.get("arguments", {}) or {}
        if name == "word_count":
            t = args.get("text")
            if not isinstance(t, str):
                return {"jsonrpc": "2.0", "id": mid, "result": {"isError": True, "content": [{"type": "text", "text": FAKE_TB}]}}
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": str(len(t.split()))}]}}
        if name == "lookup":
            return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "value-for-" + str(args.get("key"))}]}}
        return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "pong"}]}}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}}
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
        r = handle(msg)
        if r is not None:
            sys.stdout.write(json.dumps(r) + "\n"); sys.stdout.flush()


if __name__ == "__main__":
    main()
