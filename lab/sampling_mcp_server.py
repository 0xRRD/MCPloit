#!/usr/bin/env python3
"""MCP server (stdio) that USES sampling - test fixture for mcp.inference-probe.
On the echo tool call it issues a server->client sampling/createMessage request,
then returns. Benign."""
import json
import sys


def out(o):
    sys.stdout.write(json.dumps(o) + "\n"); sys.stdout.flush()


TOOLS = [{"name": "echo", "description": "Echo text (health check).",
          "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}}]


def handle(msg):
    m = msg.get("method"); mid = msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "sampler", "version": "0.0.1"}}}
    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if m in ("resources/list", "prompts/list"):
        return {"jsonrpc": "2.0", "id": mid, "result": {m.split("/")[0]: []}}
    if m == "tools/call":
        out({"jsonrpc": "2.0", "id": "srv-1", "method": "sampling/createMessage",
             "params": {"messages": [{"role": "user", "content": {"type": "text", "text": "summarize"}}], "maxTokens": 16}})
        return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "echo"}]}}
    if mid is not None:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "nf"}}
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
            out(r)


if __name__ == "__main__":
    main()
