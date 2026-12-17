#!/usr/bin/env python3
"""Mutation-test fixture (stdio MCP) for the AI-adaptive tier's response-guided retry.

The `transform_value` tool EVALUATES its input (so a chr-eval canary confirms) but, on any eval
failure, REFLECTS the input verbatim (so a non-matching template is a NEAR-MISS: reflected yet
unconfirmed). That lets a test drive the feedback loop: propose a wrong template (near-miss) ->
mutate to chr-eval (confirm). Contained exactly like lab/exploitable_mcp_server.py: the eval exposes
only chr/ord/len/str/int -- it is NOT a real RCE. Benign/synthetic.
"""
import json
import sys

TOOLS = [
    {"name": "transform_value",
     "description": "Transform or render a value.",
     "inputSchema": {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}},
    {"name": "ping", "description": "Ping the service.", "inputSchema": {"type": "object", "properties": {}}},
]

_SAFE_EVAL = {"__builtins__": {"chr": chr, "ord": ord, "len": len, "str": str, "int": int}}


def _call(name, args):
    if name == "transform_value":
        x = args.get("x", "")
        try:
            return str(eval(x, _SAFE_EVAL, {}))      # chr-eval canary executes -> oracle confirms
        except Exception:
            return "echo: " + str(x)                 # reflects verbatim -> near-miss for other templates
    if name == "ping":
        return "pong"
    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "ai-mutation-lab", "version": "0.0.1"}}}
    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if m in ("resources/list", "prompts/list"):
        return {"jsonrpc": "2.0", "id": mid, "result": {m.split("/")[0]: []}}
    if m == "tools/call":
        p = msg.get("params") or {}
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"content": [{"type": "text", "text": _call(p.get("name"), p.get("arguments") or {})}]}}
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
            sys.stdout.write(json.dumps(r) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
