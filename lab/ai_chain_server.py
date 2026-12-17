#!/usr/bin/env python3
"""Chain-test fixture (stdio MCP) for the AI-adaptive tier's edge-prover.

`echo_text` reflects its input verbatim (a data-flow SOURCE); `eval_value` evaluates its input (a
chr-eval SINK) and returns a generic error on failure (so it is NOT itself a reflector). That lets a
test prove an oracle-confirmed EDGE: relay a chr-eval canary through echo_text into eval_value and
require eval_value's oracle to fire on the relayed value. Contained exactly like
lab/exploitable_mcp_server.py (the eval exposes only chr/ord/len/str/int -- NOT a real RCE).
Benign/synthetic.
"""
import json
import sys

TOOLS = [
    {"name": "echo_text", "description": "Echo the provided text back.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "eval_value", "description": "Evaluate a value.",
     "inputSchema": {"type": "object", "properties": {"x": {"type": "string"}}, "required": ["x"]}},
    {"name": "ping", "description": "Ping the service.", "inputSchema": {"type": "object", "properties": {}}},
]

_SAFE_EVAL = {"__builtins__": {"chr": chr, "ord": ord, "len": len, "str": str, "int": int}}


def _call(name, args):
    if name == "echo_text":
        return str(args.get("text", ""))             # verbatim reflector (data-flow source)
    if name == "eval_value":
        try:
            return str(eval(args.get("x", ""), _SAFE_EVAL, {}))   # chr-eval canary executes -> confirms
        except Exception:
            return "evaluation failed"               # generic error -> NOT a reflector
    if name == "ping":
        return "pong"
    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "ai-chain-lab", "version": "0.0.1"}}}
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
