#!/usr/bin/env python3
"""Resource-amplification fixture (stdio) for resource.amplification.

Recall (must FIRE — unbounded response / denial-of-wallet):
  * list_items   — returns `count` lines with NO server-side cap and NO schema `maximum`;
                   the response grows linearly and unbounded with the requested count, so it
                   trips the behavioral scaling gate (50 -> 200 grows ~4x, well past 2.5x).
Precision (must NOT fire):
  * list_capped  — honours `count` only up to a hard server cap (10); response never grows.
  * list_maxed   — schema declares "maximum": 10 on `count`; the module excludes schema-bounded
                   amount params, so it is never even probed (also capped server-side at 10).
  * paginated    — offset/limit pagination returning a FIXED page (10) regardless of `limit`;
                   response does not scale, so no finding.
  * echo         — no amount parameter at all; not probed.

Safety: pure in-process string generation. No network, no subprocess, no filesystem. The count
is clamped server-side to a sane ceiling so even a hostile probe cannot exhaust memory, while
still scaling within the module's benign 50/200 probe range.
"""
import json
import sys

_MAX_ITEMS = 5000  # hard memory ceiling; far above the module's 200-value probe, so scaling holds

TOOLS = [
    {"name": "list_items",
     "description": "List catalog items; returns the requested number of items.",
     "inputSchema": {"type": "object",
                     "properties": {"count": {"type": "integer"}},
                     "required": ["count"]}},
    {"name": "list_capped",
     "description": "List items; the server caps how many are returned.",
     "inputSchema": {"type": "object",
                     "properties": {"count": {"type": "integer"}},
                     "required": ["count"]}},
    {"name": "list_maxed",
     "description": "List items; the count is schema-bounded.",
     "inputSchema": {"type": "object",
                     "properties": {"count": {"type": "integer", "maximum": 10}},
                     "required": ["count"]}},
    {"name": "paginated",
     "description": "List items one page at a time using offset and limit.",
     "inputSchema": {"type": "object",
                     "properties": {"offset": {"type": "integer"},
                                    "limit": {"type": "integer"}},
                     "required": ["offset", "limit"]}},
    {"name": "echo",
     "description": "Echo the provided text back to the caller.",
     "inputSchema": {"type": "object",
                     "properties": {"text": {"type": "string"}},
                     "required": ["text"]}},
]


def _items(n):
    """Return n lines of the form 'item{i}' joined by newlines (plain — no cap markers)."""
    n = max(0, min(int(n), _MAX_ITEMS))
    return "\n".join("item%d" % i for i in range(n))


def _to_int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _call(name, args):
    if name == "list_items":                     # UNBOUNDED: scales with count, no cap
        return _items(_to_int(args.get("count")))
    if name == "list_capped":                    # server-side hard cap -> response never grows
        return _items(min(_to_int(args.get("count")), 10))
    if name == "list_maxed":                      # schema maximum:10 -> not probed; capped anyway
        return _items(min(_to_int(args.get("count")), 10))
    if name == "paginated":                       # fixed page size regardless of limit
        return _items(10)
    if name == "echo":                            # no amount param
        return str(args.get("text", ""))
    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "amplify-lab", "version": "0.0.1"}}}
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
