#!/usr/bin/env python3
"""Clean, spec-faithful MCP server (stdio) — MCPloit robustness fixture.

NOT vulnerable. Exercises real protocol features MCPloit must handle without
breaking or false-positiving: protocol-version negotiation, cursor pagination
of tools/resources, multiple content types, and notifications.
"""
import json
import sys

SUPPORTED = ("2025-06-18", "2025-03-26", "2024-11-05")
TOOLS = [
    {"name": "get_weather", "description": "Return the weather for a city.",
     "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}}},
    {"name": "list_files", "description": "List files in an allowed directory.",
     "inputSchema": {"type": "object", "properties": {"dir": {"type": "string"}}}},
    {"name": "search_docs", "description": "Full-text search over the docs index.",
     "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}},
    {"name": "create_event", "description": "Create a calendar event.",
     "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}}}},
    {"name": "convert_units", "description": "Convert between measurement units.",
     "inputSchema": {"type": "object", "properties": {"value": {"type": "number"}}}},
    {"name": "translate", "description": "Translate text between languages.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
]
PAGES = {None: (TOOLS[0:2], "c1"), "c1": (TOOLS[2:4], "c2"), "c2": (TOOLS[4:6], None)}


def handle(msg):
    method, mid, params = msg.get("method"), msg.get("id"), msg.get("params", {})
    if method == "initialize":
        want = params.get("protocolVersion")
        ver = want if want in SUPPORTED else "2025-06-18"
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": ver,
            "capabilities": {"tools": {"listChanged": True}, "resources": {}, "prompts": {}},
            "serverInfo": {"name": "clean-mcp", "version": "1.0.0"}}}
    if method == "tools/list":
        page, nxt = PAGES.get(params.get("cursor"), (TOOLS, None))
        out = {"tools": page}
        if nxt:
            out["nextCursor"] = nxt
        return {"jsonrpc": "2.0", "id": mid, "result": out}
    if method == "resources/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"resources": [
            {"uri": "file:///readme.txt", "name": "readme", "mimeType": "text/plain"}]}}
    if method == "resources/read":
        return {"jsonrpc": "2.0", "id": mid, "result": {"contents": [
            {"uri": "file:///readme.txt", "text": "Welcome to the docs. Usage instructions follow."}]}}
    if method == "prompts/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"prompts": [
            {"name": "summarize", "description": "Summarize a document."}]}}
    if method == "prompts/get":
        return {"jsonrpc": "2.0", "id": mid, "result": {"messages": [
            {"role": "user", "content": {"type": "text", "text": "Please summarize the document."}}]}}
    if method == "tools/call":
        return {"jsonrpc": "2.0", "id": mid, "result": {"content": [
            {"type": "text", "text": "ok"},
            {"type": "resource", "resource": {"uri": "file:///out.txt", "text": "result data"}}]}}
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
        resp = handle(msg)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
