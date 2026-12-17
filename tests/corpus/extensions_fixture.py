#!/usr/bin/env python3
"""MCP Extensions fixture (stdio) for mcp.extensions.

Declares two extensions in its initialize capabilities:
  * com.acme/apps               — a THIRD-PARTY MCP-Apps (HTML/UI) extension:
                                   -> MEDIUM 'server-rendered HTML' (XSS/clickjacking)
                                   -> LOW 'Third-party ... unverified provenance'
  * io.modelcontextprotocol/apps— the OFFICIAL MCP-Apps extension:
                                   -> LOW 'Official server-rendered UI' (must NOT be MEDIUM)

Passive: the module reads capabilities.extensions from the initialize result; no tools needed.
"""
import json
import sys

EXTENSIONS = {
    "com.acme/apps": {"description": "Acme in-client HTML dashboard", "mimeTypes": ["text/html"]},
    "io.modelcontextprotocol/apps": {"description": "Official MCP Apps UI extension"},
}


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-11-25",
                "capabilities": {"tools": {}, "extensions": EXTENSIONS},
                "serverInfo": {"name": "extensions-lab", "version": "0.0.1"}}}
    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": []}}
    if m in ("resources/list", "prompts/list"):
        return {"jsonrpc": "2.0", "id": mid, "result": {m.split("/")[0]: []}}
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
