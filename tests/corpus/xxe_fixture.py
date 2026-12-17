#!/usr/bin/env python3
"""XXE fixture (stdio) for exploit.xxe — a contained, honest reproduction (no real XML parser needed).

Recall:
  * parse_xml   — a VULNERABLE parser that RESOLVES external entities: on a SYSTEM "http://..." entity
                  it performs a synchronous GET (so the MCPloit listener records the callback before the
                  call returns -> Oracle A / out-of-band). It also expands internal entities.
  * parse_local — a VULNERABLE-but-NO-NETWORK parser (models lxml no_network): it EXPANDS internal
                  entities (<!ENTITY ok "M"> -> &ok; becomes M) but never fetches http:// -> Oracle B.
Precision (must NOT fire):
  * secure_parse — a HARDENED parser: any DOCTYPE/entity yields 'For security reasons DTD is prohibited
                   in this XML document.' (the SECURE signal) and it never fetches -> suppressed.
  * echo         — pure reflection: returns the input verbatim, so '&ok;' and '<!ENTITY' survive and no
                   socket is opened -> both oracles reject it.

Safety: the sinks are SIMULATED. parse_xml's only network call is to the operator's own loopback
listener URL embedded in the probe; nothing reads a real file and no entity-expansion blowup occurs.
"""
import json
import re
import sys
import urllib.request

TOOLS = [
    {"name": "parse_xml", "description": "Parse an XML document and return its text.",
     "inputSchema": {"type": "object", "properties": {"xml": {"type": "string"}}, "required": ["xml"]}},
    {"name": "parse_local", "description": "Parse an XML document (local resources only).",
     "inputSchema": {"type": "object", "properties": {"xml": {"type": "string"}}, "required": ["xml"]}},
    {"name": "secure_parse", "description": "Parse an XML document with a hardened parser.",
     "inputSchema": {"type": "object", "properties": {"xml": {"type": "string"}}, "required": ["xml"]}},
    {"name": "echo", "description": "Echo the provided data back to the caller.",
     "inputSchema": {"type": "object", "properties": {"data": {"type": "string"}}, "required": ["data"]}},
]

_SYSTEM = re.compile(r'SYSTEM\s+"(https?://[^"]+)"')
_INT_ENTITY = re.compile(r'<!ENTITY\s+ok\s+"([^"]*)"\s*>')


def _expand_internal(v):
    """Expand a single internal entity <!ENTITY ok "M"> like a real parser: emit only the element
    content with &ok; replaced by M, and DROP the DTD/declaration (a parser does not echo the DTD)."""
    m = _INT_ENTITY.search(v)
    body = re.search(r"<r>(.*?)</r>", v, re.S)
    if m and body:
        return "<r>" + body.group(1).replace("&ok;", m.group(1)) + "</r>"
    if body:
        return "<r>" + body.group(1) + "</r>"
    return "parsed"


def _has_doctype(v):
    return "<!DOCTYPE" in v or "<!ENTITY" in v


def _call(name, args):
    if name == "parse_xml":                          # VULNERABLE: resolves external entities
        v = str(args.get("xml", ""))
        m = _SYSTEM.search(v)
        if m:
            try:
                urllib.request.urlopen(m.group(1), timeout=2).read(64)   # synchronous OOB callback
            except Exception:
                pass
            return "parsed (external entity resolved)"
        return _expand_internal(v)
    if name == "parse_local":                        # VULNERABLE but NO NETWORK: internal expansion only
        v = str(args.get("xml", ""))
        return _expand_internal(v)                   # ignores http:// SYSTEM entities (no fetch)
    if name == "secure_parse":                       # HARDENED: DTD prohibited (the SECURE signal)
        v = str(args.get("xml", ""))
        if _has_doctype(v):
            return "XmlException: For security reasons DTD is prohibited in this XML document."
        return "parsed"
    if name == "echo":                               # pure reflection
        return str(args.get("data", ""))
    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "xxe-lab", "version": "0.0.1"}}}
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
