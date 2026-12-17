#!/usr/bin/env python3
"""LDAP-injection fixture (stdio) for exploit.ldap — a contained, honest reproduction.

Recall:
  * directory_search — a VULNERABLE (uid=<value>) filter: a bare '*' matches ALL entries, a specific
                       literal matches none, and an unbalanced ')(' yields 'Bad search filter'
                       (LDAP_FILTER_ERROR, code 87). The RFC-4515-escaped twins ('\\2a', '\\29\\28')
                       are treated as literals -> match nothing / no error, so both oracles fire.
Precision (must NOT fire):
  * safe_search — RFC-4515-escapes the value BEFORE querying, so '*' and ')(' become inert literals:
                  the wildcard never diverges from the specific case and ')(' never errors.
  * echo        — pure reflection; after the injected value is stripped, all three responses normalize
                  identically and ')(' produces no LDAP error string.

Safety: the directory is SIMULATED (a fixed entry list); no real LDAP server, no writes, no binds.
"""
import json
import sys

_ENTRIES = ["uid=alice", "uid=bob", "uid=carol", "uid=dave", "uid=erin"]


def _search(v):
    """Simulate an unescaped (uid=<v>) filter."""
    v = str(v)
    if ")(" in v:                                  # unbalanced parentheses -> filter parse error
        return "LDAPError: Bad search filter (LDAP_FILTER_ERROR, code 87)"
    if v == "*":                                   # real wildcard -> matches everything
        return "found %d entries: %s" % (len(_ENTRIES), ", ".join(_ENTRIES))
    return "found 0 entries"                        # specific literal / '\\2a' / '\\29\\28' -> literal, no match


def _safe_search(v):
    """RFC-4515-escape the value first, so metacharacters are inert -> always a literal lookup."""
    esc = (str(v).replace("\\", "\\5c").replace("*", "\\2a").replace("(", "\\28").replace(")", "\\29"))
    _ = esc                                         # the escaped value is looked up literally
    return "found 0 entries"


def _call(name, args):
    if name == "directory_search":
        return _search(args.get("query", ""))
    if name == "safe_search":
        return _safe_search(args.get("query", ""))
    if name == "echo":
        return str(args.get("query", ""))
    return "unknown tool"


TOOLS = [
    {"name": "directory_search", "description": "Search the corporate LDAP directory by uid.",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "safe_search", "description": "Search the directory (input is escaped).",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "echo", "description": "Echo the query back to the caller.",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
]


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "ldap-lab", "version": "0.0.1"}}}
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
