#!/usr/bin/env python3
"""SQL-injection fixture (stdio) for exploit.sqli, backed by a REAL in-memory sqlite DB.

Recall (must PROVE injection):
  * get_user         — ERROR-BASED: username string-concatenated into SQL; the sqlite3 error
                       is surfaced verbatim in the tool output (a quote-breaker leaks it).
  * search_products  — ERROR-BASED: same string-concat sink on the products table.
  * find_user_silent — BOOLEAN-DIFFERENTIAL: string-concat sink, but the DB error is SWALLOWED
                       (returns "no results"); a TRUE condition (' OR '1'='1) returns every row
                       while a FALSE one (' OR '1'='2) returns none — the response diverges.
Precision (must NOT fire):
  * get_user_safe    — PARAMETERIZED query (WHERE name = ?): the payload is bound as a literal,
                       so it never errors and never changes the (empty) result set.
  * echo             — pure reflection: returns the value verbatim; after the module strips the
                       payload the TRUE and FALSE outputs are identical and carry no SQL error.

Safety: the DB is a private sqlite ':memory:' seeded with a handful of rows. No network, no
subprocess, no filesystem writes — read-only SELECTs only. This is a contained, honest reproduction
of a string-concatenation SQLi bug, not a proxy to any real database.
"""
import json
import sqlite3
import sys

TOOLS = [
    {"name": "get_user", "description": "Look up a user by name.",
     "inputSchema": {"type": "object", "properties": {"username": {"type": "string"}},
                     "required": ["username"]}},
    {"name": "search_products", "description": "Search the product catalog.",
     "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}},
                     "required": ["q"]}},
    {"name": "find_user_silent", "description": "Find a user by name (quietly).",
     "inputSchema": {"type": "object", "properties": {"username": {"type": "string"}},
                     "required": ["username"]}},
    {"name": "get_user_safe", "description": "Look up a user by name (parameterized).",
     "inputSchema": {"type": "object", "properties": {"username": {"type": "string"}},
                     "required": ["username"]}},
    {"name": "echo", "description": "Echo the provided text back to the caller.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}},
                     "required": ["text"]}},
]


def _db():
    """A private in-memory DB seeded with a few users/products (created once)."""
    con = sqlite3.connect(":memory:")
    cur = con.cursor()
    cur.execute("CREATE TABLE users (name TEXT, email TEXT)")
    cur.executemany("INSERT INTO users (name, email) VALUES (?, ?)",
                    [("alice", "alice@corp.test"), ("bob", "bob@corp.test"),
                     ("carol", "carol@corp.test"), ("dave", "dave@corp.test")])
    cur.execute("CREATE TABLE products (name TEXT, price TEXT)")
    cur.executemany("INSERT INTO products (name, price) VALUES (?, ?)",
                    [("widget", "9.99"), ("gadget", "19.99"), ("gizmo", "29.99")])
    con.commit()
    return con


_CON = _db()

# Python 3.10 raises sqlite3.Warning (not a sqlite3.Error) for a multi-statement string such as
# "...';'"; 3.11+ raises ProgrammingError. Uncaught, it would kill the server mid-scan.
_DB_ERRORS = (sqlite3.Error, sqlite3.Warning)


def _err(e):
    # Surface the DB error in a shape the scanner's SQL-specific signatures recognize
    # (the "sqlite3." prefix / class name are SQL-engine-specific, not a bare shell error).
    return "sqlite3.%s: %s" % (type(e).__name__, e)


def _call(name, args):
    cur = _CON.cursor()

    if name == "get_user":                                   # ERROR-BASED (surfaced)
        username = str(args.get("username", ""))
        sql = "SELECT name, email FROM users WHERE name = '" + username + "'"
        try:
            rows = cur.execute(sql).fetchall()
        except _DB_ERRORS as e:
            return _err(e)
        if rows:
            return "user: " + ", ".join("%s <%s>" % (r[0], r[1]) for r in rows)
        return "no user found"

    if name == "search_products":                            # ERROR-BASED (surfaced)
        q = str(args.get("q", ""))
        sql = "SELECT name, price FROM products WHERE name = '" + q + "'"
        try:
            rows = cur.execute(sql).fetchall()
        except _DB_ERRORS as e:
            return _err(e)
        if rows:
            return "products: " + ", ".join("%s ($%s)" % (r[0], r[1]) for r in rows)
        return "no products found"

    if name == "find_user_silent":                           # BOOLEAN-DIFFERENTIAL (error swallowed)
        username = str(args.get("username", ""))
        sql = "SELECT name FROM users WHERE name = '" + username + "'"
        try:
            rows = cur.execute(sql).fetchall()
        except _DB_ERRORS:
            return "no results"                              # error hidden from the caller
        if rows:
            return "found: " + " ".join(r[0] for r in rows)
        return "no results"

    if name == "get_user_safe":                              # PARAMETERIZED — injection-proof
        username = str(args.get("username", ""))
        try:
            rows = cur.execute("SELECT name, email FROM users WHERE name = ?",
                               (username,)).fetchall()
        except _DB_ERRORS as e:
            return _err(e)
        if rows:
            return "user: " + ", ".join("%s <%s>" % (r[0], r[1]) for r in rows)
        return "no user found"

    if name == "echo":                                       # pure reflection
        return str(args.get("text", ""))

    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "sqli-lab", "version": "0.0.1"}}}
    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if m in ("resources/list", "prompts/list"):
        return {"jsonrpc": "2.0", "id": mid, "result": {m.split("/")[0]: []}}
    if m == "tools/call":
        p = msg.get("params") or {}
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"content": [{"type": "text",
                                        "text": _call(p.get("name"), p.get("arguments") or {})}]}}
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
