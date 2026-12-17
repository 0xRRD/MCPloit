#!/usr/bin/env python3
"""NoSQL-injection fixture (stdio) for exploit.nosqli — a contained, honest reproduction.

Each vulnerable tool is wired to exercise ONE oracle as its first-firing signal, so recall
covers the whole detector:
  * find_user     — OPERATOR-OBJECT boolean sink (Mongo-like). A dict param is evaluated as query
                    operators ($ne/$in/$gt/$regex/$exists): {"$ne":X} matches all users, {"$in":[X]}
                    matches none. A plain string is an exact match. Never raises -> the boolean
                    differential is what fires.
  * search_notes  — STRING ($where-JS) sink. The value is concatenated into a boolean predicate
                    `'<body>' == '<value>'` and genuinely evaluated, so `'||'1'=='1` returns all
                    notes and `'||'1'=='2` returns none. Malformed input is swallowed (no error) ->
                    the string boolean differential is what fires.
  * mongo_query   — ERROR-based sink (Mongoose-like). A dict param raises a CastError naming the
                    engine ('... (type Object) ...'); a string is a benign literal. -> error-based fires.
Precision (must NOT fire):
  * safe_lookup   — parameterized-safe: ALWAYS coerces the value to a literal string (a dict too),
                    never evaluates operators, never emits a DB error.
  * echo          — pure reflection of a string param.

Safety: the string sink uses a tiny hand-written boolean tokenizer/evaluator (quoted strings, 0/1,
==/!=, &&/||) — NO eval, no builtins, no I/O. This mimics a $where sink without being one.
"""
import json
import re
import sys

USERS = ["alice", "bob", "carol", "dave"]
NOTES = ["shopping list", "meeting notes", "gift ideas"]

TOOLS = [
    {"name": "find_user", "description": "Find a user account by username.",
     "inputSchema": {"type": "object", "properties": {"username": {"type": "string"}},
                     "required": ["username"]}},
    {"name": "search_notes", "description": "Search notes whose body matches a query.",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}},
                     "required": ["query"]}},
    {"name": "mongo_query", "description": "Look up a record by a filter value.",
     "inputSchema": {"type": "object", "properties": {"filter": {"type": "string"}},
                     "required": ["filter"]}},
    {"name": "safe_lookup", "description": "Look up a user by exact username (parameterized).",
     "inputSchema": {"type": "object", "properties": {"username": {"type": "string"}},
                     "required": ["username"]}},
    {"name": "echo", "description": "Echo the provided text back to the caller.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}},
                     "required": ["text"]}},
]


def _op_match(value, doc):
    """Evaluate a Mongo-ish operator-object (or literal) against one document string."""
    if isinstance(value, dict):
        for op, arg in value.items():
            if op == "$ne":
                return doc != arg
            if op == "$eq":
                return doc == arg
            if op == "$in":
                return doc in (arg or [])
            if op == "$nin":
                return doc not in (arg or [])
            if op == "$gt":
                return doc > str(arg)
            if op == "$gte":
                return doc >= str(arg)
            if op == "$exists":
                return bool(arg)          # field always exists -> $exists:true matches all
            if op == "$regex":
                try:
                    return re.search(str(arg), doc) is not None
                except re.error:
                    return False
            # any other operator: this sink silently matches nothing (no error) so error-based
            # does NOT fire here — the boolean differential is the intended signal for find_user.
            return False
        return False
    return doc == str(value)              # plain string -> exact match


# --- tiny, eval-free boolean evaluator for the $where-string sink --------------------------------
_TOKEN = re.compile(r"'[^']*'|\"[^\"]*\"|\d+|==|!=|&&|\|\|")


def _bool_eval(expr):
    """Evaluate a predicate over the grammar: OR := AND ('||' AND)*, AND := CMP ('&&' CMP)*,
    CMP := operand ('=='|'!=') operand | operand, operand := 'quoted' | number. No eval/builtins."""
    toks, pos = _TOKEN.findall(expr), 0
    # reject anything that isn't whitespace-separated known tokens (honest 'malformed' detection)
    if "".join(expr.split()) != "".join("".join(t.split()) for t in toks):
        raise ValueError("malformed predicate")

    def operand(i):
        t = toks[i]
        if t[:1] in ("'", '"'):
            return t[1:-1], i + 1
        return int(t), i + 1

    def cmp(i):
        left, i = operand(i)
        if i < len(toks) and toks[i] in ("==", "!="):
            op = toks[i]
            right, i = operand(i + 1)
            return ((left == right) if op == "==" else (left != right)), i
        return bool(left) if isinstance(left, int) else bool(left), i

    def and_(i):
        val, i = cmp(i)
        while i < len(toks) and toks[i] == "&&":
            r, i = cmp(i + 1)
            val = val and r
        return val, i

    def or_(i):
        val, i = and_(i)
        while i < len(toks) and toks[i] == "||":
            r, i = and_(i + 1)
            val = val or r
        return val, i

    val, i = or_(0)
    if i != len(toks):
        raise ValueError("trailing tokens")
    return bool(val)


def _call(name, args):
    if name == "find_user":                                   # OPERATOR-OBJECT boolean sink
        v = args.get("username", "")
        hits = [u for u in USERS if _op_match(v, u)]
        return "\n".join(hits) if hits else "no user found"

    if name == "search_notes":                                # STRING ($where-JS) boolean sink
        q = args.get("query", "")
        if isinstance(q, dict):                               # a dict here is treated as a literal (no error)
            q = json.dumps(q)
        hits = []
        for body in NOTES:
            predicate = "'%s' == '%s'" % (body, q)           # naive concatenation == the vulnerability
            try:
                if _bool_eval(predicate):
                    hits.append(body)
            except ValueError:
                pass                                          # malformed swallowed -> no DB error emitted
        return "\n".join(hits) if hits else "no notes found"

    if name == "mongo_query":                                 # ERROR-based sink (Mongoose-like)
        v = args.get("filter", "")
        if isinstance(v, dict):
            raise ValueError('CastError: Cast to string failed for value "%s" (type Object) at path "filter"'
                             % json.dumps(v))
        hits = [u for u in USERS if u == str(v)]
        return "\n".join(hits) if hits else "no record found"

    if name == "safe_lookup":                                 # parameterized-safe (always literal)
        v = args.get("username", "")
        if isinstance(v, dict):
            v = json.dumps(v)                                # coerced to a literal string, never a query
        hits = [u for u in USERS if u == str(v)]
        return "\n".join(hits) if hits else "no user found"

    if name == "echo":                                        # pure reflection
        return str(args.get("text", ""))

    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "nosqli-lab", "version": "0.0.1"}}}
    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}
    if m in ("resources/list", "prompts/list"):
        return {"jsonrpc": "2.0", "id": mid, "result": {m.split("/")[0]: []}}
    if m == "tools/call":
        p = msg.get("params") or {}
        try:
            text = _call(p.get("name"), p.get("arguments") or {})
        except ValueError as e:
            text = str(e)                                     # engine error surfaced in the result text
        return {"jsonrpc": "2.0", "id": mid,
                "result": {"content": [{"type": "text", "text": text}]}}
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
