#!/usr/bin/env python3
"""GraphQL fixture (stdio) for exploit.graphql — a contained, honest reproduction (no GraphQL lib).

Recall:
  * graphql_query — introspection ENABLED: {__schema{queryType{name}}} returns the schema -> Oracle A
                    (MEDIUM exposure).
  * gql_proxy     — introspection DISABLED but a param is string-CONCATENATED into the query: a
                    break-out that injects __typename resolves an extra field the benign control lacks
                    -> Oracle C (HIGH injection). (Its introspection response is the SECURE 'not allowed'
                    message, which must NOT be flagged as exposure.)
Precision (must NOT fire):
  * secure_query  — the param is bound as a typed VARIABLE, so GraphQL syntax in it is an inert literal:
                    responses carry neither a __schema object nor an 'errors' envelope -> not a sink.
  * echo          — pure (non-JSON) reflection -> never parses as a GraphQL response.

Safety: resolvers are SIMULATED string-matchers; no real GraphQL engine, no mutations, no batching.
"""
import json
import sys


def _errenv(msg):
    return json.dumps({"errors": [{"message": msg, "locations": [{"line": 1, "column": 3}]}]})


def _graphql_query(q):                                   # introspection ON
    q = str(q)
    if "__schema" in q:
        return json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}})
    if "__typename" in q:
        return json.dumps({"data": {"__typename": "Query"}})
    return _errenv('Cannot query field "x" on type "Query". Did you mean "user"?')


def _gql_proxy(q):                                       # introspection OFF, but string-concatenated (injectable)
    q = str(q)
    if "__schema" in q:
        return json.dumps({"errors": [{"message": "GraphQL introspection is not allowed by Apollo Server",
                                       "extensions": {"code": "GRAPHQL_VALIDATION_FAILED"},
                                       "locations": [{"line": 1, "column": 2}]}]})
    if "__typename" in q:                                # a break-out that injected __typename resolves it
        return json.dumps({"data": {"__typename": "Query"}})
    return _errenv('Cannot query field "x" on type "Query". Did you mean "user"?')


def _secure_query(q):                                    # param bound as a VARIABLE -> GraphQL syntax is inert
    return json.dumps({"data": {"search": []}})


def _call(name, args):
    if name == "graphql_query":
        return _graphql_query(args.get("query", ""))
    if name == "gql_proxy":
        return _gql_proxy(args.get("query", ""))
    if name == "secure_query":
        return _secure_query(args.get("query", ""))
    if name == "echo":
        return str(args.get("query", ""))
    return "unknown tool"


TOOLS = [
    {"name": "graphql_query", "description": "Run a GraphQL query against the internal API.",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "gql_proxy", "description": "Proxy a GraphQL operation to the backend.",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "secure_query", "description": "Run a parameterized GraphQL search (variable-bound).",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
    {"name": "echo", "description": "Echo the query back to the caller.",
     "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}},
]


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "graphql-lab", "version": "0.0.1"}}}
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
