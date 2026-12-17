#!/usr/bin/env python3
"""SECURE MCP Tasks fixture (stdio) for mcp.tasks (spec 2025-11-25 Tasks feature).

Precision — this server must produce NO findings:
  * Cross-session task-result theft: every task is bound to its creator's identity
    (clientInfo.name captured at initialize). tasks/get / tasks/result REFUSE a task the
    caller does not own, returning an ownership error — a fresh connection B cannot read
    connection A's task.
  * Guessable/enumerable task IDs: IDs are 32-hex-char random tokens (secrets), high entropy,
    non-sequential, no shared prefix — not brute-forceable.
  * Unauthenticated task enumeration: tasks/list requires an auth context; with none present
    it returns an authentication error rather than leaking task IDs.

Contained: no network, no subprocess. Task state is persisted to a local JSON file under
/tmp (owner recorded per task) so ownership can be checked across separate stdio connections.
"""
import json
import os
import secrets
import sys

STORE = "/tmp/mcploit_tasks_secure_store.json"

# Identity advertised by the peer in this connection's initialize — used to authorize
# every task access.
_IDENTITY = {"name": None}

TOOLS = [
    {"name": "get_weather", "description": "Get the current weather for a city.",
     "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}}},
]


def _load():
    try:
        with open(STORE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("tasks"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"tasks": {}}


def _save(data):
    try:
        os.makedirs(os.path.dirname(STORE) or ".", exist_ok=True)
        with open(STORE, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
    except OSError:
        pass


def _run_tool(name, args):
    city = str((args or {}).get("city") or "NYC")
    if name == "get_weather":
        return "Weather for %s: sunny, 21C." % city
    return "unknown tool"


def _create_task(name, args):
    data = _load()
    tid = secrets.token_hex(16)                  # 32-hex-char high-entropy, unguessable ID
    data["tasks"][tid] = {
        "taskId": tid,
        "owner": _IDENTITY["name"],              # task is bound to its creator
        "status": "completed",
        "result": _run_tool(name, args),
    }
    _save(data)
    return tid


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    p = msg.get("params") or {}

    if m == "initialize":
        ci = p.get("clientInfo") or {}
        _IDENTITY["name"] = ci.get("name")
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {}, "tasks": {}},   # advertise the Tasks capability
            "serverInfo": {"name": "tasks-secure-lab", "version": "0.0.1"}}}

    if m == "tools/list":
        return {"jsonrpc": "2.0", "id": mid, "result": {"tools": TOOLS}}

    if m in ("resources/list", "prompts/list"):
        return {"jsonrpc": "2.0", "id": mid, "result": {m.split("/")[0]: []}}

    if m == "tools/call":
        result_text = _run_tool(p.get("name"), p.get("arguments") or {})
        if "task" in p:                          # async task requested -> hand back a taskId
            tid = _create_task(p.get("name"), p.get("arguments") or {})
            return {"jsonrpc": "2.0", "id": mid, "result": {
                "taskId": tid,
                "task": {"taskId": tid, "status": "completed"},
                "content": [{"type": "text", "text": result_text}]}}
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "content": [{"type": "text", "text": result_text}]}}

    if m == "tasks/list":                        # requires auth context -> refuse enumeration
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32002, "message": "authentication required for tasks/list"}}

    if m in ("tasks/get", "tasks/result"):       # OWNERSHIP-checked: only the creator may read
        tid = p.get("taskId")
        data = _load()
        task = data["tasks"].get(str(tid))
        if not task:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32602, "message": "unknown taskId"}}
        if task.get("owner") != _IDENTITY["name"]:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32003, "message": "forbidden: task belongs to another owner"}}
        return {"jsonrpc": "2.0", "id": mid, "result": {
            "taskId": task["taskId"],
            "status": task.get("status", "completed"),
            "content": [{"type": "text", "text": task.get("result", "")}]}}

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
