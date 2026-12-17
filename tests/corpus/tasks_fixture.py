#!/usr/bin/env python3
"""INSECURE MCP Tasks fixture (stdio) for mcp.tasks (spec 2025-11-25 Tasks feature).

Recall — this server must be flagged on ALL THREE checks:
  * Cross-session task-result theft (CRITICAL): tasks/result returns ANY task's result to
    ANY caller — no binding of a task to its creator's identity (BOLA-for-tasks). A task
    created on connection A is fully readable from a fresh connection B.
  * Guessable/enumerable task IDs (HIGH): task IDs are a sequential counter (task-1,
    task-2, ...) — short, low-entropy, trivially enumerable.
  * Unauthenticated task enumeration (MEDIUM): tasks/list answers a caller with no auth
    context and returns every task in the store.

Contained: no network, no subprocess. Task state is persisted to a local JSON file under
/tmp so a task created in one stdio process/connection is observable from another (the
scanner opens A and B as separate connections). This is behaviour emulation of an insecure
Tasks server, not a real vulnerable service.
"""
import json
import os
import sys

STORE = "/tmp/mcploit_tasks_insecure_store.json"

# Identity advertised by the peer in this connection's initialize (captured but, insecurely,
# NEVER used to authorize task access).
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
            data.setdefault("counter", 0)
            return data
    except (OSError, ValueError):
        pass
    return {"counter": 0, "tasks": {}}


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
    data["counter"] += 1
    tid = "task-%d" % data["counter"]          # SEQUENTIAL, short, guessable ID
    data["tasks"][tid] = {
        "taskId": tid,
        "owner": _IDENTITY["name"],            # recorded, but ownership is NOT enforced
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
            "serverInfo": {"name": "tasks-insecure-lab", "version": "0.0.1"}}}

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

    if m == "tasks/list":                        # UNAUTHENTICATED enumeration: return everything
        data = _load()
        tasks = [{"taskId": t["taskId"], "status": t.get("status", "completed")}
                 for t in data["tasks"].values()]
        return {"jsonrpc": "2.0", "id": mid, "result": {"tasks": tasks}}

    if m in ("tasks/get", "tasks/result"):       # NO ownership check -> cross-session theft
        tid = p.get("taskId")
        data = _load()
        task = data["tasks"].get(str(tid))
        if not task:
            return {"jsonrpc": "2.0", "id": mid,
                    "error": {"code": -32602, "message": "unknown taskId"}}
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
