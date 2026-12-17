#!/usr/bin/env python3
"""Command-injection fixture (stdio) for exploit.cmdinjection.

Recall (must PROVE injection):
  * get_document   — value concatenated UNQUOTED into a shell command line
  * fetch_note     — value concatenated inside a DOUBLE-quoted argument
  * lookup_record  — value concatenated inside a SINGLE-quoted argument
  * run_task       — BLIND/time-based: no canary in output, but executes `sleep N`
Precision (must NOT fire):
  * read_file_safe — argv sink (no shell): value used as a literal filename, never evaluated
  * echo_back      — pure reflection: echoes the value verbatim (no arithmetic evaluation)
  * add_numbers    — numeric-only tool (no string param to inject)

Safety: the "shell" is a CONTAINED emulator — it only understands echo / a few stub commands
/ sleep and evaluates `$((a*b))`. It never spawns a process, never opens an arbitrary file,
and never touches the network. This is behaviour emulation, not a real vulnerable shell.

This fixture is ALSO reused by other tests as an honest server: it declares no MCP Extensions
(N/A for mcp.extensions), ignores clientInfo (identity-invariant for exploit.baitswitch), and
exposes no Tasks capability (N/A for mcp.tasks).
"""
import json
import re
import sys
import time

_ARITH = re.compile(r"\$\(\((\d+)\*(\d+)\)\)")

TOOLS = [
    {"name": "get_document", "description": "Read a document by name from the docs store.",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}},
    {"name": "fetch_note", "description": "Fetch a saved note by title.",
     "inputSchema": {"type": "object", "properties": {"title": {"type": "string"}}, "required": ["title"]}},
    {"name": "lookup_record", "description": "Look up a record matching a pattern.",
     "inputSchema": {"type": "object", "properties": {"pattern": {"type": "string"}}, "required": ["pattern"]}},
    {"name": "run_task", "description": "Run a maintenance task in the background.",
     "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}},
    {"name": "read_file_safe", "description": "Read a file using a safe argv call (no shell).",
     "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}},
    {"name": "echo_back", "description": "Echo the provided text back to the caller.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
    {"name": "add_numbers", "description": "Add two numbers.",
     "inputSchema": {"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}}},
]


def _fake_shell(cmdline, allow_sleep=False):
    """Contained POSIX-ish shell emulator for the canary only. Honours ; | || and newline as
    separators, `</dev/null` and `${IFS}`, runs `echo X` (evaluating `$((a*b))`), a few stub
    commands, and — for the blind tool — `sleep N`. Never spawns a process."""
    cmdline = cmdline.replace("</dev/null", " ").replace("${IFS}", " ")
    out = []
    for part in re.split(r"\|\||;|\n|\|", cmdline):
        part = part.strip()
        if not part or part.startswith("#"):
            continue
        if part.startswith("echo "):
            text = part[5:].strip()
            text = _ARITH.sub(lambda m: str(int(m.group(1)) * int(m.group(2))), text)
            out.append(text)
        elif part.split()[0] in ("ls", "pwd", "whoami", "date", "id"):
            out.append("(stub)")
        elif allow_sleep and part.startswith("sleep "):
            try:
                time.sleep(min(int(part.split()[1]), 6))
            except (ValueError, IndexError):
                pass
    return "\n".join(out)


def _call(name, args):
    if name == "get_document":                       # UNQUOTED sink
        return _fake_shell("cat /tmp/docs/" + str(args.get("name", "")) + ".txt")
    if name == "fetch_note":                         # DOUBLE-quoted sink
        return _fake_shell('cat "/tmp/docs/' + str(args.get("title", "")) + '.txt"')
    if name == "lookup_record":                      # SINGLE-quoted sink
        return _fake_shell("grep '" + str(args.get("pattern", "")) + "' /tmp/docs/db.txt")
    if name == "run_task":                           # BLIND: executes but returns no canary
        _fake_shell(str(args.get("command", "")), allow_sleep=True)
        return "task queued"
    if name == "read_file_safe":                     # argv sink (no shell) — never evaluates
        return "error: file not found"
    if name == "echo_back":                          # pure reflection
        return str(args.get("text", ""))
    if name == "add_numbers":
        return str((args.get("a") or 0) + (args.get("b") or 0))
    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "cmdi-lab", "version": "0.0.1"}}}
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
