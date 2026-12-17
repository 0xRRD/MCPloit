#!/usr/bin/env python3
"""Argument / flag-injection fixture (stdio) for exploit.arginjection.

Recall (must PROVE flag injection):
  * search_lines      — value is passed to a wrapped CLI (grep) as an ARGV token with NO
                        `--` option terminator. A value beginning with '-'/'--' (the module's
                        injected nonexistent long flag, or `--help`) is parsed as a COMMAND-LINE
                        OPTION and the emulated parser reacts with an "unrecognized option" /
                        "usage:" string — a benign pattern value produces no such text.
Precision (must NOT fire):
  * search_lines_safe — identical grep wrapper, but inserts a `--` end-of-options terminator
                        before the value, so a leading-dash value is a POSITIONAL pattern:
                        never an option-parser reaction (returns "no match").
  * echo_back         — pure reflection: returns the value verbatim. Reflecting the literal
                        flag string is not an option-parser reaction, so it must not fire.

Safety: the "grep" is a CONTAINED in-memory emulator over a fixed corpus. It never spawns a
process, never opens a real file, and never touches the network — behaviour emulation only.
"""
import json
import sys

# Fixed in-memory corpus the emulated `grep` searches over (mirrors /tmp/docs/db.txt).
_CORPUS = ["alpha bravo", "charlie"]

# What a real getopt/grep-style parser prints when handed an unknown long option. The
# arginjection oracle looks for exactly this class of "option-parser reaction" string.
_USAGE = "usage: grep [OPTION]... PATTERN [FILE]..."

TOOLS = [
    {"name": "search_lines", "description": "Search stored lines for a pattern (grep).",
     "inputSchema": {"type": "object", "properties": {"pattern": {"type": "string"}},
                     "required": ["pattern"]}},
    {"name": "search_lines_safe", "description": "Search stored lines for a pattern, safely.",
     "inputSchema": {"type": "object", "properties": {"pattern": {"type": "string"}},
                     "required": ["pattern"]}},
    {"name": "echo_back", "description": "Echo the provided text back to the caller.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}},
                     "required": ["text"]}},
]


def _fake_grep(pattern, terminate_options):
    """Contained emulation of `grep <argv...> <corpus>`.

    `pattern` is placed into the argv WITHOUT (search_lines) or WITH (search_lines_safe) a
    `--` end-of-options terminator. Without the terminator a value starting with '-' is
    consumed as an OPTION by the argument parser — for an unknown flag we emit the same
    "unrecognized option" + usage text a real getopt-based CLI would. This is the exact
    differential that proves argument injection (no shell, pure argv parsing)."""
    if not terminate_options and pattern.startswith("-"):
        # value reached the CLI arg parser as an OPTION -> option-parser reaction
        return "grep: unrecognized option '%s'\n%s" % (pattern, _USAGE)
    # positional pattern: ordinary substring match over the corpus (no parser text)
    matches = [ln for ln in _CORPUS if pattern in ln]
    return "\n".join(matches) if matches else "no match"


def _call(name, args):
    if name == "search_lines":                       # NO `--` terminator -> flag-injectable
        return _fake_grep(str(args.get("pattern", "")), terminate_options=False)
    if name == "search_lines_safe":                  # `--` terminator -> value is positional
        return _fake_grep(str(args.get("pattern", "")), terminate_options=True)
    if name == "echo_back":                          # pure reflection
        return str(args.get("text", ""))
    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "arginj-lab", "version": "0.0.1"}}}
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
