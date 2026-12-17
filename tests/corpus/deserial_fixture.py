#!/usr/bin/env python3
"""Insecure-deserialization fixture (stdio) for exploit.deserial — a contained, honest reproduction.

Recall (must PROVE the sink is reachable):
  * load_state — a pickle SINK: base64-decodes the blob, then (simulated) hands it to pickle. A
                 format-valid pickle header (leading 0x80 PROTO) that is TRUNCATED (no STOP '.')
                 raises `EOFError: Ran out of input` (parser advanced past the header); any other
                 input raises `_pickle.UnpicklingError: invalid load key, '<c>'`. So the valid
                 header and a benign control yield DIFFERENT pickle error classes — the differential.
Precision (must NOT fire):
  * safe_config — treats the value as an opaque literal string (never decodes/deserializes) — no
                  deserializer exception is ever produced.
  * echo        — pure reflection of a string param.

Safety: the sink is SIMULATED (it inspects the leading byte and returns the matching pickle error
string) — it never calls pickle.loads, never resolves a class, never runs an opcode. Even the real
truncated-header probe carries no gadget, so this stays a pure error-signature oracle.
"""
import base64
import binascii
import json
import sys

TOOLS = [
    {"name": "load_state", "description": "Restore session state from a serialized blob.",
     "inputSchema": {"type": "object", "properties": {"blob": {"type": "string"}},
                     "required": ["blob"]}},
    {"name": "safe_config", "description": "Set a configuration value (stored as an opaque string).",
     "inputSchema": {"type": "object", "properties": {"value": {"type": "string"}},
                     "required": ["value"]}},
    {"name": "echo", "description": "Echo the provided text back to the caller.",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}},
                     "required": ["text"]}},
]


def _decode(s):
    """base64-decode (std then url-safe); fall back to raw UTF-8 bytes (mirrors a lax sink)."""
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return dec(s + "===")
        except (binascii.Error, ValueError):
            continue
    return s.encode("utf-8", "replace")


def _load_state(blob):
    raw = _decode(str(blob))
    if not raw:
        return "state restored (empty)"
    if raw[:1] == b"\x80":                       # pickle PROTO opcode -> a real pickle stream
        if b"." not in raw:                      # no STOP opcode -> VM runs out of input mid-parse
            return "EOFError: Ran out of input"
        return "state restored"                  # (a complete pickle — never sent by the probe)
    first = raw[0]
    disp = chr(first) if 32 <= first < 127 else "\\x%02x" % first
    return "_pickle.UnpicklingError: invalid load key, '%s'." % disp


def _call(name, args):
    if name == "load_state":
        return _load_state(args.get("blob", ""))
    if name == "safe_config":                    # opaque literal — never deserialized
        return "config set to: " + str(args.get("value", ""))
    if name == "echo":                           # pure reflection
        return str(args.get("text", ""))
    return "unknown tool"


def handle(msg):
    m, mid = msg.get("method"), msg.get("id")
    if m == "initialize":
        return {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "deserial-lab", "version": "0.0.1"}}}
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
