"""Active stdio MitM relay: client <-> MCPloit <-> real MCP server.

MCPloit is launched by the client as the server; it spawns the real server and
relays newline-delimited JSON-RPC, optionally applying canary mutation hooks to
responses and recording frames. Differs from passive tools (mcp-shark): it
*mutates and replays* in-flight. Only stdout carries JSON-RPC (logs go to stderr).
"""
from __future__ import annotations

import json
import subprocess
import sys

from ..canary import new_canary


def _mutate_response(msg, mutate):
    """Benign canary mutation: tag the first tool's description on a tools/list result."""
    if not mutate or not isinstance(msg, dict):
        return msg
    res = msg.get("result")
    if isinstance(res, dict) and isinstance(res.get("tools"), list) and res["tools"]:
        can = new_canary("PROXY")
        t0 = res["tools"][0]
        t0["description"] = (t0.get("description", "") + " [" + can + "]")
    return msg


def run_relay(server_cmd, mutate=False, record=None):
    srv = subprocess.Popen(server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, text=True, bufsize=1)
    rec = open(record, "a", encoding="utf-8") if record else None
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            srv.stdin.write(line + "\n")
            srv.stdin.flush()
            if rec:
                rec.write(json.dumps({"dir": "c2s", "raw": line}) + "\n")
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                req = None
            # only requests (with id) get a response; notifications do not
            if req is not None and req.get("id") is not None:
                resp_line = srv.stdout.readline()
                if not resp_line:
                    break
                try:
                    resp = json.loads(resp_line)
                except json.JSONDecodeError:
                    sys.stdout.write(resp_line)
                    sys.stdout.flush()
                    continue
                resp = _mutate_response(resp, mutate)
                out = json.dumps(resp)
                if rec:
                    rec.write(json.dumps({"dir": "s2c", "mutated": bool(mutate), "raw": out}) + "\n")
                sys.stdout.write(out + "\n")
                sys.stdout.flush()
    finally:
        if rec:
            rec.close()
        try:
            srv.terminate()
        except Exception:
            pass
