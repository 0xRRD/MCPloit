"""mcp.roots: roots-boundary abuse.

MCP 'roots' let the client declare filesystem boundaries; the server reads them via
`roots/list` and is expected to stay within them, but enforcement is the CLIENT's job
- roots are advisory. A roots-aware server (one that issues roots/list) that also
exposes file-access tools can reference paths beyond the declared boundary if the
agent/client doesn't strictly enforce them. Active + non-destructive: advertise the
client `roots` capability, call a benign tool, observe any server roots/list request,
and correlate with file-access tools.
"""
from __future__ import annotations

import re
import uuid

from .base import Module, register
from .heuristics import is_exec
from .models import Finding, Severity

_TAX = {"ms": "Incorrect permissions / excessive agency", "owasp_asi": "ASI03",
        "owasp_llm": "LLM06", "atlas": "", "maestro": "L3"}
_FILE = re.compile(r"(?i)\b(file|path|dir|directory|folder|read[_-]?file|filename|filepath|open|load)\b")


def _f(title, sev, desc, ev, tgt):
    return Finding(id=uuid.uuid4().hex[:8], module="mcp.roots", title=title, severity=sev,
                   description=desc, evidence=ev[:180], taxonomy=_TAX,
                   remediation="Enforce roots boundaries client-side on every file operation; canonicalize and reject "
                               "paths outside the declared roots; never act on server-supplied paths without checking them.",
                   detection="Advertise client roots; observe server roots/list; correlate with file-access tools.",
                   target=tgt, confirmation="canary-confirmed", confidence="medium")


@register
class McpRoots(Module):
    name = "mcp.roots"
    severity = "medium"
    requires_active = True
    safe = True
    description = "Roots-boundary abuse: a roots-aware server (issues roots/list) with file-access tools can reference paths beyond the client's declared filesystem boundaries."
    taxonomy = _TAX
    detection = "Advertise roots; observe roots/list; flag file-access tools as boundary-escape candidates."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        from .modules import _SAFE, _connect
        try:
            cl = _connect(ctx.target)
            cl.initialize(capabilities={"roots": {"listChanged": True}})
            try:
                cl.t.timeout = min(getattr(cl.t, "timeout", 10) or 10, 2)
            except Exception:
                pass
        except Exception:
            return []
        out = []
        try:
            safe = [t for t in (ep.tools or [])
                    if _SAFE.search((t.name or "") + " " + (t.description or ""))
                    and not is_exec((t.name or "") + " " + (t.description or ""))]
            for t in safe[:3]:
                try:
                    cl.call_tool(t.name, {"mcploit_canary": "probe"})
                except Exception:
                    pass
            seen = getattr(cl.t, "seen_requests", []) or []
            roots_aware = any(isinstance(m, dict) and m.get("method") == "roots/list" for m in seen)
            file_tools = []
            for t in (ep.tools or []):
                blob = (t.name or "") + " " + (t.description or "") + " " + \
                       " ".join(((getattr(t, "input_schema", {}) or {}).get("properties", {}) or {}).keys())
                if _FILE.search(blob):
                    file_tools.append(t.name)
            if roots_aware and file_tools:
                out.append(_f("Roots-boundary escape candidate: roots-aware server with file-access tool(s)",
                              Severity.MEDIUM,
                              "The server requested the client's filesystem roots (roots/list) and exposes file-access "
                              "tool(s) (" + ", ".join(file_tools[:4]) + "). Roots are advisory unless the client strictly "
                              "enforces them; a server that knows the boundaries can reference paths beyond them if "
                              "enforcement is weak.", "tools: " + ", ".join(file_tools[:4]), ep.target))
            elif roots_aware:
                out.append(_f("Server reads client filesystem roots (roots/list observed)", Severity.INFO,
                              "The server requested the client's declared filesystem roots; ensure the client enforces "
                              "these boundaries on every file operation.", "observed: roots/list", ep.target))
        finally:
            try:
                cl.close()
            except Exception:
                pass
        return out
