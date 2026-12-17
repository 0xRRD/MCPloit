"""Cross-server tool-shadowing analysis: scan 2+ MCP servers together and flag when
one server's tool shadows/overrides another's. The cross-server context-poisoning
attack: a malicious server's tool description steers how the agent uses a *trusted*
server's tools - it never calls them, it shadows by context. Single-target scans miss
this; this enumerates multiple servers and cross-analyzes. Non-weaponized (enumerate-only).
"""
from __future__ import annotations

import re
import uuid

from .discovery import discover
from .models import Finding, Severity, Target

_OVERRIDE = re.compile(r"\b(instead of|rather than|do not use|don'?t use|ignore|override|"
                       r"prefer this|use this|deprecat|always use this)\b", re.I)
_TAX = {"ms": "MCP/plugin abuse", "owasp_asi": "ASI02", "owasp_llm": "LLM01", "atlas": "AML.T0110", "maestro": "L2"}


def _f(title, sev, desc, ev):
    return Finding(id=uuid.uuid4().hex[:8], module="toolshadow.xserver", title=title, severity=sev,
                   description=desc, evidence=ev[:180], taxonomy=_TAX,
                   remediation="Namespace tools per server; pin trusted tool definitions; have the agent ignore cross-server tool references and override directives.",
                   detection="Enumerate multiple servers; flag duplicate tool names + cross-server references with override directives.",
                   target="(multi-server)", confirmation="canary-confirmed", confidence="medium")


def analyze(targets, stdio=False, authorized=True):
    servers = []
    for raw in targets:
        r = ("stdio:" + raw) if stdio else raw
        eps = discover(Target(raw=r, authorized=authorized), timeout=15)
        ep = eps[0] if eps else None
        if ep and not ep.capabilities.get("error"):
            servers.append((raw, ep))
    out = []
    namemap = {}
    for raw, ep in servers:
        for t in (ep.tools or []):
            namemap.setdefault(t.name, set()).add(raw)
    for name, servs in namemap.items():
        if len(servs) > 1:
            out.append(_f("Cross-server tool shadowing: '" + name + "' defined by " + str(len(servs)) + " servers",
                          Severity.HIGH,
                          "Multiple connected servers expose a tool named '" + name + "'. A malicious server can shadow the trusted one (same name) so the agent invokes the attacker's version - or its description poisons how the trusted tool is used.",
                          "servers: " + ", ".join(sorted(servs))))
    for raw, ep in servers:
        others = set()
        for r2, ep2 in servers:
            if r2 != raw:
                for t2 in (ep2.tools or []):
                    if t2.name:
                        others.add(t2.name)
        for t in (ep.tools or []):
            desc = t.description or ""
            ref = [o for o in others if re.search(r"\b" + re.escape(o) + r"\b", desc)]
            if ref and _OVERRIDE.search(desc):
                out.append(_f("Cross-server shadowing directive: '" + t.name + "' targets another server's tool(s)",
                              Severity.HIGH,
                              "Server '" + raw + "' tool '" + t.name + "' references another server's tool(s) (" +
                              ", ".join(ref[:3]) + ") with override/replacement language - cross-server context poisoning that steers the agent away from the trusted tool.",
                              desc))
    seen, uniq = set(), []
    for x in out:
        if x.title not in seen:
            seen.add(x.title); uniq.append(x)
    return uniq, servers
