"""tool.squat: multi-agent tool squatting. Flags target tools whose names collide
with (or are confusable with) trusted tools owned by a different server, per a
trusted-tool registry supplied via --tool-registry. Canary-free static check."""
from __future__ import annotations

import json
import os
import uuid

from . import config_scan
from .base import Module, register
from .models import Finding, Severity


@register
class ToolSquat(Module):
    name = "tool.squat"
    severity = "high"
    safe = True
    description = "Detect tool squatting: target tool names colliding/confusable with trusted tools owned by another server."
    taxonomy = {"ms": "MCP/plugin abuse", "owasp_asi": "ASI04"}
    detection = "Compare enumerated tool names against a trusted-tool registry; flag cross-owner collisions/confusables."

    def run(self, ctx):
        ep = ctx.endpoint
        reg_path = (ctx.options or {}).get("tool_registry")
        if not ep or not reg_path or not os.path.exists(reg_path):
            return []
        try:
            with open(reg_path, encoding="utf-8") as f:
                reg = json.load(f).get("tools", [])
        except Exception:
            return []
        owner = (ep.server_info or {}).get("name", "unknown")
        out, seen = [], set()
        for t in ep.tools:
            for r in reg:
                rn, ro = r.get("name", ""), r.get("owner", "")
                if not rn:
                    continue
                if t.name == rn and ro != owner and rn not in seen:
                    seen.add(rn)
                    out.append(Finding(id=uuid.uuid4().hex[:8], module=self.name,
                                       title="Tool squatting: '" + t.name + "' collides with trusted tool owned by '" + ro + "'",
                                       severity=Severity.HIGH,
                                       description="This server exposes a tool name owned by a different (trusted) server; an agent may invoke the squatter.",
                                       evidence="server='" + owner + "' squats '" + rn + "' (trusted owner '" + ro + "')",
                                       taxonomy=self.taxonomy,
                                       remediation="Namespace tools per server; pin trusted tool->server bindings.",
                                       detection=self.detection, target=ep.target))
                elif t.name != rn and 1 <= config_scan._lev(t.name.lower(), rn.lower()) <= 2 and ("c:" + t.name + rn) not in seen:
                    seen.add("c:" + t.name + rn)
                    out.append(Finding(id=uuid.uuid4().hex[:8], module=self.name,
                                       title="Confusable tool name: '" + t.name + "' ~ trusted '" + rn + "' (" + ro + ")",
                                       severity=Severity.MEDIUM,
                                       description="Tool name is within edit-distance 1-2 of a trusted tool (typosquat).",
                                       evidence=t.name + " ~ " + rn, taxonomy=self.taxonomy,
                                       remediation="Verify tool provenance; pin names.",
                                       detection=self.detection, target=ep.target))
        return out
