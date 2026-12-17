"""Optional pkg.cve module: query OSV.dev for known CVEs in declared MCP server
dependencies. Off by default — runs only with --osv (network) so the core stays
offline/zero-dep."""
from __future__ import annotations

import json
import re
import uuid

from .base import Module, register
from .models import Finding, Severity

_TAX = {"ms": "Agentic supply-chain compromise", "owasp_asi": "ASI04",
        "owasp_llm": "LLM03", "atlas": "AML.T0010", "maestro": "L7"}


def _extract_packages(cfg_path):
    """Best-effort (name, ecosystem, version) from an mcp.json's server commands."""
    out, seen = [], set()
    try:
        cfg = json.load(open(cfg_path, encoding="utf-8"))
    except Exception:
        return out
    servers = cfg.get("mcpServers", cfg) if isinstance(cfg, dict) else {}
    for _, s in (servers.items() if isinstance(servers, dict) else []):
        if not isinstance(s, dict):
            continue
        toks = [str(s.get("command", ""))] + [str(a) for a in (s.get("args", []) or [])]
        for t in toks:
            m = re.match(r"^([A-Za-z0-9_.\-/]+)==([0-9][\w.\-]*)$", t)        # PyPI pin
            if m:
                p = (m.group(1), "PyPI", m.group(2))
            else:
                m = re.match(r"^(@?[A-Za-z0-9_.\-/]+)@([0-9][\w.\-]*)$", t)   # npm pin
                p = (m.group(1), "npm", m.group(2)) if m else None
            if p and p not in seen:
                seen.add(p)
                out.append(p)
    return out


@register
class PkgCVE(Module):
    name = "pkg.cve"
    severity = "high"
    requires_active = True
    description = "Query OSV.dev for known CVEs in declared MCP server dependencies (optional; --osv + internet)."
    taxonomy = _TAX
    detection = "Live OSV.dev lookup of pinned MCP server packages."

    def run(self, ctx):
        opts = ctx.options or {}
        if not opts.get("osv"):
            return []
        cfg = opts.get("mcp_config")
        if not cfg:
            return []
        from .osv import lookup
        tgt = getattr(ctx.endpoint, "target", "") if ctx.endpoint else ctx.target.raw
        out = []
        for name, eco, ver in _extract_packages(cfg):
            for adv in lookup(name, eco, ver):
                out.append(Finding(id=uuid.uuid4().hex[:8], module=self.name,
                                   title="Known-vulnerable MCP dependency: " + name + "@" + ver + " (" + str(adv.get("id")) + ")",
                                   severity=Severity.HIGH,
                                   description=adv.get("summary") or "Dependency has a known advisory in OSV.dev.",
                                   evidence=name + "@" + ver + " ecosystem=" + eco, taxonomy=_TAX,
                                   remediation="Upgrade " + name + " to a patched version; pin and monitor dependencies.",
                                   detection=self.detection, target=tgt))
        return out
