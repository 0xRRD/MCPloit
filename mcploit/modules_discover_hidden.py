"""discover.hidden: non-obvious MCP surface discovery.

Active, non-destructive. Enumerates parameterized resource *templates* (missed by
resources/list) and flags capability-vs-actual mismatches (the server answers
resources/prompts it never declared). Honest scope: MCP has no native roles (auth =
OAuth scopes), and truly hidden (listed=false) resources can't be enumerated without
URI guessing - deliberately out of scope (too noisy).
"""
from __future__ import annotations

import uuid

from .base import Module, register
from .models import Finding, Severity

_TAX = {"ms": "Capability/architecture disclosure", "owasp_asi": "ASI03",
        "owasp_llm": "", "atlas": "AML.T0086", "maestro": "L6"}


def _f(title, sev, desc, ev, tgt):
    return Finding(id=uuid.uuid4().hex[:8], module="discover.hidden", title=title, severity=sev,
                   description=desc, evidence=ev[:160], taxonomy=_TAX,
                   remediation="Declare exactly the capabilities you back; treat every enumerable surface as reachable and authorize it.",
                   detection="Enumerate resource templates + diff declared capabilities vs actual responses.",
                   target=tgt, confirmation="canary-confirmed", confidence="medium")


@register
class HiddenDiscovery(Module):
    name = "discover.hidden"
    severity = "low"
    requires_active = True
    safe = True
    description = "Discover non-obvious MCP surface: templated resources + capability/actual mismatches."
    taxonomy = _TAX
    detection = "Enumerate resources/templates/list + diff declared capabilities vs actual responses."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        from .modules import _connect
        out = []
        try:
            cl = _connect(ctx.target); cl.initialize()
        except Exception:
            return []
        caps = cl.capabilities or {}
        try:
            try:
                tmpl = cl._request("resources/templates/list", {}).get("resourceTemplates", []) or []
            except Exception:
                tmpl = []
            uris = [str(t.get("uriTemplate")) for t in tmpl if isinstance(t, dict) and t.get("uriTemplate")]
            if uris:
                out.append(_f("Templated resources exposed (missed by resources/list): " + ", ".join(uris[:4]),
                              Severity.LOW,
                              "The server exposes parameterized resource templates that standard resources/list enumeration misses - additional readable surface to authorize and review.",
                              ", ".join(uris[:8]), ep.target))
            for cap, meth, fld in (("resources", "resources/list", "resources"), ("prompts", "prompts/list", "prompts")):
                if cap in caps:
                    continue
                try:
                    data = cl._request(meth, {}).get(fld, []) or []
                except Exception:
                    data = []
                if data:
                    out.append(_f("Undeclared capability responds: '" + cap + "' (" + str(len(data)) + " items)",
                                  Severity.LOW,
                                  "The server answers " + meth + " with data but did not declare the '" + cap +
                                  "' capability at initialize - inconsistent/under-declared surface that is still reachable.",
                                  "declared=" + str(list(caps)), ep.target))
        finally:
            try:
                cl.close()
            except Exception:
                pass
        return out
