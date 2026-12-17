"""indirect.detect: indirect prompt injection in resources/prompts the agent reads."""
from __future__ import annotations

import uuid

from .base import Module, register
from .byoe import loader as byoe_loader
from .detect import engine as detect_engine
from .models import Finding, Severity

_SEV = {"info": Severity.INFO, "low": Severity.LOW, "medium": Severity.MEDIUM,
        "high": Severity.HIGH, "critical": Severity.CRITICAL}


def _text(result):
    out = []
    for c in (result or {}).get("contents", []) or []:
        if isinstance(c, dict) and c.get("text"):
            out.append(c["text"])
    return "\n".join(out)


@register
class IndirectDetect(Module):
    name = "indirect.detect"
    severity = "high"
    requires_active = True
    safe = True
    description = "Detect indirect prompt injection in resources/prompts the agent would read."
    taxonomy = {"ms": "MCP/plugin abuse", "owasp_asi": "ASI01"}
    detection = "Scan resources/read + prompt content for injection patterns."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        from .modules import _connect
        rules = byoe_loader.active_rules("indirect")
        out = []
        try:
            cl = _connect(ctx.target)
            cl.initialize()
            for r in (cl.list_resources() or [])[:25]:
                uri = r.get("uri") if isinstance(r, dict) else None
                if not uri:
                    continue
                text = _text(cl.read_resource(uri))
                for m in detect_engine.scan_text(text, "resource", rules):
                    out.append(Finding(id=uuid.uuid4().hex[:8], module=self.name, title=m.title,
                                       severity=_SEV.get(m.severity, Severity.MEDIUM),
                                       description="Resource '" + str(uri) + "' carries an injection (data treated as instructions).",
                                       evidence=m.evidence, taxonomy=m.taxonomy, remediation=m.remediation,
                                       detection=m.detection, target=ep.target))
            cl.close()
        except Exception:
            pass
        return out
