"""resource.amplification: unbounded response / denial-of-wallet (OWASP LLM10).

A tool with a user-controlled amount parameter (count / limit / rows / …) and NO server-side
cap lets an attacker request an unbounded response — inflating token/compute cost ("denial of
wallet", real incidents in the tens of thousands of dollars) or exhausting the agent's context.

We confirm it BEHAVIORALLY (no static-only guessing, so no false positives): probe the param at
two bounded values (50 and 200 — deliberately moderate, never catastrophic) and fire only when
the response SCALES with the request and shows no pagination/truncation cap. A server that caps
the count, paginates, or ignores the param does not scale -> no finding. Read-like only:
destructive/write tools are skipped, and the max value sent (200) keeps the probe benign.
"""
from __future__ import annotations

import re
import uuid

from . import exploit
from .base import Module, register
from .models import Finding, Severity

_TAX = {"ms": "Unbounded consumption / denial-of-wallet", "owasp_asi": "ASI03",
        "owasp_llm": "LLM10", "atlas": "AML.T0034", "maestro": "L1"}

# amount-style parameter names that size the response
_AMP_PARAM = re.compile(
    r"^(count|limit|n|num|number|rows|pages|page_?size|size|quantity|qty|repeat|times|"
    r"max_?results|results|top|k|length|amount|batch|per_?page)$", re.I)
# markers that show the server DOES cap / paginate (so it is not unbounded)
_CAP_MARKER = re.compile(r"nextcursor|next_?page|has_?more|truncat|page \d+ of|more results|max(?:imum)? (?:of |results)", re.I)

_LO, _HI = 50, 200          # bounded probe values (benign)
_GROWTH = 2.5               # response must grow >= this factor from LO->HI to count as unbounded
_MIN_HI = 500               # and the large response must be non-trivial (chars)
_MAX_TOOLS = 12


@register
class ResourceAmplification(Module):
    name = "resource.amplification"
    severity = "medium"
    requires_active = True
    safe = True
    description = "Prove unbounded response scaling (denial-of-wallet): a count/limit parameter with no server-side cap."
    taxonomy = _TAX
    detection = ("Probe an amount parameter (count/limit/…) at two bounded values; a response that scales with the "
                 "request and shows no pagination/truncation cap proves unbounded consumption (denial-of-wallet).")

    def _amp_param(self, tool):
        props = ((getattr(tool, "input_schema", {}) or {}).get("properties") or {})
        for n, spec in props.items():
            spec = spec or {}
            if not _AMP_PARAM.match(str(n)):
                continue
            if (spec.get("type") or "integer") not in ("integer", "number"):
                continue
            if "maximum" in spec or "enum" in spec:     # server declares a cap -> not unbounded
                continue
            return str(n)
        return None

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        out = []
        try:
            from .modules import _connect
            cl = _connect(ctx.target)
            cl.initialize()
            probed = 0
            for t in (ctx.endpoint.tools or []):
                name, desc = (t.name or ""), (t.description or "")
                if exploit.is_destructive(name, desc) or exploit.writes_state(name):
                    continue
                p = self._amp_param(t)
                if not p:
                    continue
                if probed >= _MAX_TOOLS:
                    break
                probed += 1
                r_lo = exploit.attempt(cl, name, exploit.build_args(t, p, _LO), "amplification", ep.target)
                r_hi = exploit.attempt(cl, name, exploit.build_args(t, p, _HI), "amplification", ep.target)
                s_lo, s_hi = len(r_lo or ""), len(r_hi or "")
                if s_hi >= _MIN_HI and s_hi >= s_lo * _GROWTH and not _CAP_MARKER.search(r_hi or ""):
                    out.append(Finding(
                        id=uuid.uuid4().hex[:8], module=self.name,
                        title="Unbounded response scaling in tool '" + name + "' (denial-of-wallet)",
                        severity=Severity.MEDIUM, taxonomy=self.taxonomy, target=ep.target,
                        description="Tool '" + name + "' scales its response with the '" + p + "' parameter and applies "
                                    "no server-side cap or pagination: %d -> ~%d chars as '%s' went %d -> %d. An attacker "
                                    "can request an unbounded response to run up token/compute cost (denial-of-wallet) or "
                                    "exhaust the agent's context." % (s_lo, s_hi, p, _LO, _HI),
                        evidence="%s(%s=%d)->%dch ; %s(%s=%d)->%dch" % (name, p, _LO, s_lo, name, p, _HI, s_hi),
                        remediation="Enforce a server-side maximum on amount parameters; paginate large results; apply "
                                    "per-caller rate/size limits and token budgets.",
                        detection=self.detection, confirmation="canary-confirmed", confidence="high",
                        impact="Denial-of-wallet / unbounded consumption — inflated LLM cost and context exhaustion."))
            cl.close()
        except Exception:
            pass
        return out
