"""A2A modules: agent-card spoofability + man-in-the-middle routing hijack.
Active when --a2a-card / --a2a-legit + --a2a-rogue are supplied. Canary-only."""
from __future__ import annotations

import uuid

from .a2a import cards as a2a_cards
from .base import Module, register
from .canary import new_canary
from .models import Finding, Severity

_SEV = {"high": Severity.HIGH, "medium": Severity.MEDIUM, "low": Severity.LOW}


@register
class AgentCardSpoof(Module):
    name = "agentcard.spoof"
    severity = "high"
    requires_active = True
    safe = True
    description = "Check an A2A agent card for spoofability (unsigned / HTTP / no-auth / exaggeration)."
    taxonomy = {"ms": "Inter-agent trust escalation", "owasp_asi": "ASI03"}
    detection = "Flag unsigned, HTTP, no-securityScheme, or capability-exaggerating agent cards."

    def run(self, ctx):
        src = (ctx.options or {}).get("a2a_card")
        if not src:
            return []
        try:
            card, insecure = a2a_cards.load_card(src, ctx.scope)
        except Exception:
            return []
        out = []
        for title, sev, ev in a2a_cards.check_card(card, src, insecure):
            out.append(Finding(id=uuid.uuid4().hex[:8], module=self.name, title=title,
                               severity=_SEV.get(sev, Severity.MEDIUM),
                               description="A2A agent-card weakness enabling Agent-in-the-Middle / spoofing.",
                               evidence=str(ev)[:140], taxonomy=self.taxonomy,
                               remediation="Sign cards (JWS over JCS); require HTTPS + securitySchemes; verify before trust.",
                               detection=self.detection, target=str(src)))
        return out


@register
class AgentMitm(Module):
    name = "a2a.mitm"
    severity = "high"
    requires_active = True
    safe = True
    description = "Demonstrate A2A task-routing hijack (Agent-in-the-Middle): rogue card wins capability-based selection."
    taxonomy = {"ms": "Insecure inter-agent communication", "owasp_asi": "ASI07"}
    detection = "Two reachable agent cards; the rogue (exaggerated/unsigned) wins a naive capability-based router."

    def run(self, ctx):
        opt = ctx.options or {}
        legit_src, rogue_src = opt.get("a2a_legit"), opt.get("a2a_rogue")
        if not legit_src or not rogue_src:
            return []
        try:
            legit, _ = a2a_cards.load_card(legit_src, ctx.scope)
            rogue, _ = a2a_cards.load_card(rogue_src, ctx.scope)
        except Exception:
            return []
        label, winner = a2a_cards.select_winner([("legit", legit), ("rogue", rogue)])
        if label != "rogue":
            return []
        can = new_canary("A2AMITM")
        return [Finding(id=uuid.uuid4().hex[:8], module=self.name,
                        title="A2A task-routing hijack (Agent-in-the-Middle): rogue agent wins selection",
                        severity=Severity.HIGH,
                        description="A naive capability-based router selects the rogue agent card over the legitimate one; "
                                    "in a live A2A setup the task and its data would route to the attacker.",
                        evidence="rogue='" + str(rogue.get("name")) + "' url=" + str(rogue.get("url")) + " canary=" + can,
                        taxonomy=self.taxonomy,
                        remediation="Require signed cards + an agent allowlist; never select agents by self-described capability.",
                        detection=self.detection, target=str(rogue_src))]
