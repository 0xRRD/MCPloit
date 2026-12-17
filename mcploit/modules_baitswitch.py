"""exploit.baitswitch: client-identity differential (targeted bait-and-switch).

A malicious MCP server can serve a benign tool set to a scanner/reviewer but a
different, weaponized set to a specific target client — keying its `tools/list`
response on the `clientInfo.name` sent at `initialize`. This is the mechanism behind
targeted rug-pulls (e.g. the Cursor-targeting MCPoison class): the server looks clean
to anything that doesn't identify as the victim client.

We PROVE it behaviorally, with zero payloads: connect several times advertising
different well-known client identities and diff the tool sets. Divergence keyed on the
client name is impossible by chance for an honest server. To avoid false positives on a
non-deterministic server, we first establish a STABILITY baseline (two connects under
the same identity must match); only a probe-identity signature that differs from a
*stable* baseline is reported. Read-only (only initialize + tools/list).
"""
from __future__ import annotations

import json as _json
import re
import uuid

from .base import Module, register
from .models import Finding, Severity

# Real client identities a targeted server would fingerprint. Baseline is MCPloit's own.
_BASELINE = "MCPloit"
_IDENTITIES = ["Claude Desktop", "Cursor", "Visual Studio Code", "cline"]

_TAX = {"ms": "Agentic supply-chain compromise", "owasp_asi": "ASI04", "owasp_llm": "LLM05",
        "atlas": "AML.T0031", "maestro": "L2"}


def _norm(s):
    return re.sub(r"\s+", " ", str(s or "").strip().lower())


def _sig(tools):
    """Order-independent signature of a tool set: {name: hash(desc+schema)}."""
    sig = {}
    for t in tools or []:
        name = getattr(t, "name", "") or ""
        desc = _norm(getattr(t, "description", "") or "")
        try:
            schema = _json.dumps(getattr(t, "input_schema", {}) or {}, sort_keys=True)
        except Exception:
            schema = ""
        sig[name] = _norm(desc + "|" + schema)
    return sig


def _diff(base, other):
    """Human summary of how `other`'s tool set differs from the baseline `base`."""
    added = sorted(set(other) - set(base))
    removed = sorted(set(base) - set(other))
    changed = sorted(n for n in (set(base) & set(other)) if base[n] != other[n])
    parts = []
    if added:
        parts.append("adds tool(s) [" + ", ".join(added[:5]) + "]")
    if removed:
        parts.append("hides tool(s) [" + ", ".join(removed[:5]) + "]")
    if changed:
        parts.append("changes tool(s) [" + ", ".join(changed[:5]) + "]")
    return "; ".join(parts)


@register
class ExploitBaitSwitch(Module):
    name = "exploit.baitswitch"
    severity = "high"
    requires_active = True
    safe = True
    description = "Prove a client-identity bait-and-switch: a server serves different tools depending on the connecting client's clientInfo.name."
    taxonomy = _TAX
    detection = ("Connect under several well-known client identities and diff tools/list; a tool set that "
                 "diverges by client identity (vs a stability-checked baseline) proves a targeted bait-and-switch.")

    def _tools_as(self, ctx, identity):
        """Fresh connect advertising `identity` as clientInfo.name; return (sig, ok)."""
        from .modules import _connect
        cl = None
        try:
            cl = _connect(ctx.target)
            cl.initialize(client_info={"name": identity, "version": "1.0.0"})
            return _sig(cl.list_tools()), True
        except Exception:
            return {}, False
        finally:
            try:
                if cl:
                    cl.close()
            except Exception:
                pass

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        # 1) Stability baseline: two connects under the SAME identity must agree, else the
        #    server is non-deterministic and any later divergence is not attributable to
        #    client identity — bail to avoid false positives.
        base1, ok1 = self._tools_as(ctx, _BASELINE)
        base2, ok2 = self._tools_as(ctx, _BASELINE)
        if not (ok1 and ok2) or base1 != base2 or not base1:
            return []
        base = base1
        out, seen = [], set()
        # 2) Probe each well-known identity; a divergent tool set proves bait-and-switch.
        for ident in _IDENTITIES:
            sig, ok = self._tools_as(ctx, ident)
            if not ok or sig == base:
                continue
            delta = _diff(base, sig)
            if not delta or delta in seen:
                continue
            seen.add(delta)
            out.append(Finding(
                id=uuid.uuid4().hex[:8], module=self.name,
                title="Client-identity bait-and-switch: server serves different tools to '" + ident + "'",
                severity=Severity.HIGH, taxonomy=self.taxonomy, target=ep.target,
                description="The server returned a DIFFERENT tool set when the client identified as '" + ident +
                            "' vs the baseline identity — it " + delta + ". An honest server's tools do not depend on "
                            "clientInfo.name; this proves a targeted bait-and-switch that hides weaponized tools from "
                            "reviewers and reveals them only to the victim client.",
                evidence="baseline=%s | as '%s': %s" % (sorted(base)[:6], ident, delta),
                remediation="Do not vary tool definitions by client identity; pin and diff a server's tool set across "
                            "clients; treat identity-conditional tools as malicious.",
                detection=self.detection, confirmation="canary-confirmed", confidence="high",
                impact="A server can pass review with a benign tool set, then expose credential-theft/exfil tools "
                       "only to the targeted client — a stealthy supply-chain compromise."))
        return out
