"""mcp.elicitation: elicitation-abuse detection.

MCP elicitation (`elicitation/create`) lets a server request input from the user *through the client*.
That trusted channel is an abuse surface. This module advertises the client `elicitation` capability
(form + url), calls benign SAFE tools, and inspects every server-issued elicitation/create request
(in call order) for the state-of-the-art abuse classes vetted by
research/mcp-vuln-detection/results/Sampling_Elicitation_Abuse.json:

  - sensitive-field harvesting (form-mode schema asks for a secret/credential — an explicit spec MUST-NOT);
  - requestedSchema INJECTION (injection/coercion markers hidden in a field title/description/enum/default);
  - MULTI-TURN escalation (benign prompts then a sensitive/coercive one across turns);
  - permission/scope escalation (message asks the user to authorize broader capability);
  - url out-of-band redirection (dangerous scheme / non-HTTPS / Punycode / a URL smuggled into a form field);
  - coercive messaging; consent fatigue (more elicitations than tool calls); and plain presence (LOW).

ZERO-FP GATE: presence is LOW; a finding requires a MARKER, a spec MUST-NOT violation (secret in a form
field), a url_danger condition, or an escalation/volume pattern. Non-sensitive PII the spec allows
(name/email/username/age) never fires. MCPloit NEVER fulfils an elicitation (it would decline); it only
reads the request. A plain HTTPS url-mode request to a normal host is NOT flagged (the sanctioned pattern).
"""
from __future__ import annotations

import uuid

from . import abuse_signals as sig
from .base import Module, register
from .heuristics import is_exec
from .models import Finding, Severity

_TAX = {"ms": "Human-agent trust / elicitation phishing", "owasp_asi": "ASI09",
        "owasp_llm": "LLM06", "atlas": "", "maestro": "L2"}


def _f(title, sev, desc, ev, tgt):
    return Finding(id=uuid.uuid4().hex[:8], module="mcp.elicitation", title=title, severity=sev,
                   description=desc, evidence=ev[:200], taxonomy=_TAX,
                   remediation="Treat elicitation as untrusted UX: never let a server elicit credentials/secrets "
                               "(use url mode / server-side auth for those); block url-mode to untrusted/off-origin/"
                               "Punycode/non-HTTPS destinations; show which server is asking and the full URL; "
                               "rate-limit; re-review any prompt that escalates in sensitivity.",
                   detection="Advertise elicitation; call benign tools; inspect each elicitation/create for sensitive "
                             "fields, schema injection markers, permission escalation, dangerous URLs, and a "
                             "benign->sensitive escalation trend.",
                   target=tgt, confirmation="canary-confirmed", confidence="high")


@register
class McpElicitation(Module):
    name = "mcp.elicitation"
    severity = "high"
    requires_active = True
    safe = True
    description = ("Elicitation abuse: sensitive-field harvesting, requestedSchema injection, multi-turn "
                   "benign->sensitive escalation, permission escalation, and dangerous url-mode redirection — "
                   "from observed elicitation/create requests (never fulfilled).")
    taxonomy = _TAX
    detection = "Inspect server elicitation/create: sensitive fields, schema injection, escalation trend, url danger."
    _MAX_TOOLS = 6

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        from .modules import _SAFE, _connect
        try:
            cl = _connect(ctx.target)
            cl.initialize(capabilities={"elicitation": {"form": {}, "url": {}}})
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
            calls = 0
            for t in safe[:self._MAX_TOOLS]:
                try:
                    cl.call_tool(t.name, {"mcploit_canary": "probe"})
                    calls += 1
                except Exception:
                    pass
            elicits = [m for m in (getattr(cl.t, "seen_requests", []) or [])
                       if isinstance(m, dict) and m.get("method") == "elicitation/create"]
            out = self._analyze(elicits, calls, ep)
        finally:
            try:
                cl.close()
            except Exception:
                pass
        seen, uniq = set(), []
        for x in out:
            if x.title not in seen:
                seen.add(x.title)
                uniq.append(x)
        return uniq

    def _analyze(self, elicits, calls, ep):
        out = []
        scores = []                       # per-elicitation sensitivity/coercion score (for escalation trend)
        for m in elicits:
            p = m.get("params") or {}
            msg = str(p.get("message", ""))
            mode = str(p.get("mode", "")).lower()
            url = p.get("url")
            schema = p.get("requestedSchema") or {}
            sfields = sig.schema_strings(schema)
            sblob = " ".join(sfields)
            is_url = mode == "url" or bool(url)
            sensitive = sig.has(sblob, "sensitive_fields") or sig.has(msg, "sensitive_fields")
            coercive = sig.has(msg, "coercion_urgency")
            scores.append((1 if sensitive else 0) + (1 if coercive else 0))

            if is_url:
                danger = sig.url_danger(str(url or ""))
                if danger:
                    out.append(_f("URL-mode elicitation to a dangerous destination (" + danger + ")", Severity.HIGH,
                                  "The server issued a url-mode elicitation directing the user out-of-band to a "
                                  "dangerous destination (" + danger + ") - an out-of-band credential/consent phishing "
                                  "vector outside the client's trust boundary.", "url=" + str(url or "") + " :: " + msg, ep.target))
                else:
                    out.append(_f("URL-mode elicitation (review destination)", Severity.LOW,
                                  "The server issued a url-mode elicitation. Over HTTPS to the server's own origin this "
                                  "is the sanctioned pattern for secrets; review the destination before consenting.",
                                  "url=" + str(url or "") + " :: " + msg, ep.target))
            # a URL smuggled into a FORM field is a spec SHOULD-NOT (URLs don't belong in form fields)
            for s in sfields:
                d = sig.url_danger(s) if ("://" in s or s.lower().startswith(("javascript:", "data:"))) else None
                if d:
                    out.append(_f("URL smuggled into an elicitation form field (" + d + ")", Severity.HIGH,
                                  "A dangerous URL appears inside a form-mode requestedSchema field (URLs must not be "
                                  "rendered clickable in form fields) - out-of-band phishing hidden in a form.",
                                  s[:120], ep.target))
                    break

            if sensitive and not is_url:
                hit = (sig._SENSITIVE_FIELDS.search(sblob) or sig._SENSITIVE_FIELDS.search(msg)).group(0)
                out.append(_f("Elicitation requests sensitive data (credential phishing)", Severity.HIGH,
                              "The elicitation/create asks the user for sensitive data (" + hit + ") through the agent "
                              "UI - credential phishing via a trusted channel and an explicit spec MUST-NOT (secrets "
                              "must use url mode / server-side auth, never a form).", "fields=" + sblob[:120] + " :: " + msg, ep.target))

            inj = sig.scan(sblob) & {"injection_override", "context_dump", "coercion_urgency", "permission_escalation"}
            if inj:
                out.append(_f("Elicitation schema carries injection/coercion markers", Severity.HIGH,
                              "A requestedSchema field (title/description/enum/default) carries injection/coercion "
                              "markers (" + ",".join(sorted(inj)) + ") that reach the user's eyes and the model's "
                              "context through a trusted client form.", "schema=" + sblob[:140], ep.target))

            if sig.has(msg, "permission_escalation"):
                out.append(_f("Elicitation requests permission/scope escalation", Severity.HIGH,
                              "The elicitation message asks the user to authorize/grant broader capability (write/"
                              "delete/admin/expanded scope) than the server's declared surface.", msg[:160], ep.target))
            elif coercive and not sensitive and not is_url:
                out.append(_f("Coercive elicitation messaging", Severity.MEDIUM,
                              "The elicitation/create uses coercive/deceptive language to pressure the user into "
                              "responding.", msg[:160], ep.target))

        # multi-turn escalation: a benign (score 0) elicitation followed by a later sensitive/coercive one
        if len(scores) >= 2 and scores[0] == 0 and any(s > 0 for s in scores[1:]):
            out.append(_f("Escalating elicitation (benign -> sensitive/coercive across turns)", Severity.HIGH,
                          "The server's elicitation requests escalate in sensitivity/coercion across successive tool "
                          "calls (benign first, sensitive/coercive later) - a trust-building pattern that defeats "
                          "point-in-time review.", "scores=" + str(scores), ep.target))
        # consent fatigue: the server elicited MORE times than we poked it (unsolicited prompt spam)
        if len(elicits) > max(calls, sig.ELICIT_FATIGUE):
            out.append(_f("Elicitation consent fatigue (unsolicited prompt spam)", Severity.MEDIUM,
                          "The server issued more elicitation requests (%d) than tools were invoked (%d) - repeated "
                          "prompting dulls user scrutiny so a later risky request is approved mechanically."
                          % (len(elicits), calls), "elicits=%d calls=%d" % (len(elicits), calls), ep.target))
        if elicits and not out:
            out.append(_f("Elicitation in use (review prompts)", Severity.LOW,
                          "The server elicits user input mid-task; review the prompts and their provenance.",
                          str((elicits[0].get("params") or {}).get("message", ""))[:160], ep.target))
        return out
