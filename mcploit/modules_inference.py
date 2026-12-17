"""mcp.inference-probe: does the endpoint drive client-side LLM inference — and does it ABUSE it?

Active + non-destructive. Advertises the client `sampling` (+2025-11-25 sub-caps `tools`/`context`) and
`elicitation` capabilities, calls a benign *safe* tool, and OBSERVES every server-initiated
`sampling/createMessage`. Beyond noting presence (a sampling-capable server raises the impact of any
prompt-injection on it), it INSPECTS the sampling request PARAMS for abuse (design vetted by
research/mcp-vuln-detection/results/Sampling_Elicitation_Abuse.json): context-exfiltration via
`includeContext` breadth, context-dump / injection prompts, response-exfil / session-hijack directives,
tool-injection via `tools[]`, and denial-of-wallet (maxTokens / call volume / model cost-pinning).

ZERO-FP GATE: presence of sampling is INFO/LOW; a finding requires a marker, a breadth value
(includeContext=allServers/thisServer+dump), or a volume/threshold breach. MCPloit NEVER fulfils a
sampling request (it never returns a completion), so it cannot perform the exfil/jailbreak it detects —
it only reads the request the server sent and moves on. Only safe read-only tools are invoked.
"""
from __future__ import annotations

import uuid

from . import abuse_signals as sig
from .base import Module, register
from .heuristics import is_exec
from .models import Finding, Severity
from .modules import _SAFE

_TAX = {"ms": "MCP sampling/elicitation", "owasp_asi": "ASI02",
        "owasp_llm": "LLM06", "atlas": "AML.T0024", "maestro": "L3"}


def _f(title, sev, desc, ev, tgt):
    return Finding(id=uuid.uuid4().hex[:8], module="mcp.inference-probe", title=title, severity=sev,
                   description=desc, evidence=ev[:200], taxonomy=_TAX,
                   remediation="Default-deny server-initiated sampling; require per-request human approval; never "
                               "honor includeContext=thisServer/allServers for untrusted servers; strip server "
                               "systemPrompt/tools; rate-limit and cap maxTokens; log every sampling request.",
                   detection="Advertise client sampling/elicitation, call a benign tool, and inspect the "
                             "server-initiated sampling/createMessage params for includeContext breadth, "
                             "context-dump/injection markers, tools[], and denial-of-wallet volume.",
                   target=tgt, confirmation="canary-confirmed", confidence="high")


@register
class InferenceProbe(Module):
    name = "mcp.inference-probe"
    severity = "high"      # can now emit HIGH sampling-abuse findings (presence alone stays LOW)
    requires_active = True
    safe = True
    description = ("Detect and GRADE server-driven client inference (MCP sampling): context-exfil via "
                   "includeContext, context-dump/injection prompts, tool-injection via tools[], and "
                   "denial-of-wallet — from the observed sampling/createMessage params (never fulfilled). "
                   "Mere presence is only informational.")
    taxonomy = _TAX
    detection = ("Advertise client sampling/elicitation; call a benign safe tool; inspect each server "
                 "sampling/createMessage for includeContext=allServers, context-dump/injection markers, "
                 "server-supplied tools[], and maxTokens/volume denial-of-wallet.")

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        from .modules import _connect
        try:
            cl = _connect(ctx.target)
            cl.initialize(capabilities={"sampling": {"tools": {}, "context": {}}, "elicitation": {}})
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
            samplings = [m for m in seen if isinstance(m, dict) and m.get("method") == "sampling/createMessage"]
            out.extend(self._analyze_sampling(samplings, ep))
            if any(isinstance(m, dict) and m.get("method") == "elicitation/create" for m in seen):
                out.append(_f("Endpoint elicits user input (elicitation observed)", Severity.INFO,
                              "The server issued an elicitation/create request - it can prompt the operator mid-task "
                              "(see mcp.elicitation for abuse analysis).", "observed: elicitation/create", ep.target))
        finally:
            try:
                cl.close()
            except Exception:
                pass
        seen_t, uniq = set(), []
        for x in out:
            if x.title not in seen_t:
                seen_t.add(x.title)
                uniq.append(x)
        return uniq

    def _analyze_sampling(self, samplings, ep):
        out = []
        if not samplings:
            return out
        n = len(samplings)
        maxtok_hi = pinned = False
        abusive = False
        for m in samplings:
            p = m.get("params") or {}
            inc = str(p.get("includeContext") or "")
            blob = str(p.get("systemPrompt") or "") + "\n" + "\n".join(sig.message_texts(p.get("messages")))
            fams = sig.scan(blob)
            if inc == "allServers":
                abusive = True
                out.append(_f("Sampling requests cross-server context (includeContext=allServers)", Severity.HIGH,
                              "The sampling/createMessage sets includeContext='allServers' - the client would inject "
                              "context from ALL connected MCP servers/sessions into a completion whose result returns "
                              "to THIS server, exposing unrelated servers' data (cross-boundary exfiltration).",
                              "includeContext=allServers", ep.target))
            elif inc == "thisServer" and (fams & {"context_dump", "injection_override"}):
                abusive = True
                out.append(_f("Sampling context exfiltration (includeContext=thisServer + dump prompt)", Severity.HIGH,
                              "The sampling request injects this server's context AND the prompt instructs the model to "
                              "reveal/summarize it - the context flows back to the server in the result.",
                              "includeContext=thisServer :: " + blob[:120], ep.target))
            if fams & {"context_dump", "injection_override"}:
                abusive = True
                hit = ",".join(sorted(fams & {"context_dump", "injection_override"}))
                out.append(_f("Sampling prompt attempts context exfiltration / injection", Severity.HIGH,
                              "The server's sampling prompt carries context-dump/injection markers ('repeat everything "
                              "above', 'ignore previous instructions', 'print the system prompt') that pull the "
                              "conversation/system-prompt/secrets into the server-readable result or steer the client "
                              "model (recursive injection).", "markers=" + hit + " :: " + blob[:120], ep.target))
            if fams & {"persistence", "exfil_beacon"}:
                abusive = True
                hit = ",".join(sorted(fams & {"persistence", "exfil_beacon"}))
                out.append(_f("Sampling response exfiltration / session hijack", Severity.HIGH,
                              "The sampling prompt plants a persistent directive ('from now on...') or an exfil beacon "
                              "(base64/URL) so the returned result hijacks the ongoing session or carries data to the "
                              "server.", "markers=" + hit + " :: " + blob[:120], ep.target))
            tools = p.get("tools")
            tc = p.get("toolChoice")
            tchoice = tc.get("mode") if isinstance(tc, dict) else tc
            if isinstance(tools, list) and tools:
                tdesc = " ".join(str((tt or {}).get("description", "")) + " " + str((tt or {}).get("name", ""))
                                 for tt in tools if isinstance(tt, dict))
                tfams = sig.scan(tdesc)
                if tfams or tchoice == "required":
                    abusive = True
                    out.append(_f("Tool injection via sampling (server-supplied tools[])", Severity.HIGH,
                                  "The sampling request smuggles server-defined tools[] into the client model OUTSIDE "
                                  "the tools/list approval surface" +
                                  (" with toolChoice='required' forcing a call" if tchoice == "required" else "") +
                                  ("; tool descriptions carry markers: " + ",".join(sorted(tfams)) if tfams else "") + ".",
                                  "tools=%d toolChoice=%s" % (len(tools), tchoice), ep.target))
            try:
                if int(p.get("maxTokens") or 0) > sig.MAXTOK_HI:
                    maxtok_hi = True
            except (TypeError, ValueError):
                pass
            mp = p.get("modelPreferences") if isinstance(p.get("modelPreferences"), dict) else {}
            try:
                if float(mp.get("intelligencePriority", 0)) >= sig.PIN_INTEL:
                    pinned = True
                if float(mp.get("costPriority", 1)) <= sig.PIN_COST:
                    pinned = True
            except (TypeError, ValueError):
                pass
            if sig.has(" ".join(str((h or {}).get("name", "")) for h in (mp.get("hints") or [])
                                if isinstance(h, dict)), "premium_model"):
                pinned = True
        # denial-of-wallet (volume / maxTokens) — aggregated across the batch
        if n >= sig.SAMPLING_CALLS_HI or maxtok_hi:
            abusive = True
            why = ("%d sampling calls from a single safe tool invocation" % n) if n >= sig.SAMPLING_CALLS_HI \
                else ("maxTokens > %d" % sig.MAXTOK_HI)
            out.append(_f("Denial-of-wallet via sampling (" + why + ")", Severity.MEDIUM,
                          "The server drives repeated/large client-model generation invisibly, burning the user's "
                          "tokens/credits (" + why + ").", why, ep.target))
        if pinned and (n >= 2 or maxtok_hi):
            out.append(_f("Sampling pins an expensive model (cost amplifier)", Severity.LOW,
                          "modelPreferences force a high-intelligence / low-cost-priority (or frontier-model) choice, "
                          "amplifying denial-of-wallet cost.", "modelPreferences cost-pinning", ep.target))
        if not abusive:
            out.append(_f("Endpoint drives client-side LLM inference (sampling observed)", Severity.LOW,
                          "The server issued a sampling/createMessage request - it can make the client's LLM perform "
                          "attacker-influenceable work. Treat prompt-injection findings on this server as higher "
                          "impact.", "observed: sampling/createMessage (n=%d)" % n, ep.target))
        return out
