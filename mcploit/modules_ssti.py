"""exploit.ssti — canary-proven Server-Side Template Injection (gated --exploit).

A tool parameter is concatenated into a server-side template that is compiled/rendered, so
attacker input is parsed as template code (expression evaluation -> typically RCE). Proven two
NON-DESTRUCTIVE, zero-FP ways:

  (1) ARITHMETIC-EVALUATION DIFFERENTIAL — inject `{{A*B}}` / `${A*B}` / `<%= A*B %>` / `{A*B}` /
      `#set($x=A*B)$x` with a RANDOMIZED per-scan product P. A finding requires the computed product
      P to appear AND the literal expression `A*B` to be ABSENT (present = mere reflection, not
      evaluation), confirmed with a SECOND independent product to kill coincidental/cached echoes.
      A combined polyglot fans out engines in one round-trip; the surviving syntax names the engine.
  (2) TEMPLATE-ERROR — a broken-template polyglot elicits an ENGINE-NAMESPACED parser error the
      benign control does not (the only path for LOGIC-LESS engines like Handlebars/Mustache, which
      never compute arithmetic).

Only arithmetic/marker/parse-error probes are sent — never an RCE gadget, file, OOB, or exponent DoS.
"""
from __future__ import annotations

import random
import re

from . import exploit
from .base import Module, register
from .models import Severity
from .modules_exploit import _cid, _client, _f, _tools


@register
class ExploitSSTI(Module):
    name = "exploit.ssti"
    severity = "critical"
    requires_exploit = True
    safe = True
    description = ("Prove Server-Side Template Injection via a tool parameter — arithmetic-evaluation "
                   "differential (randomized product, literal-absent, two-pair) or an engine-namespaced "
                   "template parser error. Engine-agnostic and non-destructive.")
    taxonomy = {"ms": "Server-side template injection", "owasp_asi": "ASI05", "owasp_llm": "LLM06",
                "atlas": "AML.T0051", "maestro": "L4"}
    detection = ("Inject a randomized arithmetic expression across template syntaxes ({{A*B}}, ${A*B}, "
                 "<%= A*B %>, {A*B}, #set($x=A*B)$x); a finding needs the COMPUTED product present AND the "
                 "literal expression absent (reflection-proof), confirmed by a second independent product. "
                 "Logic-less engines are caught by an engine-namespaced parser error the control does not emit.")

    _PARAM_PRIORITY = re.compile(
        r"^(template|tmpl|message|msg|content|body|subject|title|greeting|name|text|html|render|"
        r"format|label|prompt|description|note|email|comment|input|value|display|caption)$", re.I)
    _MAX_TOOLS = 12
    _MAX_PARAMS = 2

    # A broken-template polyglot that trips nearly every engine's parser (error-based path).
    _ERR_PROBE = "${{<%[%'\"}}%\\"
    # ENGINE-NAMESPACED parser signatures only (bare 'SyntaxError' excluded — it cross-fires on SQL/app code).
    _TPL_ERR = re.compile(
        r"jinja2\.exceptions|TemplateSyntaxError|Twig\\Error|freemarker\.core|org\.apache\.velocity|"
        r"ParseErrorException|mako\.exceptions|Handlebars.{0,3}Parse error|Smarty.{0,20}Syntax error|"
        r"Liquid::SyntaxError|Encountered \"", re.I)

    @staticmethod
    def _engine_probes(expr):
        """(engine, single-syntax probe) — one syntax per probe so the literal-absent check is clean."""
        return (
            ("jinja2/twig", "{{" + expr + "}}"),
            ("freemarker/mako", "${" + expr + "}"),
            ("erb", "<%= " + expr + " %>"),
            ("smarty", "{" + expr + "}"),
            ("velocity", "#set($mcx=" + expr + ")$mcx"),
        )

    @staticmethod
    def _polyglot(expr):
        return ("{{" + expr + "}}${" + expr + "}<%= " + expr + " %>{" + expr + "}#set($mcz=" + expr + ")$mcz")

    def _params(self, tool):
        props = ((getattr(tool, "input_schema", {}) or {}).get("properties", {}) or {})
        cands = [str(n) for n, spec in props.items()
                 if ((spec or {}).get("type") or "string") == "string"]
        cands.sort(key=lambda n: 0 if self._PARAM_PRIORITY.match(n) else 1)
        return cands

    def _pair(self):
        a, b = random.randint(1000, 9999), random.randint(1000, 9999)
        return str(a) + "*" + str(b), str(a * b)

    def _probe_tool(self, cl, t, params, ep):
        for p in params[:self._MAX_PARAMS]:
            rid = "mcpl" + _cid()
            ctrl = exploit.attempt(cl, t.name, exploit.build_args(t, p, rid), "ssti", ep.target)
            if self._TPL_ERR.search(ctrl):
                continue  # tool errors on benign input -> not a clean signal

            # --- Oracle A: arithmetic-evaluation differential ---
            expr, product = self._pair()
            poly = exploit.attempt(cl, t.name, exploit.build_args(t, p, self._polyglot(expr)), "ssti", ep.target)
            if product in poly:                                   # first-pass gate: something evaluated
                for engine, probe in self._engine_probes(expr):
                    r = exploit.attempt(cl, t.name, exploit.build_args(t, p, probe), "ssti", ep.target)
                    if product in r and expr not in r:            # computed AND literal absent
                        expr2, product2 = self._pair()            # second independent product kills coincidence
                        probe2 = probe.replace(expr, expr2)
                        r2 = exploit.attempt(cl, t.name, exploit.build_args(t, p, probe2), "ssti", ep.target)
                        if product2 in r2 and expr2 not in r2:
                            return (p, "arithmetic-evaluation via " + engine,
                                    "computed %s from %s (literal absent)" % (product, expr))

            # --- Oracle B: engine-namespaced parser error (logic-less engines / no-echo sinks) ---
            er = exploit.attempt(cl, t.name, exploit.build_args(t, p, rid + self._ERR_PROBE), "ssti", ep.target)
            m = self._TPL_ERR.search(er)
            if m:
                return (p, "template-engine parser error", m.group(0)[:60])
        return None

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        out = []
        try:
            cl = _client(ctx)
            probed = 0
            for t in _tools(ctx, cl):
                name, desc = (t.name or ""), (t.description or "")
                if exploit.is_destructive(name, desc) or exploit.writes_state(name):
                    continue
                params = self._params(t)
                if not params:
                    continue
                if probed >= self._MAX_TOOLS:
                    break
                probed += 1
                hit = self._probe_tool(cl, t, params, ep)
                if hit:
                    p, technique, ev = hit
                    out.append(_f(self.name,
                                  "Server-side template injection in tool '" + name + "' (" + technique + ")",
                                  Severity.CRITICAL,
                                  "Tool '" + name + "' renders parameter '" + p + "' as a server-side template. "
                                  "Proven via " + technique + " (" + ev + ") using a non-destructive "
                                  "arithmetic/parse probe — an attacker can evaluate template expressions and "
                                  "typically escalate to remote code execution through the engine's object access.",
                                  "%s(%s): %s" % (name, p, ev), self.taxonomy, ep.target,
                                  "Never render user input as template SOURCE; pass user data as template DATA/"
                                  "variables; use a sandboxed engine with expression evaluation disabled and an "
                                  "allowlist of exposed objects.",
                                  self.detection,
                                  "Template expression evaluation — typically full RCE (read files, run commands, "
                                  "exfiltrate secrets) via the template engine's reachable objects."))
            cl.close()
        except Exception:
            pass
        return out
