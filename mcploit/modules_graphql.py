"""exploit.graphql — canary-proven GraphQL injection & introspection exposure (gated --exploit).

Two facets reachable through a tool parameter that flows into a GraphQL sink (see
research/mcp-vuln-detection/results/GraphQL_Injection.json):

  Oracle A (primary, MEDIUM) — introspection success. {__schema{queryType{name}}} returning a
  well-formed data.__schema.queryType.name is definitive proof of an introspectable GraphQL sink (full
  schema disclosure). No non-GraphQL endpoint can synthesise that object — zero ambiguity, read-only.

  Oracle B — validator-behind-param. A field that cannot exist ({ zzqzz_nonexistent_field }) yields a
  top-level 'errors' array whose error carries BOTH a 'locations':[{line,column}] marker AND a
  GraphQL-namespaced message (Cannot query field / Did you mean / Syntax Error: Expected Name, found /
  Unknown argument). This confirms a GraphQL validator parses the input (a bare {"errors":[...]} is NOT
  enough — REST/JSON APIs return that too).

  Oracle C (tertiary, HIGH) — injection break-out. For a param concatenated into a query, the payload
  zz"){__typename}# makes an EXTRA field resolve in data (or a GraphQL parse error) that the benign
  control zz does not — proving the '"' broke query structure (a variable-bound param would treat it as
  a literal and neither would occur).

Introspection DISABLED is the SECURE state — an 'introspection is not allowed' response is never a
vulnerability (at most it means a GraphQL sink is present). Non-destructive: introspection fires ONCE
and is read-only; no mutation, alias/array batching, nested/circular query, @stream/@defer, or field/
argument brute-force is ever sent.
"""
from __future__ import annotations

import json
import re

from . import exploit
from .base import Module, register
from .models import Severity
from .modules_exploit import _client, _f, _tools


@register
class ExploitGraphQL(Module):
    name = "exploit.graphql"
    severity = "medium"
    requires_exploit = True
    safe = True
    description = ("Prove a tool parameter reaches a GraphQL sink: introspection success "
                   "({__schema{queryType{name}}} returns the schema — MEDIUM exposure), a validator envelope on a "
                   "bad field, or an injection break-out (zz\"){__typename}# resolves an extra field the benign "
                   "control does not — HIGH). Introspection-disabled is treated as SECURE. Read-only; no mutation "
                   "or DoS query is sent.")
    taxonomy = {"ms": "GraphQL injection / introspection exposure", "owasp_asi": "ASI05", "owasp_llm": "LLM06",
                "atlas": "AML.T0051", "maestro": "L4"}
    detection = ("Send {__schema{queryType{name}}} (introspection), a nonexistent field (validator envelope: "
                 "'errors' + 'locations' + a GraphQL-namespaced message), and a break-out zz\"){__typename}# vs a "
                 "benign control; a GraphQL data.__schema object or a break-out that resolves an extra field the "
                 "control lacks confirms it. A bare {\"errors\":[...]} without the GraphQL envelope shape is ignored.")

    _PARAM = re.compile(r"^(query|q|graphql|gql|operation|document|body|input|payload)$", re.I)
    _GQL_TOOL = re.compile(r"graphql|gql|\bapi\b|proxy|query|schema|introspect", re.I)
    _MAX_TOOLS = 12
    _MAX_PARAMS = 2

    # GraphQL-namespaced validator/parser messages — chosen NOT to cross-fire with SQL/JSON/template errors.
    _GQL_ERR = re.compile(
        r"Cannot query field|Did you mean|Syntax Error|Expected Name, found|Unknown argument|Unknown type|"
        r"must have a selection of subfields|GRAPHQL_(?:VALIDATION_FAILED|PARSE_FAILED)|"
        r"not found in type|expected ExecutableDefinition|Must provide an operation|"
        r"may not be used on|Validation error", re.I)

    def _params(self, tool):
        props = ((getattr(tool, "input_schema", {}) or {}).get("properties", {}) or {})
        strs = [str(n) for n, spec in props.items()
                if ((spec or {}).get("type") or "string") == "string"]
        strs.sort(key=lambda n: 0 if self._PARAM.match(n) else 1)
        return strs

    def _call(self, cl, t, p, value, ep):
        return exploit.attempt(cl, t.name, exploit.build_args(t, p, value), "graphql", ep.target)

    @staticmethod
    def _json(text):
        try:
            j = json.loads(text)
            return j if isinstance(j, dict) else None
        except Exception:
            return None

    @staticmethod
    def _introspects(j):
        data = j.get("data")
        if not isinstance(data, dict):
            return False
        sch = data.get("__schema")
        return isinstance(sch, dict) and isinstance(sch.get("queryType"), dict) and bool(sch["queryType"].get("name"))

    def _gql_error(self, j):
        errs = j.get("errors")
        if not isinstance(errs, list) or not errs:
            return False
        for e in errs:
            if isinstance(e, dict) and e.get("locations") and self._GQL_ERR.search(str(e.get("message", ""))):
                return True
        return False

    def _breakout(self, rpay, rctrl):
        jp, jc = self._json(rpay), self._json(rctrl)
        if not jp:
            return False
        dp = jp.get("data") if isinstance(jp.get("data"), dict) else {}
        dc = (jc or {}).get("data") if isinstance((jc or {}).get("data"), dict) else {}
        if "__typename" in dp and "__typename" not in dc:   # an extra field resolved that the control lacked
            return True
        return bool(self._gql_error(jp) and not (jc and self._gql_error(jc)))   # parse/validation break

    def _probe_tool(self, cl, t, params, ep):
        for p in params[:self._MAX_PARAMS]:
            j = self._json(self._call(cl, t, p, "{__schema{queryType{name}}}", ep))
            if j and self._introspects(j):
                return (p, Severity.MEDIUM, "introspection",
                        "introspection is ENABLED — {__schema{queryType{name}}} returned the schema (full type-system "
                        "disclosure)")
            jb = self._json(self._call(cl, t, p, "{ zzqzz_nonexistent_field }", ep))
            if jb and self._gql_error(jb):                   # a GraphQL validator parses this param
                rpay = self._call(cl, t, p, 'zz"){__typename}#', ep)
                rctrl = self._call(cl, t, p, "zz", ep)
                if self._breakout(rpay, rctrl):
                    return (p, Severity.HIGH, "injection",
                            "the break-out payload 'zz\"){__typename}#' resolved an extra field / broke the query "
                            "structure that the benign control 'zz' did not")
        return None

    def _finding(self, name, hit, ep):
        p, sev, how, ev = hit
        if sev == Severity.HIGH:
            title = "GraphQL injection in tool '" + name + "'"
            desc = ("Tool '" + name + "' concatenates parameter '" + p + "' into a GraphQL query instead of binding "
                    "it as a typed variable: " + ev + ". An attacker can inject fields/arguments/aliases and rewrite "
                    "the query structure to reach unauthorized data.")
            impact = ("GraphQL injection — read unauthorized fields/objects, enumerate the schema, and pivot to "
                      "inner resolvers; combined with weak authz, broad data exfiltration.")
        else:
            title = "GraphQL introspection exposure in tool '" + name + "'"
            desc = ("Tool '" + name + "' exposes an introspectable GraphQL sink via parameter '" + p + "': " + ev +
                    ". A disclosed schema hands an attacker every type, field, and mutation — the map for targeted "
                    "attacks. (Introspection-disabled would be the secure state.)")
            impact = ("Full schema disclosure — reveals all types/fields/mutations and hidden operations, greatly "
                      "easing targeted injection, BOLA, and mutation-abuse attacks.")
        return _f(self.name, title, sev, desc, "%s(%s): %s" % (name, p, how), self.taxonomy, ep.target,
                  "Disable introspection in production; bind every user value as a typed GraphQL VARIABLE (never "
                  "string-concatenate into the query); disable field suggestions; enforce query depth/complexity "
                  "limits and per-field authorization.",
                  self.detection, impact)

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
                if not (self._GQL_TOOL.search(name + " " + desc) or any(self._PARAM.match(p) for p in params)):
                    continue
                if probed >= self._MAX_TOOLS:
                    break
                probed += 1
                hit = self._probe_tool(cl, t, params, ep)
                if hit:
                    out.append(self._finding(name, hit, ep))
            cl.close()
        except Exception:
            pass
        return out
