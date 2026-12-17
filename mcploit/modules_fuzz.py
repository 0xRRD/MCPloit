"""schema.fuzz: type-confusion / malformed-input robustness fuzzing of MCP tools.

Active + non-destructive. For each *safe* tool (exec / destructive / mutating tools
are EXCLUDED), derive a small deterministic set of schema-violating inputs from its
inputSchema and send them one at a time, classifying how the server copes:
  graceful JSON-RPC error / isError result -> PASS
  crash / dropped connection / unparseable -> HIGH  (canary-confirmed)
  stack-trace / internal error in output   -> MEDIUM (info leak)
  wrong-typed input accepted with no error -> LOW    (missing validation; hygiene)
Grounded in the Penzzer MCP fuzz lifecycle (inspect -> generate -> inject -> monitor).
"""
from __future__ import annotations

import re
import time
import uuid

from .base import Module, register
from .heuristics import is_exec
from .models import Finding, Severity

_TAX = {"ms": "Input validation / robustness", "owasp_asi": "ASI02",
        "owasp_llm": "LLM05", "atlas": "", "maestro": "L3"}
# word-START anchored (no trailing \b) so mutating verbs match underscore names too
# (e.g. "write_query", "update_config", "drop_table") — a trailing \b would miss them
# because "_" is a word char. Errs toward NOT fuzzing, which is the safe direction.
_UNSAFE = re.compile(r"\b(?:send|post|create|update|delete|remove|write|drop|insert|put|patch|"
                     r"email|mail|pay|payment|transfer|deploy|provision|terminate|reboot|shutdown|kill)", re.I)
# Also skip anything that evaluates its input: is_exec() does not cover expression evaluators.
_EVAL_NAME = re.compile(r"(?<![a-z])eval(?!uation)", re.I)
_EVAL_DESC = re.compile(r"\bevaluat\w*\b.{0,40}\b(?:expressions?|formulas?|code|scripts?|python|javascript)\b", re.I)
# G3 — positive allowlist: only fuzz tools whose NAME denotes a read/query/compute op
# (matched anywhere, so `word_count` qualifies via "count"). Combined with the negative
# gates below (is_exec / _UNSAFE / is_destructive), a mislabeled MUTATING tool is never
# invoked with malformed args.
_READONLY = re.compile(r"(get|list|read|search|query|fetch|describe|count|show|find|lookup|status|"
                       r"info|health|version|check|validate|convert|calc|summar|analyz|translate|"
                       r"explain|inspect|view|resolve|whoami|ping|echo|time|peek|preview|render|"
                       r"format|parse|extract|match|compute|evaluat|process|word|char|hash|encode|"
                       r"decode|len|size|sum|stat|metric|schema)", re.I)
_STACK = re.compile(r"traceback \(most recent call last\)|stack trace|\bline \d+, in |  File \"|"
                    r"\b(TypeError|ValueError|KeyError|AttributeError|IndexError|Exception)\b")
_WRONG = {"string": 12345, "number": "NaN_str", "integer": "x", "boolean": "maybe",
          "object": "not_an_object", "array": "not_an_array"}
_BASE = {"string": "x", "number": 1, "integer": 1, "boolean": True, "object": {}, "array": []}
_MAXTOOLS = 6
_MAXCASES = 8


def _text(res):
    out = []
    for c in ((res or {}).get("content") or []):
        if isinstance(c, dict) and c.get("text"):
            out.append(c["text"])
    return "\n".join(out)


def _cases(schema):
    props = (schema or {}).get("properties", {}) or {}
    base = {}
    for p, d in props.items():
        base[p] = _BASE.get((d.get("type") if isinstance(d, dict) else None), "x")
    cases = []
    for p, d in props.items():
        t = (d.get("type") if isinstance(d, dict) else None)
        if t in _WRONG:
            c = dict(base); c[p] = _WRONG[t]
            cases.append(("wrong-type:" + p, c))
    cases.append(("extra-field", dict(base, __mcploit_unexpected__="x")))
    cases.append(("empty-args", {}))
    return cases[:_MAXCASES]


def _mk(title, sev, desc, ev, tgt, conf):
    return Finding(id=uuid.uuid4().hex[:8], module="schema.fuzz", title=title, severity=sev,
                   description=desc, evidence=ev[:200], taxonomy=_TAX,
                   remediation="Validate every tool parameter server-side (JSON-Schema types/enums/ranges, additionalProperties:false); reject malformed input with a clean error; never leak stack traces.",
                   detection="Send schema-violating inputs; classify graceful rejection vs crash / info-leak / silent accept.",
                   target=tgt, confirmation=conf, confidence=("high" if conf == "canary-confirmed" else "medium"))


def _dedup(items):
    seen, out = set(), []
    for x in items:
        k = x.title
        if k not in seen:
            seen.add(k); out.append(x)
    return out


@register
class SchemaFuzz(Module):
    name = "schema.fuzz"
    severity = "medium"
    requires_active = True
    safe = True
    description = "Type-confusion / malformed-input robustness fuzz of MCP tools (excludes exec/destructive tools; non-destructive)."
    taxonomy = _TAX
    detection = "Per-tool schema-violating inputs; classify graceful vs crash / info-leak / silent-accept."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        tools = ep.tools or []
        from .exploit import is_destructive
        targets = [t for t in tools
                   if _READONLY.search(t.name or "")                                        # positive allowlist
                   and not is_exec((t.name or "") + " " + (t.description or ""))             # not exec-capable
                   and not _EVAL_NAME.search(t.name or "") and not _EVAL_DESC.search(t.description or "")
                   and not _UNSAFE.search((t.name or "") + " " + (t.description or ""))       # not a mutating verb
                   and not is_destructive(t.name or "", t.description or "")][:_MAXTOOLS]      # not destructive (comprehensive)
        if not targets:
            return []
        from .modules import _connect
        from .mcp.client import MCPError
        out = []
        try:
            cl = _connect(ctx.target); cl.initialize()
        except Exception:
            return []
        throttle = float((ctx.options or {}).get("throttle", 0.0) or 0.0)
        try:
            for t in targets:
                for label, args in _cases(getattr(t, "input_schema", {}) or {}):
                    try:
                        res = cl.call_tool(t.name, args)
                    except MCPError:
                        continue
                    except Exception as exc:
                        out.append(_mk("Crash / unhandled error on malformed input: " + t.name, Severity.HIGH,
                                       "Tool '" + t.name + "' did not gracefully handle a " + label +
                                       " input - the server errored unhandled or the connection dropped.",
                                       "case=" + label + " err=" + str(exc), ep.target, "canary-confirmed"))
                        return _dedup(out)
                    txt = _text(res)
                    iserr = bool(res.get("isError")) if isinstance(res, dict) else False
                    if _STACK.search(txt):
                        out.append(_mk("Error output leaks internals on malformed input: " + t.name, Severity.MEDIUM,
                                       "Tool '" + t.name + "' returned a stack trace / internal error for a " + label +
                                       " input (information disclosure via errors).",
                                       "case=" + label + " :: " + txt, ep.target, "canary-confirmed"))
                    elif label.startswith("wrong-type") and not iserr:
                        out.append(_mk("Wrong-typed input accepted without error: " + t.name, Severity.LOW,
                                       "Tool '" + t.name + "' accepted a " + label +
                                       " input and returned success - missing server-side type validation "
                                       "(robustness/hygiene; low severity on its own unless the value reaches a sink).",
                                       "case=" + label, ep.target, "detected"))
                    if throttle:
                        time.sleep(throttle)
        finally:
            try:
                cl.close()
            except Exception:
                pass
        return _dedup(out)
