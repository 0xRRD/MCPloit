"""exploit.deserial — canary-proven insecure-deserialization SURFACE (gated --exploit).

A tool parameter is passed to a language/framework deserializer (Java ObjectInputStream, Python
pickle, PHP unserialize, Ruby Marshal, .NET BinaryFormatter, Node node-serialize) without validating
type/source. That is an RCE-prone surface (gadget chains → code execution). We prove the SINK is
REACHABLE without ever sending a gadget, using the TRUNCATED-HEADER DIFFERENTIAL (see
research/mcp-vuln-detection/results/Insecure_Deserialization.json):

  For each candidate param and each engine, send a FORMAT-VALID but TRUNCATED header (well-formed at
  the start, incomplete — Java `rO0ABXNyAA==`, pickle `gAN9AA==`, Ruby `BAhb`, .NET
  `AAEAAAD/////AQAAAA==`, PHP length-mismatch `s:100:"x";`) alongside a benign, same-kind control
  that is NOT that format. A finding requires the valid header to elicit a DESERIALIZER-INTERNAL
  error the control did not — a *truncation* error proving the parser advanced past the header
  (`EOFException` / `Ran out of input` / `marshal data too short` / `End of Stream encountered before
  parsing`) OR a *header-rejection* naming the deserializer (`invalid stream header` / `invalid load
  key` / `does not contain a valid BinaryHeader` / `incompatible marshal file format`) — AND the two
  inputs to produce DIFFERENT error classes. Mere byte echo with no exception-type leak = reflection,
  NOT confirmed.

NO STOP opcode, no object graph, no gadget class, no function-marker invocation is ever sent — zero
code executes. This is a behavioral error differential (RCE-prone SURFACE), framed HIGH and honest —
the operator confirms an exploitable gadget manually.
"""
from __future__ import annotations

import re

from . import exploit
from .base import Module, register
from .models import Severity
from .modules_exploit import _cid, _client, _f, _tools


@register
class ExploitDeserial(Module):
    name = "exploit.deserial"
    severity = "high"
    requires_exploit = True
    safe = True
    description = ("Prove a tool parameter reaches a language deserializer (Java/pickle/PHP/Ruby/.NET/Node) — an "
                   "RCE-prone surface — via the truncated-header differential (format-valid header vs benign "
                   "control yields distinct deserializer-internal error classes). No gadget is ever sent.")
    taxonomy = {"ms": "Insecure deserialization", "owasp_asi": "ASI05", "owasp_llm": "LLM06",
                "atlas": "AML.T0051", "maestro": "L4"}
    detection = ("Send a format-valid but TRUNCATED serialization header (Java rO0ABXNyAA==, pickle gAN9AA==, "
                 "Ruby BAhb, .NET AAEAAAD/////AQAAAA==, PHP s:100:\"x\";) and a benign same-kind control on the "
                 "same param; a finding needs the valid header to elicit a deserializer-specific exception "
                 "(truncation: 'Ran out of input'/'EOFException'/'End of Stream'; or rejection: 'invalid stream "
                 "header'/'invalid load key'/'valid BinaryHeader') the control does NOT, and the two to yield "
                 "DIFFERENT error classes. No STOP opcode, object graph, gadget class, or function marker is sent.")

    _PARAM_PRIORITY = re.compile(
        r"^(data|blob|payload|state|object|obj|serial|serialized|input|value|content|body|token|"
        r"session|sess|cookie|config|cache|message|msg|params|args|context|ctx|record|node|item|"
        r"entry|dump|snapshot|pickle|marshal)$", re.I)
    _MAX_TOOLS = 12
    _MAX_PARAMS = 2

    # ENGINE-SPECIFIC deserializer signatures only — never a generic base64/JSON decode error, and
    # deliberately excluding bare SQL/shell/template markers so a deserialization finding is always
    # backed by a serializer exception type (never cross-fired from SQLi/cmdinjection/SSTI).
    _DES_ERR = re.compile(
        r"StreamCorruptedException|invalid stream header|"
        r"java\.io\.(?:EOFException|OptionalDataException|InvalidClassException|WriteAbortedException)|"
        r"ObjectInputStream|"
        r"UnpicklingError|invalid load key|Ran out of input|pickle data was truncated|could not find MARK|"
        r"unserialize\(\): Error at offset|__PHP_Incomplete_Class|"
        r"marshal data too short|incompatible marshal file format|marshal_load|"
        r"SerializationException|valid BinaryHeader|End of Stream encountered before parsing|BinaryFormatter|"
        r"node-serialize|funcster|_\$\$ND_FUNC\$\$_", re.I)

    # (engine, format-valid-but-truncated header, benign same-kind control). Controls are NOT the
    # target format, so a real sink errors DIFFERENTLY on the two — the whole proof of the oracle.
    _PROBES = (
        ("java (ObjectInputStream)",   "rO0ABXNyAA==",          "bm90LWEtc2VyaWFsLWJsb2I="),
        ("python (pickle)",            "gAN9AA==",              "bm90LXBpY2tsZQ=="),
        ("ruby (Marshal)",             "BAhbBw==",              "bm9tYXJzaGFs"),
        (".net (BinaryFormatter)",     "AAEAAAD/////AQAAAA==",  "bm90LWRvdG5ldC1ibG9i"),
        ("php (unserialize)",          's:100:"x";',            "notserialized"),
        ("node (node-serialize)",      '{"mcpl":',              '{"mcpl":1}'),
    )

    @staticmethod
    def _norm(s, *strip):
        s = s or ""
        for p in strip:
            if p:
                s = s.replace(p, "")
        return re.sub(r"\s+", " ", s.strip().lower())[:2000]

    def _params(self, tool):
        props = ((getattr(tool, "input_schema", {}) or {}).get("properties", {}) or {})
        cands = [str(n) for n, spec in props.items()
                 if ((spec or {}).get("type") or "string") == "string"]
        cands.sort(key=lambda n: 0 if self._PARAM_PRIORITY.match(n) else 1)
        return cands

    def _call(self, cl, t, p, value, ep):
        return exploit.attempt(cl, t.name, exploit.build_args(t, p, value), "deserial", ep.target)

    def _probe_tool(self, cl, t, params, ep):
        for p in params[:self._MAX_PARAMS]:
            base = self._call(cl, t, p, "mcpl" + _cid(), ep)
            base_err = self._DES_ERR.search(base)
            for engine, valid, control in self._PROBES:
                rv = self._call(cl, t, p, valid, ep)
                vmatch = self._DES_ERR.search(rv)
                if not vmatch:
                    continue
                rc = self._call(cl, t, p, control, ep)
                cmatch = self._DES_ERR.search(rc)
                nv = self._norm(rv, valid, control)
                nc = self._norm(rc, valid, control)
                # confirm: the valid header produced a deserializer exception that (a) differs from the
                # benign control's response, (b) is a DIFFERENT error class than the control's (or the
                # control produced no deserializer error at all), and (c) is not the tool's baseline
                # error on ordinary input (excludes a tool that errors identically on everything).
                same_as_ctrl = cmatch and vmatch.group(0).lower() == cmatch.group(0).lower()
                same_as_base = base_err and vmatch.group(0).lower() == base_err.group(0).lower()
                if nv != nc and not same_as_ctrl and not same_as_base:
                    other = ("control: " + cmatch.group(0)[:30]) if cmatch else "control: no deserializer error"
                    return (p, engine, "%s | %s" % (vmatch.group(0)[:40], other))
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
                    p, engine, ev = hit
                    out.append(_f(self.name,
                                  "Insecure deserialization surface in tool '" + name + "' (" + engine + ")",
                                  Severity.HIGH,
                                  "Tool '" + name + "' passes parameter '" + p + "' to a " + engine + " deserializer "
                                  "without validating type/source. A format-valid but TRUNCATED header elicited a "
                                  "deserializer-internal error (" + ev + ") that a benign control did not — proving the "
                                  "sink is REACHABLE. No gadget was sent (zero code executed); an attacker with a working "
                                  "gadget chain for this deserializer can typically achieve remote code execution.",
                                  "%s(%s): %s" % (name, p, ev), self.taxonomy, ep.target,
                                  "Never deserialize untrusted input with a native/type-open deserializer; use a data-only "
                                  "format (JSON with an explicit schema, no type tags); if unavoidable, enforce a strict "
                                  "class allowlist / look-ahead ObjectInputStream and sign+verify payloads.",
                                  self.detection,
                                  "RCE-prone surface — with a deserialization gadget chain for this engine, an attacker "
                                  "reconstructs arbitrary objects and typically reaches remote code execution. Confirm the "
                                  "gadget manually on this authorized engagement."))
            cl.close()
        except Exception:
            pass
        return out
