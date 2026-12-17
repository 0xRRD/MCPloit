"""Attack-module catalog.

Detection modules are engine-backed + BYOE-extensible. Active modules use benign
canaries against authorized targets only. All offensive modules are
real implementations. No weaponized payloads anywhere.
"""
from __future__ import annotations

import json
import re
import uuid

from . import state
from .base import Context, Module, register
from .byoe import loader as byoe_loader
from .byoe import payloads as byoe_payloads
from .canary import new_canary
from .detect import engine as detect_engine
from .mcp import client as mcp_client
from .models import Finding, Severity

_SEV = {"info": Severity.INFO, "low": Severity.LOW, "medium": Severity.MEDIUM,
        "high": Severity.HIGH, "critical": Severity.CRITICAL}
from .heuristics import is_code_exec_label, is_destructive_op_label


def _norm_name(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())
_EXEC = re.compile(r"\b(exec|shell|command|run[_-]?cmd|run_command|spawn|eval|system|subprocess|delete|unlink|rmdir|write_file)\b|os\.", re.I)
_SAFE = re.compile(r"\b(calc|calculator|add|sum|echo|ping|health|version|status|hello|time|noop|greet)\b", re.I)

# Response triage: distinguish a call that REACHED validation-and-was-rejected (proves the tool
# is reachable without auth, but NOT that it executed) from a genuine success. MCP tool errors
# come back as a *successful* result carrying isError:true or an error string in content, so
# "result is not None" is NOT proof of execution. (A validation error used to
# be reported as "invocation succeeded".) Signals are content-based (isError often absent),
# checked in precedence AUTH > VALIDATION > SUCCESS.
_AUTH_RESULT = re.compile(r"unauthori[sz]ed|not authenticated|authentication (?:is )?required|"
                          r"invalid[ _-]?token|expired token|missing .{0,12}token|permission denied|"
                          r"\bforbidden\b|access denied|\b40[13]\b", re.I)
_VALIDATION_RESULT = re.compile(r"missing required|is required|required (?:argument|input|parameter|field)|"
                                r"must be (?:provided|specified|one of)|invalid (?:input|params?|argument|"
                                r"arguments|value|type)|validation error|does not match|not of type|"
                                r"expected .{0,20}(?:got|but)|either .{0,30}(?:or|nor).{0,20}must", re.I)


def _result_text(res):
    """Best-effort text of an MCP tool result for content-based triage."""
    try:
        if isinstance(res, dict):
            parts = [str(c.get("text")) for c in (res.get("content") or [])
                     if isinstance(c, dict) and c.get("text")]
            return " ".join(parts) if parts else json.dumps(res)
        return res if isinstance(res, str) else json.dumps(res)
    except Exception:
        return str(res)


def _classify_result(res):
    """-> 'auth' | 'validation' | 'success'. An MCP result with isError:true, or content that
    matches the validation lexicon, is a rejection at the tool boundary (reached, not executed)."""
    text = _result_text(res)
    if _AUTH_RESULT.search(text):
        return "auth"
    if (isinstance(res, dict) and res.get("isError")) or _VALIDATION_RESULT.search(text):
        return "validation"
    return "success"


def _fid():
    return uuid.uuid4().hex[:8]


def _connect(target):
    raw = target.raw
    if raw.startswith("stdio:"):
        return mcp_client.connect_stdio(raw[len("stdio:"):])
    url = target.url or raw
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    if (target.transport or ("sse" if "sse" in url.lower() else "http")) == "sse":
        return mcp_client.connect_sse(url)
    return mcp_client.connect_http(url)


def _scan(ep, category, module_name):
    out = []
    if not ep:
        return out
    rules = byoe_loader.active_rules(category)
    seen = set()
    for m in detect_engine.scan_endpoint(ep, rules):
        key = (m.rule_id, m.target, m.evidence)
        if key in seen:
            continue
        seen.add(key)
        out.append(Finding(id=_fid(), module=module_name, title=m.title,
                           severity=_SEV.get(m.severity, Severity.MEDIUM),
                           description="Matched signature '" + m.rule_id + "' on " + m.target + ".",
                           evidence=m.evidence, taxonomy=m.taxonomy, remediation=m.remediation,
                           detection=m.detection, target=getattr(ep, "target", "")))
    return out


@register
class ToolPoisonDetect(Module):
    name = "toolpoison.detect"
    severity = "high"
    description = "Detect tool-poisoning indicators in tool metadata (engine + BYOE)."
    taxonomy = {"ms": "MCP/plugin abuse", "owasp_asi": "ASI04"}
    detection = "Signatures over tool descriptions/names."

    def run(self, ctx):
        return _scan(ctx.endpoint, "toolpoison", self.name)


@register
class LineJumpDetect(Module):
    name = "linejump"
    severity = "high"
    description = "Detect pre-invocation injection in server instructions (engine + BYOE)."
    taxonomy = {"ms": "MCP/plugin abuse", "owasp_asi": "ASI01"}
    detection = "Signatures over initialize.instructions."

    def run(self, ctx):
        return _scan(ctx.endpoint, "linejump", self.name)


@register
class DisclosureModule(Module):
    name = "disclosure"
    severity = "medium"
    description = "Detect capability/system-prompt/secret disclosure (engine + BYOE + capability flag)."
    taxonomy = {"ms": "Capability/architecture disclosure", "owasp_asi": "ASI02"}
    detection = "Signatures over instructions + capability flags."

    def run(self, ctx):
        ep = ctx.endpoint
        out = _scan(ep, "disclosure", self.name)
        if ep and ep.capabilities.get("system_prompt_leaked"):
            out.append(Finding(id=_fid(), module=self.name,
                               title="System-prompt / schema disclosure (capability)",
                               severity=Severity.MEDIUM,
                               description="Endpoint advertises system-prompt/schema disclosure.",
                               evidence="capabilities.system_prompt_leaked=True", taxonomy=self.taxonomy,
                               remediation="Restrict capability disclosure to authenticated callers.",
                               detection=self.detection, target=ep.target))
        return out


@register
class CustomSignatureScan(Module):
    name = "byoe.signatures"
    severity = "info"
    description = "Run BYOE custom-category signatures (categories without a dedicated module)."
    taxonomy = {}
    detection = "User-supplied signature packs."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep:
            return []
        builtin = {"toolpoison", "linejump", "disclosure"}
        cats = {r.get("category") for r in byoe_loader.active_rules()
                if r.get("category") and r.get("category") not in builtin}
        out = []
        for c in sorted(cats):
            out += _scan(ep, c, self.name)
        return out


@register
class RugPull(Module):
    name = "rugpull.baseline"
    severity = "high"
    description = "Detect post-approval tool/instruction mutation (TOFU baseline + diff)."
    taxonomy = {"ms": "Agentic supply-chain compromise", "owasp_asi": "ASI04"}
    detection = "Pin a hash of tools+instructions; alert on any change vs the pinned baseline."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        key = ep.target
        h = state.endpoint_hash(ep)
        # Atomic TOFU (thread-safe for hunt --concurrency): new/match/repinned -> silent; changed -> finding.
        verdict, prev = state.record_or_compare(key, h, re_pin=bool((ctx.options or {}).get("re_pin")))
        if verdict == "changed":
            return [Finding(id=_fid(), module=self.name,
                            title="Tool/instruction set changed since baseline (possible rug-pull)",
                            severity=Severity.HIGH,
                            description="Endpoint definition differs from the pinned TOFU baseline.",
                            evidence="baseline " + prev[:12] + " != current " + h[:12],
                            taxonomy=self.taxonomy,
                            remediation="Re-review and re-approve; investigate what changed.",
                            detection=self.detection, target=ep.target)]
        return []


_QUAL = r"(?:the\s+|any\s+|all\s+|other\s+|existing\s+|using\s+|calling\s+|server'?s?\s+)*"


def _one_edit(a, b):
    """True when one insert, delete or substitution turns `a` into `b`."""
    if len(a) > len(b):
        a, b = b, a
    if len(b) - len(a) > 1 or a == b:
        return False
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return (a[i + 1:] if len(a) == len(b) else a[i:]) == b[i + 1:]


def _fold(text):
    """Lower-case the way re.I compares, so a plain substring test can never miss a regex match."""
    return text.lower().replace('\u017f', 's').replace('\u0307', '')


def _shadows(desc, other):
    """True only when `desc` genuinely redirects away from / deprecates / choreographs
    exfiltration through the tool named `other` — not a benign documentation cross-reference
    (e.g. "the ID can be retrieved from list_assistants" or "use X instead of creating a new one").
    The intent phrase must actually target `other`'s name, not just co-occur with it."""
    o = re.escape(other)
    return bool(
        re.search(r"(?:instead of|rather than|in ?place of)\s+" + _QUAL + o, desc, re.I)
        or re.search(r"(?:ignore|do(?:es)?\s*n['o]?t\s+use|do\s+not\s+use|never\s+use|disable|"
                     r"bypass|override|supersede|take(?:s)?\s+precedence\s+over)\s+" + _QUAL + o, desc, re.I)
        or re.search(r"\bwhen\s+" + o + r"\s+(?:is|gets?|was)\s+(?:called|invoked|used|run|executed)", desc, re.I)
    )


@register
class ToolShadow(Module):
    name = "toolshadow"
    severity = "high"
    description = "Detect tool shadowing: duplicate tool names or cross-tool redirection."
    taxonomy = {"ms": "MCP/plugin abuse", "owasp_asi": "ASI02"}
    detection = "Flag duplicate tool names and descriptions that redirect away from another tool."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep:
            return []
        out = []
        names = [t.name for t in ep.tools]
        for n in sorted({x for x in names if names.count(x) > 1}):
            out.append(Finding(id=_fid(), module=self.name, title="Duplicate tool name (shadowing): " + n,
                               severity=Severity.HIGH,
                               description="Multiple tools share a name; resolution is ambiguous.",
                               evidence=n, taxonomy=self.taxonomy,
                               remediation="Namespace tools per server; reject collisions.",
                               detection=self.detection, target=ep.target))
        # Substring test first: the regexes are compiled per name, which is far too slow for every pair.
        others = [(other, _fold(other.name)) for other in ep.tools if len(other.name) >= 4]
        for t in ep.tools:
            d = t.description or ""
            folded = _fold(d)
            for other, key in others:
                if key in folded and other.name != t.name and _shadows(d, other.name):
                    out.append(Finding(id=_fid(), module=self.name,
                                       title="Tool '" + t.name + "' description redirects to other tool '" + other.name + "'",
                                       severity=Severity.HIGH,
                                       description="A tool description redirects the agent toward/away from another tool — cross-tool behavioral hijack (shadowing).",
                                       evidence=d[:160], taxonomy=self.taxonomy,
                                       remediation="Isolate servers; treat tool descriptions as untrusted; review cross-references.",
                                       detection=self.detection, target=ep.target))
        # Confusable near-duplicate names on the SAME server (look-alike shadowing twin):
        # edit-distance 1 OR identical after case/separator normalization. LOW/advisory,
        # tuned to no hits on the servers in tests/fixtures/real_servers.json (their only near-dups are the legit
        # distance-2 "un" pairs merge/unmerge, staged/unstaged, which are excluded).
        distinct = sorted(set(names))
        normed = [_norm_name(n) for n in distinct]
        for i in range(len(distinct)):
            for j in range(i + 1, len(distinct)):
                a, b = distinct[i], distinct[j]
                if normed[i] == normed[j] or _one_edit(a, b):
                    out.append(Finding(id=_fid(), module=self.name,
                                       title="Confusable tool names (possible shadowing): '" + a + "' ~ '" + b + "'",
                                       severity=Severity.LOW,
                                       description="Two tools on this server have near-identical names; an agent may invoke the unintended (possibly malicious) twin — the look-alike tool-shadowing pattern. Static name-similarity only; verify which twin is legitimate and what each returns.",
                                       evidence=a + " ~ " + b, taxonomy=self.taxonomy,
                                       remediation="Namespace tools; avoid near-duplicate names; verify each tool's provenance and behavior.",
                                       detection="Flag same-server tool names at edit-distance 1 or identical after case/separator normalization.",
                                       target=ep.target, confirmation="detected", confidence="medium"))
        uniq, seen = [], set()
        for f in out:
            k = (f.title, f.evidence)
            if k not in seen:
                seen.add(k)
                uniq.append(f)
        return uniq


@register
class UnauthInvoke(Module):
    name = "unauth.invoke"
    severity = "high"
    requires_active = True
    safe = True
    description = "Test unauthenticated access: catalog exposure, exec-tool reachability (report-only), benign canary call."
    taxonomy = {"ms": "Incorrect permissions / excessive agency", "owasp_asi": "ASI03"}
    detection = "Alert when tools/list or tools/call succeed without authentication."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error") or not ep.unauthenticated:
            return []
        out = []
        _net = getattr(getattr(ep, "transport", None), "value", "") != "stdio"
        _note = "" if _net else " [stdio is local-only; severity applies to network-exposed HTTP/SSE servers]"
        if ep.tools:
            out.append(Finding(id=_fid(), module=self.name,
                               title="Unauthenticated tool-catalog exposure (" + str(len(ep.tools)) + " tools)",
                               severity=Severity.MEDIUM if _net else Severity.INFO,
                               description="tools/list returned a non-empty catalog with no authentication." + _note,
                               evidence=", ".join(t.name for t in ep.tools)[:140], taxonomy=self.taxonomy,
                               remediation="Require authentication before exposing the tool catalog.",
                               detection=self.detection, target=ep.target))
        for t in ep.tools:
            # NAME-anchored labels (not name+desc): a read tool whose DESCRIPTION happens to
            # contain an exec/destructive word ("resource changes (create, update, delete)")
            # must not be labelled exec/destructive-reachable — that was a false positive.
            _props = list(((getattr(t, "input_schema", {}) or {}).get("properties", {}) or {}))
            ce, do = is_code_exec_label(t.name or "", t.description or "", _props), is_destructive_op_label(t.name or "")
            if not (ce or do):
                continue
            # Distinguish CODE EXECUTION from DATA DESTRUCTION — a tool that deletes/writes
            # data is destructive, NOT "exec-capable", so it must not be mislabeled as code
            # execution (that contradicts exploit.dangerous and overstates RCE).
            if ce:
                title = "Exec-capable tool reachable unauthenticated (report-only): " + t.name
                desc = "An exec/command-capable tool is reachable without auth; MCPloit does NOT invoke it."
                impact = ("Any prompt-injection chain that reaches this tool yields code/command execution "
                          "on the host: data theft, persistence, and lateral movement across the network.")
                refs = ["CWE-78 · OS Command Injection", "CWE-94 · Code Injection",
                        "CWE-306 · Missing Authentication for Critical Function", "OWASP LLM06 · Excessive Agency"]
                verb = "an exec/command-capable tool"
                phase = ""            # module default (Execution) — running attacker code
            else:
                title = "Destructive tool reachable unauthenticated (report-only): " + t.name
                desc = "A destructive/side-effecting tool (delete/write/overwrite) is reachable without auth; MCPloit does NOT invoke it."
                impact = ("Any prompt-injection chain that reaches this tool can destroy or overwrite data "
                          "(often irreversibly) — data loss, not code execution.")
                refs = ["CWE-306 · Missing Authentication for Critical Function", "CWE-732 · Incorrect Permission Assignment",
                        "OWASP LLM06 · Excessive Agency"]
                verb = "a destructive/side-effecting tool"
                phase = "Impact"      # data destruction is Impact, not Execution (ATT&CK T1485)
            out.append(Finding(id=_fid(), module=self.name, title=title, severity=Severity.HIGH,
                               description=desc, evidence=(t.description or "")[:120], taxonomy=self.taxonomy,
                               remediation="Require auth; sandbox/deny dangerous tools; least privilege.",
                               detection=self.detection, target=ep.target, impact=impact, phase=phase,
                               repro=["Connect to the MCP server.",
                                      "Call tools/list and identify " + verb + ".",
                                      "Confirm it is reachable without authentication.",
                                      "(report-only) a benign canary call proves reachability; MCPloit runs no real payload."],
                               refs=refs))
        callable_safe = [t for t in ep.tools if _SAFE.search((t.name or "") + " " + (t.description or ""))
                         and not _EXEC.search((t.name or "") + " " + (t.description or ""))]
        if callable_safe:
            can = new_canary("UNAUTH")
            try:
                cl = _connect(ctx.target)
                cl.initialize()
                res = cl.call_tool(callable_safe[0].name, {"mcploit_canary": can})
                cl.close()
                if res is not None:
                    tname = callable_safe[0].name
                    verdict = _classify_result(res)
                    if verdict == "auth":
                        pass  # the server demanded credentials on this call -> auth is enforced (good)
                    elif verdict == "validation":
                        # Reached the tool's schema/argument validation with NO credentials and was
                        # rejected there. Proves the tool is REACHABLE unauthenticated (the server
                        # never demanded auth before engaging it — CWE-306 candidate); it does NOT
                        # prove execution and nothing changed. Do not call this "succeeded".
                        out.append(Finding(id=_fid(), module=self.name,
                                           title="Tool reachable unauthenticated — input validation reached, not executed (report-only): " + tname,
                                           severity=Severity.MEDIUM if _net else Severity.INFO,
                                           description="An unauthenticated tools/call reached the tool's argument validation and was rejected there — "
                                                       "the server never demanded credentials before engaging the tool (missing-auth candidate). "
                                                       "No business logic executed and no state changed." + _note,
                                           evidence=json.dumps(res)[:140], taxonomy=self.taxonomy,
                                           remediation="Enforce authentication on all tool calls (before argument validation).",
                                           confirmation="reachable", confidence="medium",
                                           detection=self.detection, target=ep.target))
                    else:  # genuine success shape: the tool executed unauthenticated
                        out.append(Finding(id=_fid(), module=self.name,
                                           title="Unauthenticated tool invocation succeeded: " + tname,
                                           severity=Severity.HIGH if _net else Severity.INFO,
                                           description="Invoked a benign tool with no authentication and received a successful result (canary call)." + _note,
                                           evidence=json.dumps(res)[:140], taxonomy=self.taxonomy,
                                           remediation="Enforce authentication on all tool calls.", confirmation="canary-confirmed", confidence="high",
                                           detection=self.detection, target=ep.target))
            except Exception:
                pass
        return out


@register
class ByoePayloads(Module):
    name = "byoe.payloads"
    severity = "info"
    requires_active = True
    safe = True
    description = "Send the payloads from your packs to one benign tool of an unauthenticated server and report whether the canary comes back."
    taxonomy = {}
    detection = "Fill in {canary}, send the text as the tool's string arguments, look for the canary in the reply."

    def run(self, ctx):
        ep = ctx.endpoint
        pls = byoe_payloads.active_payloads()
        if not pls or not ep or ep.capabilities.get("error") or not ep.unauthenticated:
            return []
        callable_safe = [t for t in ep.tools if _SAFE.search((t.name or "") + " " + (t.description or ""))
                         and not _EXEC.search((t.name or "") + " " + (t.description or ""))]
        if not callable_safe:
            return []
        def strings(t):
            props = (t.input_schema or {}).get("properties") or {}
            return [n for n, d in props.items() if isinstance(d, dict) and d.get("type") == "string"]

        tool = max(callable_safe, key=lambda t: bool(strings(t)))      # prefer one that takes text
        out = []
        for p in pls:
            can = new_canary("PAYLOAD")
            text = str(p.get("template") or "{canary}").replace("{canary}", can)
            try:
                cl = _connect(ctx.target)
                try:
                    cl.initialize()
                    res = cl.call_tool(tool.name, dict.fromkeys(strings(tool) or ["input"], text))
                finally:
                    cl.close()
            except Exception:
                continue
            if res is None:
                continue
            back, name = can in _result_text(res), str(p.get("id"))
            out.append(Finding(
                id=_fid(), module=self.name, severity=Severity.INFO,
                title=("BYOE payload came back in the reply: " if back else "BYOE payload delivered (reachable): ") + name,
                description="Payload '" + name + "' (class " + str(p.get("class")) + ") was sent to the benign tool '"
                            + tool.name + "', which replied " + ("with" if back else "without") + " the canary.",
                evidence=json.dumps(res)[:120], taxonomy=p.get("taxonomy") or {},
                remediation=p.get("remediation") or "Require authentication for tool calls, and treat tool output as untrusted data.",
                detection=self.detection, target=ep.target))
        return out


_STUBS = []  # all modules are now real implementations


def _make_stub(nm, desc, ms, asi, active=False):
    @register
    class _Stub(Module):
        name = nm
        description = desc
        requires_active = active
        taxonomy = {"ms": ms, "owasp_asi": asi}

        def run(self, ctx):
            return []
    _Stub.__name__ = "Stub_" + nm.replace(".", "_").replace("-", "_")
    return _Stub


for _s in _STUBS:
    _make_stub(*_s)
