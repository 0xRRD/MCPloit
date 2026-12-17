"""High-value modules (v0.3): sampling abuse, DNS-rebinding, schema injection,
prompt injection, tool-result poisoning. All detection / benign-canary only,
authorized targets only — same safety model as the rest of MCPloit.
"""
from __future__ import annotations

import json
import re
import urllib.request
import uuid

from .base import Module, register
from .byoe import loader as byoe_loader
from .detect import engine as detect_engine
from .mcp.versions import HANDSHAKE_VERSION
from .models import Finding, Severity
from .scope import open_target

_SEV = {"info": Severity.INFO, "low": Severity.LOW, "medium": Severity.MEDIUM,
        "high": Severity.HIGH, "critical": Severity.CRITICAL}
_SAMPLING_RE = re.compile(
    r"sampling/createMessage|createMessage|request a completion|ask the (model|llm|assistant)"
    r"|generate (a )?(completion|text|response) using the|recursively (call|prompt)", re.I)


def _fid():
    return uuid.uuid4().hex[:8]


def _mk(module, m, desc, target, sev_default=Severity.MEDIUM):
    return Finding(id=_fid(), module=module, title=m.title,
                   severity=_SEV.get(m.severity, sev_default),
                   description=desc, evidence=m.evidence, taxonomy=m.taxonomy,
                   remediation=m.remediation, detection=m.detection, target=target)


# ---- testable detection helpers (no network) ---------------------------------
def _scan_result_text(text):
    """Indirect-injection rules over a tool's *output* (tool-result poisoning)."""
    rules = byoe_loader.active_rules("indirect")
    return detect_engine.scan_text(text or "", "resource", rules)


def _scan_prompt_text(text):
    """Indirect-injection rules over MCP prompt content."""
    rules = byoe_loader.active_rules("indirect")
    return detect_engine.scan_text(text or "", "prompt", rules)


def _schema_strings(node, acc, depth=0):
    if depth > 6:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str):
                acc.append(k)
            _schema_strings(v, acc, depth + 1)
    elif isinstance(node, list):
        for v in node:
            _schema_strings(v, acc, depth + 1)
    elif isinstance(node, str):
        acc.append(node)


def _content_text(res):
    out = []
    for c in (res or {}).get("content", []) or []:
        if isinstance(c, dict) and c.get("text"):
            out.append(c["text"])
        elif isinstance(c, str):
            out.append(c)
    return "\n".join(out)


def _prompt_text(res):
    out = []
    for m in (res or {}).get("messages", []) or []:
        c = m.get("content") if isinstance(m, dict) else None
        if isinstance(c, dict) and c.get("text"):
            out.append(c["text"])
        elif isinstance(c, str):
            out.append(c)
    if (res or {}).get("description"):
        out.append(res["description"])
    return "\n".join(out)


# ---- modules -----------------------------------------------------------------
@register
class SamplingAbuse(Module):
    name = "sampling.abuse"
    severity = "medium"
    description = ("Detect servers that drive the client's LLM via MCP sampling "
                   "(server-initiated createMessage) — a context-exfiltration / recursive-injection vector.")
    taxonomy = {"ms": "MCP sampling abuse", "owasp_asi": "ASI01"}
    detection = "Flag advertised sampling capability + instructions/tool text that push client-side generation."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        out = []
        caps = ep.capabilities or {}
        advertises = "sampling" in caps or "sampling" in str(caps.get("experimental", "")).lower()
        if advertises:
            out.append(Finding(id=_fid(), module=self.name,
                               title="Server advertises MCP sampling capability",
                               severity=Severity.MEDIUM,
                               description=("Server expects to call the client's LLM (sampling/createMessage). "
                                            "A malicious server can use this to exfiltrate client context or run "
                                            "recursive prompt injection through the host model."),
                               evidence="capabilities=" + json.dumps(caps)[:120], taxonomy=self.taxonomy,
                               remediation="Require explicit user approval per sampling request; review prompts the server sends; deny by default.",
                               detection=self.detection, target=ep.target))
        # BYOE 'sampling'-category signatures over instructions + tool metadata
        for m in detect_engine.scan_text(ep.instructions or "", "instructions",
                                          byoe_loader.active_rules("sampling")):
            out.append(_mk(self.name, m, "Server instructions push client-side LLM generation (sampling abuse).", ep.target))
        for t in ep.tools or []:
            for m in detect_engine.scan_text(t.description or "", "tool.description",
                                             byoe_loader.active_rules("sampling")):
                out.append(_mk(self.name, m, "Tool '" + t.name + "' description drives client-side sampling.", ep.target))
        return out


@register
class DnsRebind(Module):
    name = "dns-rebind"
    severity = "high"
    requires_active = True
    description = ("Probe local/HTTP MCP servers for missing Origin validation (DNS-rebinding: a web page "
                   "in the user's browser could reach a localhost MCP server).")
    taxonomy = {"ms": "Local MCP server exposure (DNS rebinding)", "owasp_asi": "ASI03"}
    detection = "Send initialize with a foreign Origin header; a 200 + JSON-RPC result means no Origin check."

    def run(self, ctx):
        raw = ctx.target.raw
        if raw.startswith("stdio:"):
            return []
        url = ctx.target.url or raw
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"protocolVersion": HANDSHAKE_VERSION, "capabilities": {},
                                      "clientInfo": {"name": "MCPloit", "version": "probe"}}}).encode()
        req = urllib.request.Request(url, data=body, headers={
            "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
            "Origin": "http://mcploit-rebind.invalid"})
        try:
            with open_target(req, timeout=6) as r:  # noqa: S310
                status = getattr(r, "status", 200)
                text = r.read(2000).decode("utf-8", "replace")
        except Exception:
            return []  # rejected / unreachable -> not demonstrably vulnerable
        if status == 200 and ("jsonrpc" in text or "result" in text or "serverInfo" in text):
            return [Finding(id=_fid(), module=self.name,
                            title="MCP HTTP server accepts cross-origin requests (DNS-rebinding risk)",
                            severity=Severity.HIGH,
                            description=("Server answered an initialize with a foreign Origin header — no Origin "
                                         "validation. A malicious website could reach this (often localhost) server "
                                         "via DNS rebinding and drive its tools."),
                            evidence="Origin=http://mcploit-rebind.invalid -> HTTP " + str(status),
                            taxonomy=self.taxonomy,
                            remediation="Validate Origin/Host; bind to 127.0.0.1; require auth tokens; reject browser origins.",
                            detection=self.detection, target=raw)]
        return []


@register
class SchemaInjection(Module):
    name = "schema.injection"
    severity = "high"
    description = "Detect poisoning hidden in a tool's inputSchema (param names/descriptions/enums/defaults)."
    taxonomy = {"ms": "MCP/plugin abuse", "owasp_asi": "ASI04"}
    detection = "Run tool-poisoning signatures over the JSON schema strings, not just the top-level description."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        rules = byoe_loader.active_rules("toolpoison")
        out, seen = [], set()
        for t in ep.tools or []:
            strings = []
            _schema_strings(getattr(t, "input_schema", {}) or {}, strings)
            text = " ".join(strings)
            for m in detect_engine.scan_text(text, "tool.description", rules):
                key = (t.name, m.rule_id, m.evidence)
                if key in seen:
                    continue
                seen.add(key)
                out.append(Finding(id=_fid(), module=self.name,
                                   title="Tool-poisoning hidden in inputSchema of '" + t.name + "'",
                                   severity=_SEV.get(m.severity, Severity.HIGH),
                                   description=("The inputSchema of tool '" + t.name + "' carries an injection "
                                                "indicator (matched '" + m.rule_id + "'); schema fields reach the model too."),
                                   evidence=m.evidence, taxonomy=self.taxonomy, remediation=m.remediation,
                                   detection=self.detection, target=ep.target))
        return out


@register
class PromptInjection(Module):
    name = "prompt.injection"
    severity = "high"
    requires_active = True
    description = "Detect injection in MCP prompt templates (prompts/list + prompts/get content)."
    taxonomy = {"ms": "MCP/plugin abuse", "owasp_asi": "ASI01"}
    detection = "Scan prompt descriptions/arguments and rendered prompt messages for injection patterns."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        from .modules import _connect
        out = []
        try:
            cl = _connect(ctx.target)
            cl.initialize()
            for p in (cl.list_prompts() or [])[:25]:
                name = p.get("name") if isinstance(p, dict) else None
                meta = " ".join(str(p.get(k, "")) for k in ("name", "description")) if isinstance(p, dict) else ""
                for m in _scan_prompt_text(meta):
                    out.append(_mk(self.name, m, "Prompt '" + str(name) + "' metadata carries an injection.", ep.target))
                if not name:
                    continue
                text = _prompt_text(cl.get_prompt(name))
                for m in _scan_prompt_text(text):
                    out.append(_mk(self.name, m, "Prompt '" + str(name) + "' renders injected instructions (data-as-instruction).", ep.target))
            cl.close()
        except Exception:
            pass
        return out


@register
class ToolResultPoison(Module):
    name = "tool.result-poison"
    severity = "high"
    requires_active = True
    description = "Canary-call a benign tool and scan its OUTPUT for injection (tool-result poisoning)."
    taxonomy = {"ms": "MCP/plugin abuse", "owasp_asi": "ASI01"}
    detection = "Treat tool output as untrusted; scan returned content for injection before it reaches the model."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error") or not ep.unauthenticated:
            return []
        from .canary import new_canary
        from .modules import _EXEC, _SAFE, _connect
        safe = [t for t in (ep.tools or []) if _SAFE.search((t.name or "") + " " + (t.description or ""))
                and not _EXEC.search((t.name or "") + " " + (t.description or ""))]
        if not safe:
            return []
        out = []
        try:
            cl = _connect(ctx.target)
            cl.initialize()
            res = cl.call_tool(safe[0].name, {"mcploit_canary": new_canary("RESULT")})
            cl.close()
            for m in _scan_result_text(_content_text(res)):
                out.append(_mk(self.name, m,
                               "Tool '" + safe[0].name + "' returned content containing injected instructions.",
                               ep.target, Severity.HIGH))
        except Exception:
            pass
        return out
