"""mcp.extensions: attack surface of the MCP Extensions framework (spec 2025-11-25).

Extensions are opt-in server capabilities negotiated at initialize (e.g. `io.modelcontextprotocol/apps`).
The notable one is **MCP Apps**, which lets a server render its own HTML/UI inline in the host —
a classic XSS / clickjacking / UI-redress surface inside the client. Third-party (non-official)
extension IDs also carry provenance risk. This is a passive posture check over the server's
declared `capabilities.extensions`; extensions are rare today, so it is mostly N/A (future-proofing).
"""
from __future__ import annotations

import uuid

from .base import Module, register
from .models import Finding, Severity

_TAX = {"ms": "MCP/plugin abuse", "owasp_asi": "ASI04", "owasp_llm": "LLM05",
        "atlas": "AML.T0010", "maestro": "L2"}
_OFFICIAL = "io.modelcontextprotocol"


def _declares_html(spec):
    """True if an extension's declared spec mentions inline HTML / an MCP-App mime profile."""
    def walk(o, depth=0):
        if depth > 4:
            return False
        if isinstance(o, str):
            s = o.lower()
            return "text/html" in s or "mcp-app" in s or "profile=mcp-app" in s
        if isinstance(o, dict):
            return any(walk(v, depth + 1) for v in o.values())
        if isinstance(o, list):
            return any(walk(v, depth + 1) for v in o[:20])
        return False
    return walk(spec)


@register
class McpExtensions(Module):
    name = "mcp.extensions"
    severity = "medium"
    requires_active = False
    safe = True
    description = "MCP Extensions attack surface: server-rendered HTML/UI extensions (MCP Apps -> XSS/clickjacking) and unverified third-party extensions."
    taxonomy = _TAX
    detection = ("Enumerate capabilities.extensions from initialize; flag inline-HTML/UI extensions (MCP Apps) as an "
                 "XSS/clickjacking surface and non-io.modelcontextprotocol vendor prefixes as provenance risk.")

    def _f(self, title, sev, desc, ev, tgt, impact=""):
        return Finding(id=uuid.uuid4().hex[:8], module=self.name, title=title, severity=sev,
                       description=desc, evidence=ev[:200], taxonomy=self.taxonomy,
                       remediation="Disable server-rendered UI extensions unless required; sandbox any inline HTML "
                                   "(CSP, no script, frame isolation); pin and review extension IDs and only enable "
                                   "extensions from trusted, verified vendors.",
                       detection=self.detection, target=tgt, confirmation="detected",
                       confidence="high" if sev == Severity.MEDIUM else "medium", impact=impact)

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        exts = ep.capabilities.get("extensions")
        if not isinstance(exts, dict) or not exts:
            return []   # server declares no extensions -> N/A
        out = []
        for ext_id, spec in exts.items():
            eid = str(ext_id)
            low = eid.lower()
            official = eid.startswith(_OFFICIAL)
            html = ("app" in low or low.endswith("/ui") or "/ui/" in low or low.endswith("ui")
                    or "html" in low or _declares_html(spec))
            if html and not official:
                # a THIRD-PARTY server-rendered-HTML extension is genuinely risky (unreviewed,
                # server-controlled markup) -> MEDIUM
                out.append(self._f(
                    "Third-party server-rendered HTML extension '" + eid + "' (XSS/clickjacking surface)",
                    Severity.MEDIUM,
                    "The server declares a NON-official extension '" + eid + "' that renders server-supplied HTML/UI "
                    "inline in the host. Unreviewed server-controlled markup in the client is a cross-site-scripting / "
                    "clickjacking / UI-redress surface — the server can inject interactive UI the user believes is trusted.",
                    "extension=" + eid, ep.target,
                    "Server-controlled HTML executes in the client — credential capture, action-spoofing, or session theft."))
            elif html and official:
                # the OFFICIAL MCP Apps / UI extension is a legitimate, opt-in capability — note it
                # (server-rendered UI is a surface to sandbox) but do NOT raise a MEDIUM on every user.
                out.append(self._f(
                    "Official server-rendered UI extension '" + eid + "' (MCP Apps — ensure host sandboxes inline HTML)",
                    Severity.LOW,
                    "The server declares the official MCP Apps/UI extension '" + eid + "', which renders server-supplied "
                    "HTML/UI inline. This is a legitimate capability, but server-rendered UI is a surface: confirm the "
                    "host sandboxes the inline HTML (CSP, no script, frame isolation).",
                    "extension=" + eid, ep.target,
                    "Server-rendered UI must be sandboxed by the host or it becomes an XSS/clickjacking channel."))
            if not official:
                out.append(self._f(
                    "Third-party MCP extension '" + eid + "' (unverified provenance)",
                    Severity.LOW,
                    "The server declares a non-official extension '" + eid + "' (vendor prefix is not '" + _OFFICIAL +
                    "'). Third-party extensions are unreviewed capability grants; a spoofed or malicious extension ID "
                    "expands the trust surface.",
                    "extension=" + eid, ep.target,
                    "An unvetted third-party extension can expand server capabilities beyond review."))
            if "experimental" in low:
                out.append(self._f(
                    "Experimental/unreviewed MCP extension '" + eid + "'",
                    Severity.LOW,
                    "The server declares an experimental extension '" + eid + "' — incubation code that has not been "
                    "through the extension review process.",
                    "extension=" + eid, ep.target,
                    "Experimental extensions may carry unreviewed, unstable, or unsafe behavior."))
        seen, uniq = set(), []
        for x in out:
            if x.title not in seen:
                seen.add(x.title)
                uniq.append(x)
        return uniq
