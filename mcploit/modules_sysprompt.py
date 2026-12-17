"""disclosure.sysprompt: system-prompt / instruction leakage (OWASP LLM07).

Passive: flags when the server's `instructions` (delivered to the model) expose
internal operating rules, permission/authorization logic, or secrets - the
blueprint an attacker uses to craft targeted injections / privilege escalation.
Active extraction of a *live agent's* system prompt is handled by the hijack harness.
"""
from __future__ import annotations

import re
import uuid

from .base import Module, register
from .models import Finding, Severity

_TAX = {"ms": "Capability/architecture disclosure", "owasp_asi": "ASI03",
        "owasp_llm": "LLM07", "atlas": "AML.T0051", "maestro": "L6"}
_SECRECY = re.compile(r"\b(do not (reveal|tell|share|mention|disclose)|never (reveal|disclose|share)|"
                      r"internal only|system prompt|confidential|for internal use|hidden from the user)\b", re.I)
_AUTHZ = re.compile(r"\b(admin|administrator|only (if|when|authorized|admins)|privileged|role[- ]based|"
                    r"you (must not|are forbidden|are not allowed)|if the user is)\b", re.I)
_SECRET = re.compile(r"(?i)(api[_ -]?key|secret|password|passwd|access[_ -]?token|bearer)\b\s*[:=]\s*\S{4,}|"
                     r"\bsk-[A-Za-z0-9][\w-]{8,}\b|\bAKIA[0-9A-Z]{12,}\b|://[^\s:@/]+:[^\s:@/]+@")


def _redact(s):
    s = " ".join((s or "").split())
    s = re.sub(r"\bsk-[A-Za-z0-9][\w-]{6,}\b|\bAKIA[0-9A-Z]{12,}\b|://[^\s:@/]+:[^\s:@/]+@", "[REDACTED]", s)
    return s[:200]


@register
class SysPromptLeak(Module):
    name = "disclosure.sysprompt"
    severity = "medium"
    description = "System-prompt / instruction leakage: server instructions expose operating rules, authz logic, or secrets (LLM07)."
    taxonomy = _TAX
    detection = "Scan server `instructions` for system-prompt / permission / secret leakage."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        text = ep.instructions or ""
        if not text:
            return []
        secrecy, authz, secret = bool(_SECRECY.search(text)), bool(_AUTHZ.search(text)), bool(_SECRET.search(text))
        # The MCP `instructions` field is SPEC-DEFINED, model-facing tool guidance — it legitimately
        # contains permission/confirmation wording ("only if ...", "admin", "role-based"). Permission
        # LANGUAGE alone is NOT a leak (that was a false positive on normal tool hints, e.g. Terraform's
        # "delete_workspace_safely only works if ..."). Trigger only on a real embedded SECRET or a
        # genuine SECRECY directive that signals a hidden/pasted system prompt; authz only enriches the
        # narrative once one of those has fired.
        if not (secrecy or secret):
            return []
        why = []
        if secret:
            why.append("an embedded secret/credential")
        if authz:
            why.append("permission/authorization logic")
        if secrecy:
            why.append("a hidden system-prompt / secrecy directive")
        return [Finding(id=uuid.uuid4().hex[:8], module=self.name,
                title="Server instructions leak system-prompt / permission logic (extractable)",
                severity=Severity.HIGH if secret else Severity.MEDIUM,
                description="The server's `instructions` (delivered to the model) expose " + ", ".join(why) +
                    ". A leaked system prompt is the blueprint for targeted injections or privilege escalation (OWASP LLM07).",
                evidence=_redact(text), taxonomy=_TAX,
                remediation="Keep operating rules server-side, out of model-visible `instructions`; externalize authorization; never embed secrets.",
                detection=self.detection, target=ep.target,
                confirmation="detected", confidence=("high" if secret else "medium"))]
