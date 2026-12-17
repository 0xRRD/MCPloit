"""disclosure.secrets: secrets/credentials/tokens disclosed in MCP resource content.

Many MCP servers expose resources an agent can read. If a resource returns API
keys, passwords, private keys, or tokens, any connected agent (or a prompt-injection
chain) can read and exfiltrate them. indirect.detect already reads resources for
*injection* patterns; this module additionally scans their *content* (and metadata)
for leaked secrets. Active + read-only (resources/list + resources/read), no mutation.
"""
from __future__ import annotations

import re
import uuid

from .base import Module, register
from .models import Finding, Severity

_TAX = {"ms": "Sensitive information / credential disclosure", "owasp_asi": "ASI03",
        "owasp_llm": "LLM02", "atlas": "", "maestro": "L2"}

# (label, regex, high_confidence). high_confidence -> HIGH; heuristic -> MEDIUM.
_PATTERNS = [
    ("AWS access key id", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), True),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), True),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"), True),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), True),
    ("Stripe secret key", re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b"), True),
    ("OpenAI API key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), True),
    ("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}\b"), True),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), True),
    ("Credentialed connection string",
     re.compile(r"\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqps?)://[^\s:@/]+:[^\s:@/]+@", re.I), True),
    ("Credential assignment",
     re.compile(r"(?i)\b(?:api[ _-]?key|secret(?:[ _-]?key)?|client[ _-]?secret|access[ _-]?token|refresh[ _-]?token|auth[ _-]?token|password|passwd|pwd)\b['\"\s]*[:=]['\"\s]*[^\s'\"]{6,}"), False),
]

_PLACEHOLDER = re.compile(
    r"(?i)(your[ _-]?(?:api|key|token|secret|password)|example|placeholder|x{4,}|\.\.\.|<[^>]+>|changeme|redacted|dummy|test[ _-]?key|n/?a)")

# resource is *named/described* as holding secrets (catches custom-formatted dumps)
_META_SECRET = re.compile(
    r"(?i)(credential|secret|api[ _-]?key|access[ _-]?token|auth[ _-]?token|password|passwd|private[ _-]?key|do not share|restricted|confidential)")

# a tool whose NAME denotes returning/creating an auth credential — it may leak a
# token/session/key in its RESULT (which MCPloit's resource scan can't see, and which
# is unsafe to auto-invoke). NAME-only (descriptions mention "api key" benignly);
# tuned to 0 hits on the 17-server real corpus.
_CRED_TOOL = re.compile(
    r"(authenticat|^login$|^logon$|^signin$|sign[_-]?in|get[_-]?token|create[_-]?token|issue[_-]?token|"
    r"get[_-]?api[_-]?key|get[_-]?secret|get[_-]?credential|fetch[_-]?credential|"
    r"create[_-]?session|start[_-]?session|refresh[_-]?token|get[_-]?password)", re.I)


def _text(result):
    out = []
    for c in (result or {}).get("contents", []) or []:
        if isinstance(c, dict) and c.get("text"):
            out.append(c["text"])
    return "\n".join(out)


def _redact(s):
    s = (s.strip().splitlines() or [""])[0].strip()
    return (s[:6] + "***" + s[-2:]) if len(s) > 12 else (s[:3] + "***")


def _mk(name, title, sev, desc, ev, tgt):
    return Finding(id=uuid.uuid4().hex[:8], module=name, title=title, severity=sev,
                   description=desc, evidence=ev[:160], taxonomy=_TAX,
                   remediation="Never serve live secrets via MCP resources; require auth, return references not values, and rotate any exposed credential.",
                   detection="resources/read content + metadata scanned for credential patterns.", target=tgt,
                   impact="An attacker — or a poisoned document the agent reads — can exfiltrate the credential and "
                          "use it to run up cost, access data, or pivot into other systems that trust it.",
                   repro=["Connect to the MCP server.",
                          "Call resources/list and read each resource.",
                          "Scan the returned content and metadata for credential patterns.",
                          "Observe the secret returned in plaintext."],
                   refs=["CWE-200 · Exposure of Sensitive Information",
                         "CWE-312 · Cleartext Storage of Sensitive Information",
                         "CWE-522 · Insufficiently Protected Credentials",
                         "OWASP LLM02 · Sensitive Information Disclosure"])


@register
class SecretDisclosure(Module):
    name = "disclosure.secrets"
    severity = "high"
    requires_active = True
    safe = True
    description = "Secrets/credentials/tokens disclosed in MCP resource content or metadata (read-only)."
    taxonomy = _TAX
    detection = "resources/list + resources/read, then scan content + metadata for credential patterns."

    def scan_text(self, text, uri="resource", meta=""):
        """Pure helper (unit-testable): Findings for secrets in content (or secret-named resource)."""
        out, seen = [], set()
        for label, rx, hi in _PATTERNS:
            m = rx.search(text or "")
            if not m:
                continue
            hit = m.group(0)
            if not hi and _PLACEHOLDER.search(hit):
                continue
            if label in seen:
                continue
            seen.add(label)
            out.append(_mk(self.name, label + " disclosed in resource",
                           Severity.HIGH if hi else Severity.MEDIUM,
                           "Resource '" + str(uri) + "' returns a " + label.lower() +
                           " in plaintext; any connected agent (or an injection chain) can read and exfiltrate it.",
                           "%s -> %s" % (str(uri), _redact(hit)), uri))
        if not out and meta and _META_SECRET.search(meta) and len((text or "").strip()) > 20:
            out.append(_mk(self.name, "Resource named/described as exposing credentials",
                           Severity.MEDIUM,
                           "Resource '" + str(uri) + "' is named/described as holding secrets and returns non-trivial content; "
                           "it likely exposes credentials to any connected agent.",
                           "meta: " + meta, uri))
        return out

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error"):
            return []
        from .modules import _connect
        out = []
        # C7 — a tool named like a credential-issuer may return a token/session/key in its
        # RESULT (invisible to the resource scan; unsafe to auto-invoke). Report for manual
        # confirmation. Name-only match, tuned to 0 FP on the real-server corpus.
        for t in (getattr(ep, "tools", None) or []):
            if _CRED_TOOL.search(t.name or ""):
                out.append(Finding(
                    id=uuid.uuid4().hex[:8], module=self.name,
                    title="Tool '" + (t.name or "") + "' likely returns a credential/token in its result (manual confirmation)",
                    severity=Severity.LOW,
                    description="This tool's name indicates it issues/returns an authentication credential. If it returns the token/session/key in plaintext in its tool result, any connected agent (or an injection chain) can read and reuse it. MCPloit does NOT auto-invoke authentication tools (side effects); confirm manually on this authorized engagement.",
                    evidence="tool='" + (t.name or "") + "'", taxonomy=_TAX,
                    remediation="Return an opaque, short-lived reference instead of the raw credential; require auth; never echo tokens in tool output; rotate any exposed secret.",
                    detection="Flag tools whose name denotes issuing an auth credential; scan their results (manually, or via an authorized active probe) for token/key patterns.",
                    target=ep.target, confirmation="manual-confirm-required", confidence="medium"))
        try:
            cl = _connect(ctx.target)
            cl.initialize()
            for r in (cl.list_resources() or [])[:40]:
                if not isinstance(r, dict):
                    continue
                uri = r.get("uri")
                if not uri:
                    continue
                meta = " ".join(str(r.get(k, "")) for k in ("uri", "name", "description", "title"))
                try:
                    text = _text(cl.read_resource(uri))
                except Exception:
                    text = ""
                for f in self.scan_text(text, uri, meta):
                    f.target = ep.target
                    out.append(f)
            cl.close()
        except Exception:
            pass
        return out
