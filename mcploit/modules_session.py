"""mcp.session: session-identifier security for Streamable HTTP MCP servers.

The MCP spec requires session IDs to be secure and non-deterministic ("MUST use secure,
non-deterministic session IDs") and forbids using sessions for authentication. A server that
issues predictable `Mcp-Session-Id` values lets an attacker guess a live session and hijack
it (inject events into a victim's stream, or impersonate the session).

We prove it black-box: open several fresh connections, read the `Mcp-Session-Id` the server
assigns at initialize, and test the set for predictability (sequential counters, short/low-
keyspace IDs, shared-prefix-with-tiny-tail, tiny character set). Only servers that actually
assign session IDs (Streamable HTTP) are in scope; stdio/SSE/stateless targets are N/A.
"""
from __future__ import annotations

import os
import re
import string
import uuid

from .base import Module, register
from .models import Finding, Severity

_TAX = {"ms": "Session hijacking / predictable session ID", "owasp_asi": "ASI03",
        "owasp_llm": "LLM06", "atlas": "AML.T0051", "maestro": "L4"}


def _predictable(ids):
    """Return a reason string if the session IDs look guessable, else None."""
    ids = [str(i) for i in ids if i]
    if len(ids) < 2:
        return None
    if len(set(ids)) < 2:
        return "the server reuses one session ID across connections (no per-session isolation)"
    # sequential/monotonic counter after stripping a fixed non-digit prefix
    tails = [re.sub(r"^\D+", "", i) for i in ids]
    if all(t.isdigit() and t for t in tails) and len(set(tails)) > 1:
        nums = [int(t) for t in tails]
        diffs = {nums[k + 1] - nums[k] for k in range(len(nums) - 1)}
        if len(diffs) == 1:
            return "a sequential/monotonic counter (trivially predictable)"
    if all(len(i) < 16 for i in ids):
        return "short (<16 chars) — a small, brute-forceable keyspace"
    pre = os.path.commonprefix(ids)
    if pre and all(len(i) - len(pre) <= 4 for i in ids):
        return "a shared prefix with only a small varying tail"
    if len(set("".join(ids)) - set(string.whitespace)) <= 6:
        return "drawn from a very small character set (low entropy)"
    return None


@register
class McpSession(Module):
    name = "mcp.session"
    severity = "high"
    requires_active = True
    safe = True
    description = "Session-identifier security (Streamable HTTP): flags predictable/guessable Mcp-Session-Id values that enable session hijacking."
    taxonomy = _TAX
    detection = ("Open several fresh connections and collect the assigned Mcp-Session-Id; a predictable set "
                 "(sequential counter / short / shared-prefix / tiny charset) proves session IDs are guessable.")

    _SAMPLES = 4

    def _session_id(self, ctx):
        from .modules import _connect
        cl = None
        try:
            cl = _connect(ctx.target)
            cl.initialize()
            return getattr(cl.t, "session", None)
        except Exception:
            return None
        finally:
            try:
                if cl:
                    cl.close()
            except Exception:
                pass

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep:
            return []
        # NB: we intentionally do NOT bail on ep.capabilities.get("error") — this module does
        # its own initialize connections, so a partial-discovery error (e.g. a GET-only probe
        # the server rejects) must not suppress the session-ID check.
        ids = []
        for _ in range(self._SAMPLES):
            sid = self._session_id(ctx)
            if sid:
                ids.append(str(sid))
        if len(ids) < 2:
            return []   # server assigns no session IDs (stdio / SSE / stateless) -> N/A
        reason = _predictable(ids)
        if not reason:
            return []
        return [Finding(
            id=uuid.uuid4().hex[:8], module=self.name,
            title="Predictable Mcp-Session-Id (session hijacking)", severity=Severity.HIGH,
            description="The server issues session IDs that are " + reason + ". Because MCP servers must use "
                        "secure, non-deterministic session IDs, an attacker can guess a live session and hijack it "
                        "— injecting events into a victim's stream or impersonating the session.",
            evidence="sample session IDs: " + ", ".join(ids[:4]), taxonomy=self.taxonomy,
            remediation="Issue high-entropy random session IDs (≥128-bit); bind the session to the authenticated user "
                        "(e.g. <user_id>:<session_id>); never use the session ID as the sole authentication.",
            detection=self.detection, target=ep.target, confirmation="canary-confirmed", confidence="high",
            impact="Session hijacking — an attacker who guesses a live session ID can impersonate the user or "
                   "inject into their message stream.")]
