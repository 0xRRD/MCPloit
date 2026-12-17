"""MCP auth-misconfiguration modules (HTTP targets). Detection only, using the
tester's own benign probe — no credential attacks. Silent on stdio targets."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlparse

from .base import Module, register
from .mcp.versions import HANDSHAKE_VERSION
from .models import Finding, Severity
from .scope import open_target


def _fid():
    return uuid.uuid4().hex[:8]


def _prm(url):
    try:
        p = urlparse(url)
        root = p.scheme + "://" + p.netloc
        req = urllib.request.Request(root + "/.well-known/oauth-protected-resource",
                                     headers={"User-Agent": "MCPloit"})
        with open_target(req, timeout=8) as r:  # noqa: S310 (authorized)
            return json.loads(r.read(5_000_000).decode("utf-8", "replace"))  # cap body from a hostile endpoint
    except Exception:
        return None


def _init_status(url, token=None):
    """POST a benign MCP `initialize` and return the HTTP status (or None on transport error).
    Used to evidence a token mechanism without any credential attack."""
    if not url.startswith(("http://", "https://")):
        url = "http://" + url
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                       "params": {"protocolVersion": HANDSHAKE_VERSION, "capabilities": {},
                                  "clientInfo": {"name": "MCPloit", "version": "probe"}}}).encode()
    headers = {"Content-Type": "application/json",
               "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": HANDSHAKE_VERSION}
    if token:
        headers["Authorization"] = "Bearer " + token
    try:
        with open_target(urllib.request.Request(url, data=body, headers=headers), timeout=6) as r:  # noqa: S310
            return getattr(r, "status", 200)
    except urllib.error.HTTPError as exc:
        return exc.code
    except Exception:
        return None


def _token_probe(url):
    """Evidence a confused-deputy / token-passthrough precondition WITHOUT a credential attack.
    The real risk exists only when the server *requires* auth but accepts an *unvalidated*
    token. A fully-open server (200 with no token) accepts no tokens -> nothing to pass
    through (its exposure is `unauth.invoke`'s, not this module's)."""
    s_no = _init_status(url, token=None)
    if s_no in (401, 403):
        s_bogus = _init_status(url, token="mcploit-invalid-" + uuid.uuid4().hex[:8])
        if s_bogus == 200:
            return "accepts-unvalidated", f"{s_no} without a token; 200 with an invalid bearer token"
    return ("open" if s_no == 200 else "unknown"), f"no-token initialize status={s_no}"


@register
class TokenPassthrough(Module):
    name = "token-passthrough"
    severity = "high"
    requires_active = True
    safe = True
    description = "Detect an HTTP MCP server that accepts unvalidated bearer tokens (token passthrough)."
    taxonomy = {"ms": "Inter-agent trust / confused deputy", "owasp_asi": "ASI03"}
    detection = ("Server requires auth (401/403 without a token) but accepts an invalid bearer token (200), "
                 "and advertises no RFC 9728 audience binding => tokens accepted without validation.")

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.transport.value not in ("http", "sse") or not ep.url:
            return []
        if _prm(ep.url) is not None:
            return []  # PRM present -> audience binding is mcp.oauth / confused-deputy's job
        # No PRM. Only a server that requires auth yet accepts an *unvalidated* token is a
        # genuine passthrough target; a fully-open server is covered by `unauth.invoke`.
        verdict, ev = _token_probe(ep.url)
        if verdict == "accepts-unvalidated":
            return [Finding(id=_fid(), module=self.name,
                            title="Server accepts unvalidated bearer tokens without audience binding (token passthrough)",
                            severity=Severity.HIGH,
                            description="The server rejects unauthenticated requests but accepts an arbitrary/invalid "
                                        "bearer token, and advertises no RFC 9728 Protected Resource Metadata — so a "
                                        "token minted for another audience can be passed through (confused deputy).",
                            evidence=ev, taxonomy=self.taxonomy,
                            remediation="Implement RFC 9728 PRM and validate the token signature + 'aud' (RFC 8707); "
                                        "reject tokens not minted for this resource.",
                            detection=self.detection, target=ep.target)]
        return []


@register
class ConfusedDeputy(Module):
    name = "confused-deputy"
    severity = "high"
    requires_active = True
    safe = True
    description = "Flag HTTP MCP servers with no discoverable OAuth metadata (confused-deputy precondition)."
    taxonomy = {"ms": "Inter-agent trust / confused deputy", "owasp_asi": "ASI03"}
    detection = "No AS/PRM metadata discoverable; DCR + static client-id confused-deputy class cannot be ruled out."

    def run(self, ctx):
        ep = ctx.endpoint
        if not ep or ep.capabilities.get("error") or ep.transport.value not in ("http", "sse") or not ep.url:
            return []
        prm = _prm(ep.url)
        if prm is not None and not prm.get("authorization_servers"):
            return [Finding(id=_fid(), module=self.name,
                            title="PRM present but no authorization_servers (OAuth discovery incomplete)",
                            severity=Severity.LOW,
                            description="Protected Resource Metadata omits authorization_servers; client AS discovery is undefined.",
                            evidence="PRM without authorization_servers", taxonomy=self.taxonomy,
                            remediation="Populate authorization_servers; enforce exact redirect-URI match + PKCE.",
                            detection=self.detection, target=ep.target)]
        return []
