"""mcp.oauth: OAuth / authorization posture for HTTP MCP servers.

The MCP authorization spec builds on OAuth 2.1 and REQUIRES PKCE (S256), RFC 9728
protected-resource metadata, RFC 8414 authorization-server metadata, and RFC 8707
resource indicators (audience binding). This module fetches the well-known metadata
of an HTTP MCP target and flags the misconfigurations that enable code interception,
token theft, and cross-service token reuse. Read-only; N/A for stdio targets.
"""
from __future__ import annotations

import ipaddress
import json as _json
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlparse

# Hosts that are NEVER legitimate as an OAuth endpoint — their presence in discovery
# metadata is an unambiguous SSRF vector (a client that fetches the URL is driven to
# cloud instance-metadata). We deliberately do NOT flag loopback/RFC1918 here (a dev/
# internal AS on localhost or a corporate 10.x is common and low-signal); only link-local
# and known cloud-metadata endpoints, which have no honest reason to appear.
_META_HOSTNAMES = {"metadata.google.internal", "metadata.goog", "metadata"}
_META_IPS = {"100.100.100.200"}   # Alibaba Cloud metadata (not link-local)


def _host_of(u):
    try:
        return urlparse(u if "://" in u else "//" + u, scheme="https").hostname
    except Exception:
        return None


def _is_metadata_host(host):
    h = (host or "").strip().lower().strip("[]")
    if h in _META_HOSTNAMES or h in _META_IPS:
        return True
    try:
        return ipaddress.ip_address(h).is_link_local   # 169.254.0.0/16, fe80::/10
    except ValueError:
        return False


def _discovery_urls(prm, asm):
    urls = [str(v) for v in (prm.get("authorization_servers") or [])]
    urls.append(str(prm.get("resource") or ""))
    for k in ("authorization_endpoint", "token_endpoint", "registration_endpoint", "jwks_uri",
              "userinfo_endpoint", "introspection_endpoint", "revocation_endpoint"):
        urls.append(str((asm or {}).get(k) or ""))
    return [u for u in urls if u]

from .base import Module, register
from .models import Finding, Severity
from .scope import open_target

_TAX = {"ms": "OAuth/authorization misconfiguration", "owasp_asi": "ASI03",
        "owasp_llm": "", "atlas": "", "maestro": "L4"}
_REMED = ("Follow the MCP auth spec: require PKCE S256 (OAuth 2.1), serve every OAuth endpoint "
          "over HTTPS, publish RFC 9728 protected-resource metadata, and bind tokens to this "
          "resource via RFC 8707 audience (the `resource` parameter).")
_DET = ("Fetch /.well-known/oauth-protected-resource (RFC 9728) + /.well-known/oauth-authorization-server "
        "(RFC 8414); check PKCE S256, HTTPS endpoints, and audience binding.")


def _f(title, sev, desc, ev, tgt):
    return Finding(id=uuid.uuid4().hex[:8], module="mcp.oauth", title=title, severity=sev,
                   description=desc, evidence=ev[:200], taxonomy=_TAX, remediation=_REMED,
                   detection=_DET, target=tgt, confirmation="detected", confidence="high")


def _oauth_findings(prm, asm, origin, www_auth=None, dcr_status=None):
    """Pure check (unit-testable): given RFC 9728 PRM + RFC 8414 AS metadata dicts (and,
    optionally, the WWW-Authenticate probe result and the unauth-DCR status), return the
    posture findings. prm is None => nothing discoverable (caller handles)."""
    out = []
    if prm is None:
        return out
    if not prm.get("authorization_servers"):
        out.append(_f("Protected-resource metadata missing authorization_servers (RFC 9728)",
                      Severity.MEDIUM,
                      "The PRM document does not list authorization_servers, so clients cannot discover where to obtain tokens.",
                      "prm.authorization_servers=[]", origin))
    if not (prm.get("resource") or prm.get("resource_documentation")):
        out.append(_f("No resource/audience identifier in PRM (RFC 8707 audience binding)",
                      Severity.MEDIUM,
                      "Without a resource identifier, issued tokens are not bound to this server (audience) - enabling "
                      "token passthrough / confused-deputy reuse across services.",
                      "prm.resource missing", origin))
    if asm is not None:
        methods = asm.get("code_challenge_methods_supported") or []
        if "S256" not in methods:
            out.append(_f("PKCE (S256) not advertised by the authorization server", Severity.HIGH,
                          "OAuth 2.1 and the MCP auth spec require PKCE with S256; its absence allows authorization-code "
                          "interception.", "code_challenge_methods_supported=" + str(methods), origin))
        for k in ("authorization_endpoint", "token_endpoint"):
            v = str(asm.get(k, "") or "")
            if v.startswith("http://"):
                out.append(_f("OAuth " + k + " served over plaintext HTTP", Severity.HIGH,
                              "The " + k + " is an http:// URL; authorization codes and tokens can be intercepted in transit.",
                              k + "=" + v, origin))
    # Metadata-SSRF: a discovery URL pointing at cloud-metadata / link-local (RFC 9728 §7.7).
    for u in _discovery_urls(prm, asm):
        h = _host_of(u)
        if h and _is_metadata_host(h):
            out.append(_f("OAuth discovery metadata references a link-local/cloud-metadata host (SSRF)", Severity.HIGH,
                          "An OAuth discovery URL points at a cloud-metadata / link-local address (" + h + "). A client "
                          "that fetches this URL can be driven to internal instance-metadata services — SSRF to IAM "
                          "credentials (RFC 9728 §7.7 requires clients to block these ranges).",
                          "url=" + u[:140], origin))
            break
    # WWW-Authenticate on 401: an auth-requiring server must advertise resource_metadata (RFC 9728).
    if isinstance(www_auth, dict) and www_auth.get("status") == 401:
        hdr = str(www_auth.get("header") or "")
        if "resource_metadata" not in hdr:
            out.append(_f("401 without RFC 9728 resource_metadata in WWW-Authenticate", Severity.MEDIUM,
                          "The server requires authentication (HTTP 401) but its WWW-Authenticate header omits "
                          "`resource_metadata`, so clients cannot discover the protected-resource metadata the way the "
                          "MCP auth spec requires.",
                          "WWW-Authenticate=" + (hdr[:90] or "<missing>"), origin))
    # Open Dynamic Client Registration: an unauthenticated POST that the endpoint accepts/parses
    # (200/201 created, or 400/422 invalid-body rejection) proves registration is open to anyone —
    # the enabling condition for confused-deputy token theft. 401/403 = protected (no finding).
    if isinstance(dcr_status, int) and dcr_status in (200, 201, 400, 422):
        out.append(_f("Open Dynamic Client Registration (unauthenticated)", Severity.MEDIUM,
                      "The RFC 7591 registration endpoint accepted an unauthenticated request (HTTP " + str(dcr_status) +
                      "). Anyone can register a client with an arbitrary redirect_uri — the enabling condition for the "
                      "confused-deputy attack (auth-code theft via a malicious redirect_uri).",
                      "POST registration_endpoint (no auth) -> HTTP " + str(dcr_status), origin))
    return out


def _get_json(url, timeout=8):
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "MCPloit"})
        with open_target(req, timeout=timeout) as r:
            return _json.loads(r.read(5_000_000).decode())  # cap body from a hostile endpoint
    except Exception:
        return None


def _probe_www_authenticate(url, timeout=6):
    """Unauthenticated GET; return {status, header} so the caller can check the 401
    discovery path (RFC 9728). Returns None if the endpoint can't be reached."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "MCPloit", "Accept": "application/json"})
        with open_target(req, timeout=timeout) as r:
            return {"status": getattr(r, "status", 200), "header": r.headers.get("WWW-Authenticate", "")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "header": (e.headers.get("WWW-Authenticate", "") if e.headers else "")}
    except Exception:
        return None


def _probe_dcr(reg_ep, timeout=6):
    """Unauthenticated POST of an INVALID (empty) client body to the RFC 7591 registration
    endpoint — an invalid body cannot persist a usable client, so it is benign, yet the
    status reveals whether the endpoint is open to unauthenticated callers."""
    try:
        req = urllib.request.Request(reg_ep, data=b"{}", method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "MCPloit"})
        with open_target(req, timeout=timeout) as r:
            return getattr(r, "status", 200)
    except urllib.error.HTTPError as e:
        return e.code
    except Exception:
        return None


def _origin(raw):
    u = raw[len("stdio:"):] if raw.startswith("stdio:") else raw
    if not u.startswith(("http://", "https://")):
        return None
    p = urlparse(u)
    return p.scheme + "://" + p.netloc


@register
class McpOAuth(Module):
    name = "mcp.oauth"
    severity = "high"
    requires_active = True
    safe = True
    description = "OAuth/authorization posture for HTTP MCP servers: PKCE S256, HTTPS endpoints, RFC 9728 PRM, RFC 8707 audience binding."
    taxonomy = _TAX
    detection = _DET

    def run(self, ctx):
        raw = getattr(ctx.target, "url", None) or ctx.target.raw
        origin = _origin(raw)
        if not origin:
            return []  # stdio / non-HTTP target: not applicable
        prm = _get_json(origin + "/.well-known/oauth-protected-resource")
        if prm is None:
            return []  # no OAuth protected-resource metadata exposed: nothing to assess
        ases = prm.get("authorization_servers") or []
        as_base = str(ases[0] if ases else origin).rstrip("/")
        # The target chose these URLs, so each one must be inside the operator's scope to be contacted.
        in_scope = lambda u: u.startswith(("http://", "https://")) and (ctx.scope is None or ctx.scope.contains(u))
        asm = _get_json(as_base + "/.well-known/oauth-authorization-server") if in_scope(as_base) else None
        # RFC 9728 401-discovery conformance + open-DCR (both benign, read-only-ish).
        www = _probe_www_authenticate(raw if raw.startswith(("http://", "https://")) else origin)
        reg = str((asm or {}).get("registration_endpoint") or "")
        dcr = _probe_dcr(reg) if in_scope(reg) else None
        out, seen, uniq = _oauth_findings(prm, asm, origin, www_auth=www, dcr_status=dcr), set(), []
        skipped = [u for u in (as_base, reg) if u.startswith(("http://", "https://")) and not in_scope(u)]
        if skipped:
            out.append(_f("OAuth server outside the scope was not checked", Severity.INFO,
                          "The target names an OAuth server that is not in the authorized scope, so MCPloit did not "
                          "contact it. Add its host to the scope file if you are authorized to test it.",
                          "not contacted: " + ", ".join(skipped), origin))
        for x in out:
            if x.title not in seen:
                seen.add(x.title)
                uniq.append(x)
        return uniq
