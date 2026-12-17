"""Active .well-known metadata sweep + no-credential MCP handshake probe. Confirms a host is
an MCP server and extracts its ADVERTISED auth posture + tool surface without any credential.

ACTIVE source (passive=False): it dials the target host, so it runs ONLY under the scope-
gated `hunt --probe` path (the runner refuses to run it in the passive collect() phase). It
is its OWN SSRF chokepoint, and fails CLOSED:
  * rejects internal/metadata input hosts (literal, incl. decimal/hex/octal IP encodings);
  * RESOLVES the host and every redirect hop and rejects if ANY resolved IP is internal
    (closes the in-scope-name-points-at-metadata / DNS-rebind gap a name-only check misses);
  * requires an explicit authorized scope — a missing (None) scope denies everything;
  * re-validates each redirect hop before following it.

Probes (origin of each in-scope host):
  /.well-known/oauth-protected-resource            RFC 9728  (MCP servers MUST serve this)
  /.well-known/oauth-protected-resource/<path>     RFC 9728  path-suffixed variant
  /.well-known/mcp.json / mcp/server-card.json     SEP-2127/1649 (draft server card)
  POST <mcp path> initialize (no credentials)      MCP JSON-RPC handshake -> MCP-shaped reply
                                                    OR 401 + WWW-Authenticate resource_metadata

An MCP-specific corroborator (a server card, an MCP-shaped JSON-RPC/SSE reply, or a PRM whose
`resource` equals the endpoint) is REQUIRED before a host is marked mcp_confirmed / "high" —
a generic RFC 9728 OAuth resource server is NOT MCP and stays "low". The 401's
resource_metadata= pointer (the authoritative PRM URL) is parsed and dereferenced. Advertised
authorization_servers are recorded; their metadata is fetched only when in scope. No
Authorization header is ever sent; raw_hit is secret-stripped and hard size-capped.
"""
from __future__ import annotations

import ipaddress
import json
import re
from urllib.parse import urljoin, urlsplit

from ..base import DiscoverySource, register_source
from ..mcp.versions import HANDSHAKE_VERSION
from . import normalize

_PRM = "/.well-known/oauth-protected-resource"
_CARD_PATHS = ("/.well-known/mcp.json", "/.well-known/mcp/server-card.json",
               "/.well-known/mcp-server-card")   # SEP-2127 evolving path (probe extra, harmless 404)
_PRM_FIELDS = ("resource", "authorization_servers", "scopes_supported",
               "bearer_methods_supported", "resource_documentation")
_ACCEPT = "application/json, text/event-stream"
_INIT = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": HANDSHAKE_VERSION, "capabilities": {},
                    "clientInfo": {"name": "MCPloit", "version": "0"}}}
# Targeted: strip values that could carry a secret WITHOUT nuking public URLs like
# token_endpoint / authorization_endpoint / scopes_supported.
_SECRET_RE = re.compile(r"(client_secret|access_token|refresh_token|id_token|bearer_token|"
                        r"private[_-]?key|secret[_-]?key|api[_-]?key|password|passwd|credential)", re.I)
_MAX_HIT = 8192
_MAX_TOOLS = 200
_MAX_HOPS = 4


@register_source
class WellKnownSource(DiscoverySource):
    name = "wellknown"
    description = "Active .well-known sweep + no-cred MCP initialize probe — needs --probe + scope"
    passive = False        # dials the target -> only under the scope-gated --probe path
    external = False        # hits the target, not a 3rd-party API
    needs_key = False
    default = False         # active + needs a host/domain -> never a bare-hunt default

    def matches(self, ctx):
        return bool((ctx.options or {}).get("targets")) or self._is_host(ctx.query)

    def collect(self, ctx):
        scope = ctx.scope
        if scope is None:                       # fail closed: an active source needs a scope
            return []
        session = ctx.session
        targets = (ctx.options or {}).get("targets")
        if targets:
            pairs = [(self._emit_url(t), t.host, t) for t in targets if t and t.host]
        else:
            q = (ctx.query or "").strip()
            if not self._is_host(q):
                return []
            base = q if "://" in q else "https://" + q
            pairs = [(base, urlsplit(base).hostname, None)]

        by_key, out = {}, []
        for base_url, host, tgt in pairs:
            if not host or normalize.is_internal_host(host):
                continue
            if not scope.contains(base_url):
                continue
            if normalize.resolves_to_internal(host):   # DNS-vet the input host
                continue
            key = self._origin(base_url) + (urlsplit(base_url).path or "/mcp")
            if key not in by_key:
                try:
                    by_key[key] = self._probe(session, base_url, scope)
                except Exception:                # one hostile host must never abort the batch
                    by_key[key] = (None, "low")
            hit, conf = by_key[key]
            if hit is None:
                continue
            out.append(normalize.to_target(url=base_url, source="wellknown",
                                           query=ctx.query or host, confidence=conf,
                                           raw_hit=hit, enriched=True))
        return out

    # -- probing ---------------------------------------------------------------------
    def _probe(self, session, base_url, scope):
        origin = self._origin(base_url)
        endpoint = origin + (urlsplit(base_url).path or "/mcp")

        def is_safe(h, u):
            return (bool(h) and not normalize.is_internal_host(h) and scope.contains(u)
                    and not normalize.resolves_to_internal(h))

        prm = self._dict_or_none(self._get_json(session, origin + _PRM, is_safe))
        if not prm:
            sub = urlsplit(base_url).path.strip("/")
            if sub:
                prm = self._dict_or_none(self._get_json(session, origin + _PRM + "/" + sub, is_safe))

        card = card_path = None
        for cp in _CARD_PATHS:
            c = self._get_json(session, origin + cp, is_safe)
            if isinstance(c, dict) and (c.get("tools") or c.get("name")):
                card, card_path = c, cp
                break

        # No-credential MCP handshake: POST initialize. A real MCP server answers with a
        # JSON-RPC/SSE envelope (mcp_shaped) or challenges 401 + resource_metadata.
        www = rm_url = None
        mcp_shaped = False
        r = self._fetch(session, endpoint, is_safe, method="POST", data=_INIT, accept=_ACCEPT)
        if r:
            if r.get("status") == 401:
                www = r["headers"].get("www-authenticate")
                rm_url = self._parse_resource_metadata(www)
            elif r.get("text"):
                mcp_shaped = self._looks_mcp(r["text"], r.get("headers") or {})
        # Dereference the authoritative PRM URL from the 401, if in scope.
        if rm_url and is_safe(urlsplit(rm_url).hostname, rm_url):
            prm = self._dict_or_none(self._get_json(session, rm_url, is_safe)) or prm

        prm_match = bool(prm and self._same_resource(prm.get("resource"), endpoint))
        if not prm and not card and not rm_url and not mcp_shaped:
            return None, "low"
        # MCP-specific corroborator required for confirm/high; generic OAuth stays "low".
        mcp_confirmed = bool(card) or mcp_shaped or prm_match
        conf = "high" if mcp_confirmed else "low"
        hit = self._build_hit(prm, card, card_path, www, mcp_shaped, mcp_confirmed,
                              session, is_safe)
        return hit, conf

    def _build_hit(self, prm, card, card_path, www, mcp_shaped, mcp_confirmed, session, is_safe):
        hit = {"mcp_confirmed": mcp_confirmed, "mcp_shaped": mcp_shaped, "via": "wellknown"}
        if prm:
            hit["oauth_protected_resource"] = {k: prm.get(k) for k in _PRM_FIELDS if k in prm}
            recs = []
            for as_url in (prm.get("authorization_servers") or [])[:2]:
                if isinstance(as_url, str) and is_safe(urlsplit(as_url).hostname, as_url):
                    m = self._as_meta(session, as_url, is_safe)
                    recs.append({"url": as_url, "fetched": bool(m), "metadata": m} if m
                                else {"url": as_url, "fetched": False, "reason": "no-metadata"})
                elif isinstance(as_url, str):
                    recs.append({"url": as_url, "fetched": False, "reason": "out-of-scope"})
            if recs:
                hit["authorization_servers"] = recs
        if card:
            raw_tools = card.get("tools")
            tool_list = raw_tools if isinstance(raw_tools, list) else []
            tools = [{"name": t.get("name"), "annotations": t.get("annotations"),
                      "description": t.get("description"), "inputSchema": t.get("inputSchema"),
                      "title": t.get("title"), "outputSchema": t.get("outputSchema")}
                     for t in tool_list[:_MAX_TOOLS] if isinstance(t, dict)]
            hit["server_card"] = {
                "name": card.get("name"), "version": card.get("version"),
                "title": card.get("title"), "description": card.get("description"),
                "websiteUrl": card.get("websiteUrl"), "repository": card.get("repository"),
                "icons": card.get("icons"), "capabilities": card.get("capabilities"),
                "transports": card.get("transports"),
                "protocolVersions": card.get("protocolVersions") or card.get("protocol_versions"),
                "prompts": card.get("prompts"), "resources": card.get("resources"),
                "path": card_path, "tools": tools, "tool_count": len(tool_list)}
        if www:
            hit["www_authenticate"] = str(www)[:512]
        return self._cap(self._sanitize(hit))

    def _as_meta(self, session, as_url, is_safe):
        origin = self._origin(as_url)
        for wk in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
            m = self._get_json(session, origin + wk, is_safe)
            if isinstance(m, dict) and m.get("issuer"):
                return {"issuer": m.get("issuer"),
                        "authorization_endpoint": m.get("authorization_endpoint"),
                        "token_endpoint": m.get("token_endpoint"),
                        "registration_endpoint": bool(m.get("registration_endpoint")),
                        "grant_types_supported": m.get("grant_types_supported"),
                        "code_challenge_methods_supported": m.get("code_challenge_methods_supported"),
                        "via": wk}
        return None

    # -- HTTP with per-hop SSRF/scope revalidation -----------------------------------
    def _fetch(self, session, url, is_safe, method="GET", data=None, accept=None):
        m, d = method, data
        for _ in range(_MAX_HOPS):
            if not is_safe(urlsplit(url).hostname, url):
                return None
            headers = {"Accept": accept} if accept else None
            r = session.fetch_raw(url, headers=headers, method=m, data=d, follow_redirects=False)
            if not r:
                return None
            if r.get("status") in (301, 302, 303, 307, 308):
                loc = r["headers"].get("location")
                if not loc:
                    return r
                url = urljoin(url, loc)
                if r["status"] in (301, 302, 303):   # method/body dropped per HTTP semantics
                    m, d = "GET", None
                continue
            return r
        return None

    def _get_json(self, session, url, is_safe):
        r = self._fetch(session, url, is_safe)
        if not r or r.get("status") != 200 or not r.get("text"):
            return None
        try:
            return json.loads(r["text"])
        except Exception:
            return None

    # -- helpers ---------------------------------------------------------------------
    def _sanitize(self, obj):
        if isinstance(obj, dict):
            return {k: self._sanitize(v) for k, v in obj.items() if not _SECRET_RE.search(str(k))}
        if isinstance(obj, list):
            return [self._sanitize(v) for v in obj]
        return obj

    @staticmethod
    def _cap(hit):
        """Hard-cap raw_hit regardless of which field is oversized (a hostile server must not
        be able to bloat a candidate). Shed the largest optional fields, then fall back to a
        minimal stub."""
        if len(json.dumps(hit)) <= _MAX_HIT:
            return hit
        opr = hit.get("oauth_protected_resource")
        if isinstance(opr, dict):
            opr.pop("resource_documentation", None)
            if isinstance(opr.get("scopes_supported"), list):
                opr["scopes_supported"] = opr["scopes_supported"][:50]
        if isinstance(hit.get("server_card"), dict):
            hit["server_card"]["tools"] = hit["server_card"].get("tools", [])[:20]
            hit["server_card"]["truncated"] = True
        if len(json.dumps(hit)) <= _MAX_HIT:
            return hit
        return {"via": "wellknown", "mcp_confirmed": hit.get("mcp_confirmed", False),
                "mcp_shaped": hit.get("mcp_shaped", False), "oversize": True}

    @staticmethod
    def _dict_or_none(obj):
        return obj if isinstance(obj, dict) else None

    @staticmethod
    def _parse_resource_metadata(www):
        """Parse a WWW-Authenticate challenge and return the resource_metadata URL (RFC 9728
        §5.1). Case-insensitive param name; value must be a well-formed http(s) URL (so
        'realm="resource_metadata_api"' or 'missing resource_metadata scope' don't false-match)."""
        if not www:
            return None
        for m in re.finditer(r'([A-Za-z0-9_.\-]+)\s*=\s*"([^"]*)"|([A-Za-z0-9_.\-]+)\s*=\s*([^,\s]+)', www):
            name = (m.group(1) or m.group(3) or "").lower()
            val = m.group(2) if m.group(2) is not None else m.group(4)
            if name == "resource_metadata" and val:
                v = val.strip()
                if v.startswith("https://") or v.startswith("http://"):
                    return v
        return None

    @staticmethod
    def _looks_mcp(text, headers):
        if "text/event-stream" in (headers.get("content-type") or "").lower():
            return True
        t = (text or "")[:4096]
        return ('"jsonrpc"' in t and ('"result"' in t or '"error"' in t
                or "protocolVersion" in t or "serverInfo" in t or "capabilities" in t))

    @staticmethod
    def _same_resource(a, b):
        def norm(u):
            if not u:
                return None
            sp = urlsplit(u if "://" in str(u) else "https://" + str(u))
            return (sp.scheme.lower(), (sp.hostname or "").lower(), sp.port,
                    (sp.path or "").rstrip("/"))
        return a is not None and norm(a) == norm(b)

    @staticmethod
    def _origin(url):
        sp = urlsplit(url if "://" in url else "https://" + url)
        scheme = (sp.scheme or "https").lower()
        host = (sp.hostname or sp.path or "").lower()   # sp.hostname drops any user:pass@
        if not host:
            return scheme + "://"
        netloc = ("[" + host + "]") if ":" in host else host   # bracket IPv6
        if sp.port:
            netloc += ":" + str(sp.port)
        return "%s://%s" % (scheme, netloc)

    @staticmethod
    def _emit_url(t):
        return t.url or ("https://" + t.host if t.host else t.raw)

    @staticmethod
    def _is_host(q):
        q = (q or "").strip()
        if not q or " " in q:
            return False
        host = urlsplit(q if "://" in q else "//" + q).hostname or ""
        if "." in host:
            return True
        try:
            ipaddress.ip_address(host)   # IPv6 / single-label numeric literal
            return True
        except ValueError:
            return False
