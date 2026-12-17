"""Internet search-engine sources (Shodan / Censys / FOFA). Keyed, passive OSINT.

Each engine queries its own HTTP API (via the shared SourceSession) with an MCP
fingerprint dork, then normalizes hits into candidate DiscoveredTargets. Keys are picked
(rotated) from the KeyStore and injected into the request only — the cache_key passed to
the session is deliberately KEY-FREE so no secret is ever derived into a cache artifact.

Default dorks match MCP fingerprints (jsonrpc / "method":"initialize" /
text/event-stream / Server:uvicorn). NOTE: Server:fastapi is NOT a valid dork (FastAPI is
ASGI and emits no such header); only uvicorn appears.
"""
from __future__ import annotations

import base64
from urllib.parse import quote

from ..base import DiscoverySource, register_source
from . import normalize

_SHODAN_DORK = '"jsonrpc" "text/event-stream"'
_CENSYS_DORK = ('services.http.response.body:"jsonrpc" and '
                'services.http.response.headers.server:"uvicorn"')
_FOFA_DORK = 'body="text/event-stream" && body="jsonrpc"'


@register_source
class ShodanSource(DiscoverySource):
    name = "shodan"
    description = "Shodan host search for exposed MCP servers"
    passive = True
    external = True
    needs_key = True
    required_keys = ("shodan",)
    default = False

    def collect(self, ctx):
        key = ctx.keys.pick("shodan") if ctx.keys else None
        if not key:
            return []
        dork = ctx.query or _SHODAN_DORK
        out, page, limit = [], 1, (ctx.limit or 100)
        while len(out) < limit and page <= 5:
            url = ("https://api.shodan.io/shodan/host/search?key=%s&query=%s&page=%d"
                   % (quote(key), quote(dork), page))
            data = ctx.session.get_json(url, source="shodan",
                                        cache_key="shodan:%s:%d" % (dork, page))
            if not isinstance(data, dict):
                break
            matches = data.get("matches") or []
            if not matches:
                break
            for m in matches:
                ip = m.get("ip_str")
                if ip:
                    out.append(normalize.to_target(host=ip, port=m.get("port"), source="shodan",
                                                    query=dork, confidence="medium",
                                                    raw_hit={"org": m.get("org"), "port": m.get("port")}))
            if len(matches) < 100:
                break
            page += 1
        return out[:limit]


@register_source
class CensysSource(DiscoverySource):
    name = "censys"
    description = "Censys host search for exposed MCP servers"
    passive = True
    external = True
    needs_key = True
    required_keys = ("censys",)   # stored as "token:org"
    default = False

    def collect(self, ctx):
        cred = ctx.keys.pick("censys") if ctx.keys else None
        if not cred:
            return []
        token, _, org = cred.partition(":")
        dork = ctx.query or _CENSYS_DORK
        out, cursor, pages, limit = [], None, 0, (ctx.limit or 100)
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        if org:
            headers["X-Organization-ID"] = org
        while len(out) < limit and pages < 10:
            body = {"q": dork, "per_page": 100}
            if cursor:
                body["cursor"] = cursor
            data = ctx.session.post_json("https://search.censys.io/api/v2/hosts/search",
                                         body, headers=headers, source="censys")
            if not isinstance(data, dict):
                break
            hits = ((data.get("result") or {}).get("hits")) or []
            for h in hits:
                ip = h.get("ip")
                if ip:
                    out.append(normalize.to_target(host=ip, source="censys", query=dork,
                                                    confidence="medium", raw_hit={"ip": ip}))
            cursor = ((data.get("result") or {}).get("links") or {}).get("next")
            pages += 1
            if not cursor:
                break
        return out[:limit]


@register_source
class FofaSource(DiscoverySource):
    name = "fofa"
    description = "FOFA search for exposed MCP servers"
    passive = True
    external = True
    needs_key = True
    required_keys = ("fofa",)   # stored as "email:key"
    default = False

    def collect(self, ctx):
        cred = ctx.keys.pick("fofa") if ctx.keys else None
        if not cred:
            return []
        email, _, key = cred.partition(":")
        dork = ctx.query or _FOFA_DORK
        qb64 = base64.b64encode(dork.encode()).decode()
        limit = ctx.limit or 100
        url = ("https://fofa.info/api/v1/search/all?email=%s&key=%s&qbase64=%s&size=%d&fields=host,ip,port"
               % (quote(email), quote(key), quote(qb64), min(limit, 100)))
        data = ctx.session.get_json(url, source="fofa", cache_key="fofa:%s" % dork)
        out = []
        if isinstance(data, dict) and not data.get("error"):
            for row in (data.get("results") or []):
                # fields=host,ip,port
                host = row[1] if len(row) > 1 else (row[0] if row else None)
                port = row[2] if len(row) > 2 else None
                if host:
                    out.append(normalize.to_target(host=host, port=port, source="fofa",
                                                    query=dork, confidence="medium",
                                                    raw_hit={"port": port}))
        return out[:limit]
