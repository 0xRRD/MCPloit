"""Official MCP Registry source (registry.modelcontextprotocol.io). Keyless, passive.

Emits ONLY network (http/sse) endpoints. Package listings (npm/PyPI -> `npx`/`uvx`
launches) are DELIBERATELY NOT emitted as runnable candidates: the --stdio path bypasses
scope.contains() and executes code, so auto-running an OSINT-discovered package would be
RCE-by-design (the exact supply-chain attack MCPloit exists to detect). Package metadata
belongs in the static analyzers (modules_pkg / tool.squat), not the active probe path.
"""
from __future__ import annotations

from urllib.parse import quote

from ..base import DiscoverySource, register_source
from . import normalize

_BASE = "https://registry.modelcontextprotocol.io/v0.1/servers"


@register_source
class RegistrySource(DiscoverySource):
    name = "registry"
    description = "Official MCP Registry (registry.modelcontextprotocol.io)"
    passive = True
    external = True
    needs_key = False
    default = True

    def collect(self, ctx):
        out, cursor, pages = [], None, 0
        limit = ctx.limit or 100
        q = ctx.query or ""
        while pages < 50 and len(out) < limit:
            url = _BASE + "?limit=100"
            if q:
                url += "&search=" + quote(q)
            if cursor:
                url += "&cursor=" + quote(cursor)
            data = ctx.session.get_json(url, source="registry",
                                        cache_key="registry:%s:%s" % (q, cursor or ""))
            if not isinstance(data, dict):
                break
            for entry in (data.get("servers") or []):
                out.extend(self._normalize(entry, q))
                if len(out) >= limit:
                    break
            meta = data.get("metadata") or {}
            cursor = meta.get("next_cursor") or meta.get("nextCursor")
            pages += 1
            if not cursor:
                break
        return out[:limit]

    @staticmethod
    def _normalize(entry, query):
        res = []
        server = entry.get("server", entry) if isinstance(entry, dict) else {}
        name = server.get("name")
        # packages[] captured as METADATA ONLY for the cross-source/typosquat diff — NEVER emitted
        # as a runnable candidate (the RCE-by-design guard: no npx/uvx auto-launch).
        pkgs = [{k: p.get(k) for k in ("registryType", "identifier", "version", "transport", "runtimeHint")}
                for p in (server.get("packages") or []) if isinstance(p, dict)][:10]
        meta = {"name": name, "version": server.get("version"),
                "description": server.get("description"), "repository": server.get("repository"),
                "websiteUrl": server.get("websiteUrl"), "capabilities": server.get("capabilities"),
                "packages": pkgs}
        for r in (server.get("remotes") or []):
            url = r.get("url")
            if url:
                res.append(normalize.to_target(url=url, source="registry", query=query,
                                                confidence="high",
                                                raw_hit={**meta, "transport": r.get("type")}))
        return res
