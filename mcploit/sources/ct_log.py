"""Certificate-Transparency source (crt.sh). Keyless, passive OSINT.

Enumerates `mcp.*` / `*-mcp.*` subdomains of a scoped domain from CT logs — a passive
query to crt.sh, never a packet to the discovered host. Requires a domain as the query,
so it is not a default source (a bare `hunt` with no domain has nothing to enumerate).
"""
from __future__ import annotations

from urllib.parse import quote

from ..base import DiscoverySource, register_source
from . import normalize

_PREFIXES = ("mcp.", "mcp-", "-mcp.", "mcp_")


@register_source
class CtLogSource(DiscoverySource):
    name = "ct-log"
    description = "crt.sh certificate-transparency mcp.* subdomain enumeration (needs a domain)"
    passive = True
    external = True
    needs_key = False
    default = False   # requires a domain query

    def matches(self, ctx):
        q = (ctx.query or "").strip()
        return bool(q) and "." in q and "/" not in q and " " not in q

    def collect(self, ctx):
        domain = (ctx.query or "").strip().lower()
        if not self.matches(ctx):
            return []
        url = "https://crt.sh/?q=%s&output=json" % quote("%." + domain)
        rows = ctx.session.get_json(url, source="ct-log", cache_key="ct:%s" % domain)
        if not isinstance(rows, list):
            return []
        hosts, out, limit = set(), [], (ctx.limit or 100)
        for r in rows:
            nv = (r or {}).get("name_value", "") if isinstance(r, dict) else ""
            for name in str(nv).split("\n"):
                h = name.strip().lower().lstrip("*.")
                if not h or "*" in h or not h.endswith(domain):
                    continue
                label = h[: -len(domain)]
                if any(p in label or h.startswith(p) for p in _PREFIXES) and h not in hosts:
                    hosts.add(h)
                    out.append(normalize.to_target(host=h, source="ct-log", query=domain,
                                                    confidence="low", raw_hit={"via": "crt.sh"}))
                    if len(out) >= limit:
                        return out
        return out
