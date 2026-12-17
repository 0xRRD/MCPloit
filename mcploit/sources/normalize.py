"""Normalize raw source hits into DiscoveredTarget, reject internal/SSRF hosts, and
dedupe across sources so N sources reporting one server => exactly ONE active handshake.

The internal-address reject is a safety control: a hostile/poisoned OSINT source (a
compromised aggregator, an attacker-seeded index entry) can return 169.254.169.254 /
metadata.google.internal / 127.0.0.1 / an RFC1918 host, turning discovery into an SSRF
primitive against the operator's own cloud metadata or internal network. An internet
OSINT source has no honest reason to return an internal address, so we drop it BEFORE it
is ever eligible to be probed (see runner: applied to external sources).
"""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

from ..models import DiscoveredTarget, Transport

_META_HOSTS = {"metadata.google.internal", "metadata.goog", "metadata"}
_META_IPS = {"100.100.100.200"}   # Alibaba Cloud metadata (not link-local)
_CONF_RANK = {"low": 0, "medium": 1, "high": 2}


def _ip_is_internal(ip: ipaddress._BaseAddress) -> bool:
    return bool(ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def is_internal_host(host: str | None) -> bool:
    """True for loopback / link-local / RFC1918 / reserved / cloud-metadata hosts.
    Fail-closed: an empty/unparseable host is treated as internal (rejected)."""
    h = (host or "").strip().lower().strip("[]")
    if not h:
        return True
    if h in _META_HOSTS or h in _META_IPS:
        return True
    try:
        return _ip_is_internal(ipaddress.ip_address(h))
    except ValueError:
        pass
    # Numeric IPv4 encodings (decimal 2130706433, hex 0x7f000001, octal 017700000001, and
    # short forms like 127.1) that ipaddress rejects but the OS resolver honors -> normalize
    # via inet_aton and re-check, so they can't slip past the SSRF filter as "a hostname".
    try:
        return _ip_is_internal(ipaddress.ip_address(socket.inet_aton(h)))
    except (OSError, ValueError):
        pass
    # genuine hostname: reject obvious loopback names (DNS-resolving names -> resolves_to_internal)
    return h == "localhost" or h.endswith(".localhost")


def resolves_to_internal(host: str | None, timeout: float | None = None) -> bool:
    """True if `host` resolves (via the OS resolver) to ANY internal/metadata IP, OR cannot
    be resolved. Fail-closed. This closes the SSRF that a NAME-only is_internal_host check
    misses: an attacker-controlled in-scope hostname (or a redirect Location) whose A/AAAA
    record points at 169.254.169.254 / an RFC1918 host. Callers vet BOTH the input host and
    every redirect hop with this before connecting."""
    h = (host or "").strip().lower().strip("[]")
    if not h:
        return True
    try:                                   # literal IP -> no DNS needed
        return _ip_is_internal(ipaddress.ip_address(h))
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None)
    except Exception:
        return True                        # fail closed: unresolvable -> treat as internal
    if not infos:
        return True
    for info in infos:
        addr = str(info[4][0]).split("%")[0]   # strip IPv6 zone id
        try:
            if _ip_is_internal(ipaddress.ip_address(addr)):
                return True
        except ValueError:
            return True                    # unparseable resolved addr -> fail closed
    return False


def _guess_scheme(port, url_scheme=None) -> str:
    if url_scheme:
        return url_scheme
    return "https" if port in (443, 8443) else "http"


def to_target(host=None, port=None, url=None, scheme=None, source="", query="",
              confidence="medium", transport=None, raw_hit=None, enriched=False) -> DiscoveredTarget:
    if url and not host:
        sp = urlsplit(url if "://" in url else "//" + url)
        host = sp.hostname
        port = port or sp.port
        scheme = scheme or (sp.scheme or None)
    if port is not None:
        try:
            port = int(port)
        except (TypeError, ValueError):
            port = None
    scheme = _guess_scheme(port, scheme)
    if not url and host:
        url = "%s://%s%s" % (scheme, host, (":%d" % port) if port else "")
    raw = url or (host or "")
    if transport is None:
        transport = Transport.SSE if (url and "/sse" in url) else Transport.HTTP
    return DiscoveredTarget(raw=raw, host=host, port=port, url=url, transport=transport,
                            source=source, query=query, confidence=confidence,
                            raw_hit=dict(raw_hit or {}),
                            sources=[source] if source else [], enriched=enriched)


def canon_key(t: DiscoveredTarget) -> str:
    """Canonical key: (host, effective-port, path) so http/https, default vs explicit port,
    and trailing-slash variants of the same server collapse to one. This is BOTH the in-memory
    dedupe key and the persistent asset-store key — one definition so they can't drift."""
    if t.url:
        sp = urlsplit(t.url if "://" in t.url else "//" + t.url)
        host = (sp.hostname or "").lower()
        port = sp.port or (443 if sp.scheme == "https" else 80)
        return "%s:%s%s" % (host, port, (sp.path or "").rstrip("/"))
    return "%s:%s" % ((t.host or "").lower(), t.port if t.port is not None else "")


_canon = canon_key   # internal alias (kept so existing callers/tests keep working)

# Control chars (C0 + DEL + C1) an attacker-influenced OSINT string could smuggle into a
# terminal (ANSI escapes) or a log. Stripped on the way into the persistent store.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _sanitize(s, maxlen: int):
    """Strip control/escape bytes and length-bound. Returns the input unchanged when falsy."""
    if not s:
        return s
    return _CTRL_RE.sub("", str(s))[:maxlen]


def _advertised_fingerprint(raw_hit) -> dict:
    """Derive a secret-free correlation fingerprint from the ADVERTISED (public) surface a source
    reported — server name + advertised tool names — then discard raw_hit. This is the substrate
    fleet correlation works on (recurring tool-set / typosquat across hosts). Whitelisted paths only,
    sanitized + bounded; returns {} when nothing advertised. NEVER reads keys/auth fields."""
    if not isinstance(raw_hit, dict):
        return {}
    card = raw_hit.get("server_card") if isinstance(raw_hit.get("server_card"), dict) else {}
    caps = raw_hit.get("capabilities") if isinstance(raw_hit.get("capabilities"), dict) else {}
    names = []
    for src in (raw_hit.get("tools"), card.get("tools"), caps.get("tools")):
        if isinstance(src, list):
            for it in src:
                if isinstance(it, dict) and it.get("name"):
                    names.append(str(it["name"]))
                elif isinstance(it, str):
                    names.append(it)
    tools = sorted({_sanitize(n, 128) for n in names if n})[:100]
    fp = {}
    server = _sanitize(raw_hit.get("name") or card.get("name") or "", 200)
    if server:
        fp["server"] = server
    if tools:
        fp["tools"] = tools
    return fp


def asset_record(t: DiscoveredTarget) -> dict:
    """Secret-free, sanitized projection of a DiscoveredTarget for the persistent asset store.
    WHITELIST ONLY — identity + provenance + an advertised fingerprint. NEVER raw_hit, NEVER keys:
    raw_hit is excluded by construction (the fingerprint is DERIVED from whitelisted advertised
    fields, then raw_hit is dropped). Every string is control-char-stripped + length-bounded
    (host/url/query are attacker-influenced). `query` feeds per-source provenance in the merge."""
    transport = getattr(t, "transport", None)
    tval = getattr(transport, "value", transport)
    raw_sources = getattr(t, "sources", None) or ([t.source] if getattr(t, "source", "") else [])
    sources = [_sanitize(s, 64) for s in raw_sources if s]
    conf = t.confidence if getattr(t, "confidence", None) in ("low", "medium", "high") else "medium"
    rec = {
        "host": _sanitize(getattr(t, "host", None), 253),
        "port": t.port if isinstance(getattr(t, "port", None), int) else None,
        "url": _sanitize(getattr(t, "url", None), 2048),
        "transport": _sanitize(tval, 16) if tval else None,
        "confidence": conf,
        "sources": sources,
        "query": _sanitize(getattr(t, "query", "") or "", 256),
    }
    fp = _advertised_fingerprint(getattr(t, "raw_hit", None))
    if fp:
        rec["fingerprint"] = fp
    return rec


def dedupe(targets: list) -> list:
    out: dict[str, DiscoveredTarget] = {}
    for t in targets:
        if not t:
            continue
        k = _canon(t)
        if k in out:
            ex = out[k]
            for s in (t.sources or ([t.source] if t.source else [])):
                if s and s not in ex.sources:
                    ex.sources.append(s)
            ex.source = ",".join(ex.sources)
            # ENRICHMENT ONLY: fold advertised metadata from an ACTIVE enricher (e.g.
            # wellknown) into the server another source already found — without this its
            # raw_hit (the advertised tool surface item 2 needs) would be lost on collapse.
            # Gated on t.enriched so a pre-existing passive<->passive collision stays
            # byte-identical (no confidence upgrade, no transport fill, no raw_hit change).
            if getattr(t, "enriched", False):
                for kk, vv in (t.raw_hit or {}).items():
                    ex.raw_hit.setdefault(kk, vv)       # existing keys win; enricher fills gaps
                if _CONF_RANK.get(t.confidence, 1) > _CONF_RANK.get(ex.confidence, 1):
                    ex.confidence = t.confidence         # MCP-confirm outranks an OSINT guess
                if t.transport and not ex.transport:
                    ex.transport = t.transport
        else:
            if not t.sources and t.source:
                t.sources = [t.source]
            out[k] = t
    return list(out.values())
