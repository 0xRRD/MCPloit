"""Active exposed-VCS check: is a version-control metadata dir (.git/.svn/.hg/.bzr) web-served on an
in-scope host? A served `.git/` commonly lets an attacker reconstruct the whole source tree (secrets,
history) — a high-signal deployment mistake worth surfacing during a hunt.

EXISTENCE + TYPE ONLY. This source reads a tiny prefix of ONE signature file per VCS and matches a
STRUCTURAL signature (e.g. `.git/HEAD` -> `ref: refs/...`). It NEVER fetches repo objects, pack files,
`.git/index`, or working-tree contents, and never attempts to reconstruct the tree — it only reports
that the metadata surface is exposed and which VCS it is. Reconstruction/dumping is left to the
operator's dedicated tooling on their authorized engagement.

ACTIVE + OFF BY DEFAULT (passive=False, default=False): it dials the target host, so it runs ONLY
under the scope-gated `hunt --probe` path AND only when explicitly requested (`--source vcs-leak`). It
is its OWN SSRF chokepoint and fails CLOSED exactly like the wellknown source: rejects internal/
metadata hosts (literal + resolved), requires an explicit authorized scope, and vets every URL.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

from ..base import DiscoverySource, register_source
from . import normalize

_CTRL = re.compile(r"[\x00-\x1f\x7f]")


@register_source
class VcsLeakSource(DiscoverySource):
    name = "vcs-leak"
    description = "Active exposed-VCS check (.git/.svn/.hg) on in-scope hosts — needs --probe + scope; OFF by default"
    passive = False        # dials the target -> only under the scope-gated --probe path
    external = False        # hits the target host, not a 3rd-party API
    needs_key = False
    default = False         # OPT-IN only: never part of a bare hunt; enable with --source vcs-leak

    # (path, structural signature, vcs). Read a tiny prefix only; a match proves the metadata file is
    # served (existence+type). Signatures are anchored to the file's known structure, not repo data.
    _PROBES = (
        (".git/HEAD",          re.compile(r"^(ref:\s+refs/|[0-9a-f]{40}\b)"), "git"),
        (".git/config",        re.compile(r"\[core\]"),                        "git"),
        (".svn/entries",       re.compile(r"^(\d+\s|8\n|dir\n)"),              "svn"),
        (".svn/wc.db",         re.compile(r"^SQLite format 3"),               "svn"),
        (".hg/requires",       re.compile(r"(revlogv1|dotencode|fncache|store|generaldelta)"), "hg"),
        (".bzr/branch-format", re.compile(r"Bazaar"),                          "bzr"),
    )
    _MAX_READ = 256        # only a tiny prefix is inspected — existence+type, never repo contents

    def matches(self, ctx):
        return bool((ctx.options or {}).get("targets")) or self._is_host(ctx.query)

    def collect(self, ctx):
        scope = ctx.scope
        if scope is None:                       # fail closed: an active source needs a scope
            return []
        session = ctx.session
        targets = (ctx.options or {}).get("targets")
        if targets:
            bases = [(self._emit_url(t), t.host) for t in targets if t and t.host]
        else:
            q = (ctx.query or "").strip()
            if not self._is_host(q):
                return []
            base = q if "://" in q else "https://" + q
            bases = [(base, urlsplit(base).hostname)]

        out, seen = [], set()
        for base_url, host in bases:
            origin = self._origin(base_url)
            if origin in seen:
                continue
            seen.add(origin)
            if not host or normalize.is_internal_host(host):
                continue
            if not scope.contains(base_url):
                continue
            if normalize.resolves_to_internal(host):   # DNS-vet: closes the name-points-at-internal gap
                continue
            hit = self._probe(session, origin, host, scope)
            if hit:
                out.append(normalize.to_target(url=origin + "/", source="vcs-leak",
                                               query=ctx.query or host, confidence="low",
                                               raw_hit={"vcs_leak": hit}, enriched=True))
        return out

    def _probe(self, session, origin, host, scope):
        def is_safe(h, u):
            return (bool(h) and not normalize.is_internal_host(h) and scope.contains(u)
                    and not normalize.resolves_to_internal(h))

        for path, sig, vcs in self._PROBES:
            url = origin + "/" + path
            if not is_safe(host, url):
                continue
            try:
                r = session.fetch_raw(url, method="GET", follow_redirects=False)
            except Exception:
                continue
            if not r or r.get("status") != 200:
                continue
            text = (r.get("text") or "")[:self._MAX_READ]
            if sig.search(text):
                return {"type": vcs, "path": "/" + path, "status": 200,
                        "evidence": _CTRL.sub(" ", text.strip())[:120]}
        return None

    @staticmethod
    def _origin(url):
        sp = urlsplit(url if "://" in url else "https://" + url)
        scheme = (sp.scheme or "https").lower()
        host = (sp.hostname or sp.path or "").lower()
        if not host:
            return scheme + "://"
        netloc = ("[" + host + "]") if ":" in host else host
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
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False
