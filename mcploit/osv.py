"""Optional OSV.dev supply-chain lookup (stdlib urllib; online). Off by default,
so MCPloit's core stays zero-dependency and fully offline."""
from __future__ import annotations

import json
import urllib.request

API = "https://api.osv.dev/v1/query"


def lookup(name, ecosystem="PyPI", version=None, timeout=8):
    """Return [{id, summary}] of OSV advisories affecting name@version, or []."""
    if not name or not version:
        return []
    body = json.dumps({"version": str(version), "package": {"name": name, "ecosystem": ecosystem}}).encode()
    try:
        req = urllib.request.Request(API, data=body,
                                     headers={"Content-Type": "application/json", "User-Agent": "MCPloit"})
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310
            data = json.loads(r.read(2_000_000).decode("utf-8", "replace"))
    except Exception:
        return []
    out = []
    for v in (data.get("vulns") or []):
        out.append({"id": v.get("id"), "summary": (v.get("summary") or v.get("details") or "")[:160]})
    return out
