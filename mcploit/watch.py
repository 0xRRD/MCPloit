"""Continuous-mode helpers: diff findings between scan cycles, and diff the fleet asset store
between hunt cycles."""
from __future__ import annotations


def diff_findings(prev, cur):
    seen = {(f.get("module"), f.get("title")) for f in prev}
    return [f for f in cur if (f.get("module"), f.get("title")) not in seen]


def _tools_hash(rec):
    return (rec.get("fingerprint") or {}).get("tools_hash")


def diff_assets(before, after, now):
    """Fleet diff between two asset-store snapshots for ONE hunt cycle (`now` = this cycle's marker).
    Returns {"new": [...], "changed": [...], "gone_dark": [...]} as sorted canon_keys.

      NEW       — canon_key absent in `before` (just discovered this cycle).
      CHANGED   — advertised `fingerprint.tools_hash` moved vs `before`. NOTE the store's tools_hash is
                  a MONOTONIC UNION set-hash, so this detects a tool being ADDED, not one being
                  REMOVED; deep per-endpoint content rug-pull stays the `rugpull.baseline` TOFU path.
      GONE-DARK — previously `alive`/`confirmed` but NOT re-seen this cycle (`last_seen != now`).

    Pure and side-effect free (unit-testable); the loop passes the SAME `now` it handed to
    `runner.collect`/`merge_assets`, so `last_seen == now` exactly identifies this cycle's sightings."""
    new, changed = [], []
    for k, a in after.items():
        if k not in before:
            new.append(k)
            continue
        b0, a0 = _tools_hash(before[k]), _tools_hash(a)
        if b0 and a0 and b0 != a0:
            changed.append(k)
    newset = set(new)
    gone_dark = []
    for k, a in after.items():
        if k in newset:
            continue
        if (a.get("alive") is True or a.get("confirmed") is True) and a.get("last_seen") != now:
            gone_dark.append(k)
    return {"new": sorted(new), "changed": sorted(changed), "gone_dark": sorted(gone_dark)}
