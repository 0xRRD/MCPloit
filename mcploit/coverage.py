"""Multi-framework coverage map + MITRE ATLAS Navigator export.

Aggregates the five framework tags carried by every module and signature rule:
Microsoft taxonomy, OWASP-ASI 2026, OWASP LLM Top 10 2025, MITRE ATLAS, MAESTRO.
"""
from __future__ import annotations

_KEYS = ("ms", "owasp_asi", "owasp_llm", "atlas", "maestro")


def coverage():
    from .base import all_modules
    from .byoe import loader
    by = {k: {} for k in _KEYS}
    sources = [(m.name, getattr(m, "taxonomy", {}) or {}) for m in all_modules()]
    sources += [("sig:" + r.get("id", "?"), r.get("taxonomy", {}) or {}) for r in loader.active_rules()]
    for name, tx in sources:
        for k in _KEYS:
            v = tx.get(k)
            if v:
                by[k].setdefault(v, [])
                if name not in by[k][v]:
                    by[k][v].append(name)
    out = {k: sorted(by[k]) for k in _KEYS}
    out["by"] = by
    return out


def navigator_layer():
    """ATT&CK/ATLAS Navigator layer JSON — load at mitre-atlas.github.io/atlas-navigator."""
    from .taxonomy_map import ATLAS_LABELS
    cov = coverage()
    items = cov["by"]["atlas"]
    mx = max((len(v) for v in items.values()), default=1)
    techniques = []
    for tid in sorted(items):
        mods = sorted(set(items[tid]))
        techniques.append({
            "techniqueID": tid, "score": len(mods), "enabled": True,
            "comment": ATLAS_LABELS.get(tid, tid) + " — " + ", ".join(mods),
        })
    return {
        "name": "MCPloit coverage", "versions": {"navigator": "4.9.1", "layer": "4.5"},
        "domain": "mitre-atlas",
        "description": "MITRE ATLAS techniques exercised by MCPloit modules",
        "techniques": techniques,
        "gradient": {"colors": ["#ffe0e0", "#ff3333"], "minValue": 0, "maxValue": mx},
        "legendItems": [{"label": "# MCPloit modules", "color": "#ff3333"}],
    }
