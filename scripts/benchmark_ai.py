#!/usr/bin/env python3
"""AI-adaptive tier coverage benchmark: baseline (deterministic --exploit) vs --ai-exploit.

Offline (no API key) the AI tier uses its keyword heuristic, so this measures the SAFETY floor: 0
false positives on clean fixtures and recall parity on vulnerable ones (the verdict is always the
deterministic oracle). The coverage LIFT the design predicts -- schema-aware targeting of complex or
oddly-named parameters the fixed regex misses -- needs a BYO-key model (--ai-key / MCPLOIT_AI_* env)
and richer targets; this harness checks that the clean fixtures stay clean, and is the starting point for measuring that lift.

Run:  python scripts/benchmark_ai.py
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine
from mcploit.models import Target
from mcploit.scope import Scope

_LAB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lab")

CORPUS = [
    {"name": "spec", "fixture": "spec_mcp_server.py", "kind": "clean"},
    {"name": "exploitable", "fixture": "exploitable_mcp_server.py", "kind": "vuln"},
]

_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def _scan(fixture, tier):
    opts = {"authorized": True}
    if tier == "exploit":
        opts["exploit"] = True
    elif tier == "ai":
        opts["ai_exploit"] = True
    r = engine.run_scan(
        Target(raw="stdio:%s %s" % (sys.executable, os.path.join(_LAB, fixture)), authorized=True),
        Scope(authorized=True, allow=["*"]),
        options=opts, passive=False, timeout=40)
    return r.findings


def _confirmed(findings):
    return [f for f in findings if getattr(f, "confirmation", "") == "canary-confirmed"]


def _medplus(findings):
    return [f for f in findings if _RANK.get(getattr(f.severity, "value", str(f.severity)), 0) >= 2]


def evaluate():
    """baseline (--exploit) vs AI (--ai-exploit) over the corpus; ai_clean_fp counts MED+ AI findings
    on CLEAN fixtures (must be 0 -- the oracle, not the model, decides every verdict)."""
    rows = []
    ai_clean_fp = 0
    for item in CORPUS:
        base = _scan(item["fixture"], "exploit")
        ai = _scan(item["fixture"], "ai")
        ai_only = [f for f in ai if f.module == "exploit.ai"]
        row = {
            "name": item["name"], "kind": item["kind"],
            "baseline_confirmed": len(_confirmed([f for f in base if f.module.startswith("exploit.")])),
            "ai_confirmed": len(_confirmed(ai_only)),
            "ai_medplus": len(_medplus(ai_only)),
        }
        if item["kind"] == "clean":
            ai_clean_fp += row["ai_medplus"]
        rows.append(row)
    return {"rows": rows, "ai_clean_fp": ai_clean_fp}


def main():
    res = evaluate()
    print("%-14s %-7s %-18s %-14s %s" % ("fixture", "kind", "baseline(exploit)", "ai(confirmed)", "ai(med+)"))
    for r in res["rows"]:
        print("%-14s %-7s %-18d %-14d %d"
              % (r["name"], r["kind"], r["baseline_confirmed"], r["ai_confirmed"], r["ai_medplus"]))
    print("\nAI-tier false positives on clean fixtures (MED+):", res["ai_clean_fp"], "(target 0)")
    print("Note: offline heuristic mode -> safety floor only. The predicted coverage lift needs a")
    print("BYO-key model against complex schemas; this harness measures it when one is configured.")
    return 0 if res["ai_clean_fp"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
