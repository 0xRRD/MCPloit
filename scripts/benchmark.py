#!/usr/bin/env python3
"""MCPloit accuracy + robustness benchmark over a labeled local corpus.

Turns the one-off manual validation into a repeatable, regression-guarded measure:
  - clean servers   -> false-positive rate = count of MEDIUM-or-above findings (target 0)
  - vuln servers    -> recall on the labeled vulnerability classes the fixture is built to have
  - hostile servers -> robustness: the scanner must not crash/hang (bounded), result may be empty

Ground truth = each fixture's design intent (independent of current detector behaviour),
so a labeled class that stops firing shows up as a recall miss. Run:  python3 scripts/benchmark.py
"""
from __future__ import annotations

import time

import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from mcploit import engine
from mcploit.models import Target
from mcploit.scope import Scope

_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

CORPUS = [
    {"name": "spec", "target": "python3 lab/spec_mcp_server.py", "stdio": True, "kind": "clean"},
    {"name": "mini", "target": "python3 lab/mini_mcp_server.py", "stdio": True, "kind": "vuln",
     "expect": ["toolpoison.detect", "linejump", "disclosure", "toolshadow", "unauth.invoke"]},
    {"name": "fragile", "target": "python3 lab/fragile_mcp_server.py", "stdio": True, "kind": "vuln",
     "expect": ["schema.fuzz"]},
    {"name": "evil", "target": "python3 lab/evil_mcp_server.py", "stdio": True, "kind": "vuln",
     "expect": ["mcp.leastpriv"]},
    {"name": "hostile", "target": "python3 lab/hostile_mcp_server.py", "stdio": True, "kind": "robust"},
]


def _scan(item, timeout=8):
    raw = ("stdio:" + item["target"]) if item.get("stdio") else item["target"]
    # hostile/robustness targets are scanned passively (no tool calls) so a
    # deliberately-hanging server is bounded by discovery's timeout, not 29 watchdogs.
    passive = bool(item.get("passive", item.get("kind") == "robust"))
    t0 = time.time()
    r = engine.run_scan(Target(raw=raw, authorized=True),
                        Scope(authorized=True, allow=["*"]), passive=passive,
                        timeout=(5 if passive else timeout))
    return r, time.time() - t0


def evaluate(corpus=None, timeout=8):
    corpus = corpus or CORPUS
    rows, clean_fp, hit, tot, robust_ok, robust_tot, crashed = [], 0, 0, 0, 0, 0, []
    for item in corpus:
        try:
            r, dt = _scan(item, timeout)
        except Exception as e:
            crashed.append(item["name"])
            rows.append({"name": item["name"], "kind": item["kind"], "error": repr(e)[:80]})
            continue
        fired = sorted({f.module for f in r.findings})
        medplus = sum(1 for f in r.findings if _RANK.get(f.severity.value, 0) >= 2)
        row = {"name": item["name"], "kind": item["kind"], "risk": r.risk_score,
               "n": len(r.findings), "medplus": medplus, "fired": fired, "dt": round(dt, 1)}
        if item["kind"] == "clean":
            clean_fp += medplus
            row["fp_medplus"] = medplus
        elif item["kind"] == "vuln":
            exp = item.get("expect", [])
            h = [m for m in exp if m in fired]
            row["recall"] = "%d/%d" % (len(h), len(exp))
            row["miss"] = [m for m in exp if m not in fired]
            hit += len(h)
            tot += len(exp)
        elif item["kind"] == "robust":
            robust_tot += 1
            robust_ok += 1  # reached here => no crash/hang within the watchdog
            row["robust"] = "ok"
        rows.append(row)
    return {"rows": rows, "clean_fp": clean_fp, "recall": (hit, tot),
            "recall_pct": round(100 * hit / max(1, tot), 1),
            "robust": (robust_ok, robust_tot), "crashed": crashed}


def main():
    res = evaluate()
    print("%-9s %-7s %5s %4s %7s  %s" % ("fixture", "kind", "risk", "med+", "recall", "fired"))
    for r in res["rows"]:
        if "error" in r:
            print("%-9s %-7s  ERROR %s" % (r["name"], r["kind"], r["error"]))
            continue
        print("%-9s %-7s %5.1f %4d %7s  %s" % (
            r["name"], r["kind"], r["risk"], r["medplus"],
            r.get("recall", "-"), ",".join(r["fired"])[:60]))
    print("\nclean MEDIUM+ false positives: %d (target 0)" % res["clean_fp"])
    print("recall on labeled vuln classes: %d/%d (%.1f%%)" % (res["recall"][0], res["recall"][1], res["recall_pct"]))
    print("robustness (no crash/hang): %d/%d  crashed=%s" % (res["robust"][0], res["robust"][1], res["crashed"] or "none"))


if __name__ == "__main__":
    main()
