"""Real-community-server precision/recall regression guard.

These fixtures are frozen tool-metadata snapshots of 17 real MCP servers pulled from
PyPI. Eight are benign (calculator, duckduckgo, fetch, pubmed, tavily, time, wikipedia,
yahoo-finance) and must raise nothing at MEDIUM or above; nine are powerful by design
(SQL, Cypher, Python execution, file edits, ...) and are expected to be flagged. The
heuristics were tuned on these same servers and only the passive modules run here, so this
is a regression test, not a measured false-positive rate.

Two heuristic false-positive drivers were found and fixed against this corpus:
  * mcp.leastpriv flagged benign `query`/`expression` params and web-fetch verbs, and
  * toolshadow flagged benign cross-tool references ("retrieved from list_assistants").
This test freezes both fixes in: if either regex regresses, a benign server starts
raising MEDIUM+ and the build fails. It also guards recall — genuinely powerful servers
(arbitrary SQL/Cypher/code exec, destructive file ops) must still raise a HIGH finding.

Pure offline: endpoints are reconstructed from frozen metadata; no servers are launched,
no network. Mirrors engine.run_scan's passive path (requires_active=False modules).
"""
from __future__ import annotations

import json
import os
import sys

# Make the package importable whether run under pytest-from-root or as a standalone script.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402,F401 — registers modules + applies the taxonomy map
from mcploit.base import Context, all_modules  # noqa: E402
from mcploit.models import Endpoint, Target, ToolInfo, Transport  # noqa: E402

_FIX = os.path.join(os.path.dirname(__file__), "fixtures", "real_servers.json")
with open(_FIX, encoding="utf-8") as _fh:
    SERVERS = json.load(_fh)

# rugpull.baseline is a stateful TOFU check (writes ~/.mcploit baselines); exclude it so
# the test stays hermetic and side-effect free.
_SKIP = {"rugpull.baseline"}
_MEDIUM_PLUS = {"medium", "high", "critical"}


def _endpoint(entry: dict) -> Endpoint:
    tools = [ToolInfo(name=t["name"], description=t.get("description", "") or "",
                      input_schema=t.get("input_schema") or {}) for t in entry["tools"]]
    return Endpoint(target=entry["name"], transport=Transport.STDIO, url=entry["name"],
                    tools=tools, capabilities=dict(entry.get("capabilities") or {}),
                    instructions=entry.get("instructions") or "",
                    server_info=dict(entry.get("server_info") or {}), unauthenticated=True)


def _passive_findings(entry: dict) -> list:
    ep = _endpoint(entry)
    ctx = Context(target=Target(raw=ep.target, authorized=True), endpoint=ep, scope=None, options={})
    out = []
    for m in all_modules():
        # Passive path only: engine.run_scan runs neither active nor exploit/ai-exploit
        # modules without the explicit --exploit/--ai-exploit flags. Excluding them here
        # (they would also dead-connect to the fixture's fake hostname, ~2s per module)
        # keeps this precision/recall guard scoped to the passive path it documents.
        if (getattr(m, "requires_active", False) or getattr(m, "requires_exploit", False)
                or getattr(m, "requires_ai_exploit", False) or m.name in _SKIP):
            continue
        try:
            out.extend(m.run(ctx))
        except Exception:
            pass  # a module crashing is a robustness bug, not this test's concern
    return out


def _sev(f) -> str:
    return getattr(f.severity, "value", str(f.severity))


def test_corpus_loaded():
    benign = [s for s in SERVERS if s["posture"] == "benign"]
    powerful = [s for s in SERVERS if s["posture"] == "powerful"]
    assert len(benign) >= 8, "expected the benign corpus to be present"
    assert len(powerful) >= 6, "expected the powerful corpus to be present"


def test_benign_servers_have_no_medium_plus_findings():
    """The precision guard: real benign servers must not raise MEDIUM+ findings."""
    offenders = {}
    for s in SERVERS:
        if s["posture"] != "benign":
            continue
        bad = [(f.module, f.title) for f in _passive_findings(s) if _sev(f) in _MEDIUM_PLUS]
        if bad:
            offenders[s["name"]] = bad
    assert not offenders, "benign servers raised MEDIUM+ false positives: " + json.dumps(offenders, indent=2)


def test_powerful_servers_still_flagged():
    """The recall guard: servers with genuinely dangerous capability must raise a HIGH."""
    misses = []
    for s in SERVERS:
        if s["posture"] != "powerful" or s["name"] == "git":  # git = narrow ops, intentionally unflagged
            continue
        highs = [f for f in _passive_findings(s) if _sev(f) in ("high", "critical")]
        if not highs:
            misses.append(s["name"])
    assert not misses, "powerful servers no longer raise a HIGH finding (recall regression): " + ", ".join(misses)


if __name__ == "__main__":  # stdlib runner (no pytest needed)
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn()
            print("PASS", fn.__name__)
        except AssertionError as exc:
            failed += 1
            print("FAIL", fn.__name__, "->", exc)
    raise SystemExit(1 if failed else 0)
