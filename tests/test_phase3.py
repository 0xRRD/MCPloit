"""Engine streaming hook (on_event) used by the SSE live-run endpoint."""
from mcploit import engine
from mcploit.models import Target
from mcploit.scope import Scope


def _scan_with_events(target):
    events = []
    engine.run_scan(Target(raw=target, authorized=True),
                    Scope(authorized=True, allow=["*"]),
                    timeout=25, on_event=lambda k, d: events.append((k, d)))
    return events


def test_on_event_emits_lifecycle():
    ev = _scan_with_events("stdio:python3 lab/mini_mcp_server.py")
    kinds = [k for k, _ in ev]
    assert "discover" in kinds
    assert kinds.count("module-start") == kinds.count("module-done") > 0
    assert "finding" in kinds  # vulnerable fixture yields findings


def test_discover_event_payload():
    ev = _scan_with_events("stdio:python3 lab/mini_mcp_server.py")
    disc = [d for k, d in ev if k == "discover"]
    assert disc and disc[0]["modules"] > 0
    assert set(disc[0]) >= {"endpoints", "tools", "modules"}


def test_finding_events_match_count():
    ev = _scan_with_events("stdio:python3 lab/mini_mcp_server.py")
    n_finding_events = sum(1 for k, _ in ev if k == "finding")
    total = sum(d["n"] for k, d in ev if k == "module-done")
    assert n_finding_events == total


def test_on_event_none_is_noop():
    # default path (no callback) must still work unchanged
    from mcploit import report
    res = engine.run_scan(Target(raw="stdio:python3 lab/mini_mcp_server.py", authorized=True),
                          Scope(authorized=True, allow=["*"]), timeout=25)
    assert res.findings and report.to_json(res)
