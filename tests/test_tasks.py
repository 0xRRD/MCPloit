"""Regression for mcp.tasks — MCP Tasks security (2025-11-25 feature).

Recall: an insecure Tasks server must be flagged on all three checks — cross-session
task-result theft (CRITICAL), guessable task IDs (HIGH), unauthenticated enumeration (MEDIUM).
Precision: a secure Tasks server (random IDs, ownership-checked, auth'd list) must NOT fire,
and a server without the Tasks capability is N/A (no findings).

Local stdio fixtures (fast, no network). The fixtures share task state via a file so the
cross-session path is observable across separate stdio connections.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_CORPUS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "corpus")
_INSECURE = os.path.join(_CORPUS, "tasks_fixture.py")
_SECURE = os.path.join(_CORPUS, "tasks_secure_fixture.py")
_NONTASKS = os.path.join(_CORPUS, "cmdi_fixture.py")


def _run(fixture, store):
    if not os.path.exists(fixture):
        return None
    try:
        os.remove(store)
    except OSError:
        pass
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(fixture), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["mcp.tasks"], options={"authorized": True}, passive=False, timeout=30)
    return [f for f in r.findings if f.module == "mcp.tasks"]


def test_tasks_recall_insecure_server():
    fs = _run(_INSECURE, "/tmp/mcploit_tasks_insecure_store.json")
    if fs is None:
        import pytest
        pytest.skip("tasks_fixture.py not present")
    sev = {f.severity.value for f in fs}
    titles = " ".join(f.title for f in fs)
    assert "critical" in sev and "Cross-session" in titles, titles           # the killer check
    assert any("Guessable" in f.title for f in fs), titles                    # enabler
    assert any("enumeration" in f.title for f in fs), titles                  # unauth list


def test_tasks_precision_secure_server():
    fs = _run(_SECURE, "/tmp/mcploit_tasks_secure_store.json")
    if fs is None:
        import pytest
        pytest.skip("tasks_secure_fixture.py not present")
    assert fs == [], "false positive on a secure Tasks server: %s" % [f.title for f in fs]


def test_tasks_not_applicable_without_capability():
    fs = _run(_NONTASKS, "/tmp/_unused_store.json")
    if fs is None:
        import pytest
        pytest.skip("cmdi_fixture.py not present")
    assert fs == [], "fired on a server without the Tasks capability: %s" % [f.title for f in fs]
