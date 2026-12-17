"""Regression for the exploit.deserial oracle (truncated-header differential).

Recall: it must PROVE a deserializer sink is REACHABLE — a format-valid but truncated pickle header
raises `Ran out of input` while a benign control raises `invalid load key` (two DIFFERENT pickle
error classes), so load_state fires.
Precision: a tool that stores the value as an opaque literal (safe_config) and a pure-reflection tool
(echo) must NOT fire — no deserializer exception type ever leaks, so the differential cannot confirm.

Local stdio fixture (no network); fixture server in tests/corpus. No gadget is sent.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "deserial_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.deserial"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=40)
    return {f.title.split("'")[1] for f in r.findings if f.module == "exploit.deserial"}


def test_deserial_recall_truncated_header_differential():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("deserial_fixture.py not present")
    assert "load_state" in fired, "missed deserialization sink on load_state (fired=%s)" % sorted(fired)


def test_deserial_precision_no_false_positives():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("deserial_fixture.py not present")
    # opaque-literal config store + pure reflection must NOT fire (no deserializer exception leaks)
    for tool in ("safe_config", "echo"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
