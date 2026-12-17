"""Regression for the broadened exploit.cmdinjection oracle.

Recall: it must PROVE OS command injection on benignly-named tools across unquoted,
double-quoted, and single-quoted shell-concatenation sinks (behavior over label).
Precision: it must NOT fire on a non-shell argv sink, a pure-reflection tool, or a
numeric-only tool — the arithmetic canary (token+product) can only appear if a real
shell evaluated it, so reflection of the literal payload cannot cause a false positive.

Uses a local stdio fixture (fast, no network).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "cmdi_fixture.py")


def _fired_tools():
    if not os.path.exists(_FIXTURE):
        return None  # fixture not present in this checkout
    # ensure the fixture's data dir exists (paths are /tmp/docs)
    os.makedirs("/tmp/docs", exist_ok=True)
    open("/tmp/docs/db.txt", "w").write("alpha bravo\n")
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.cmdinjection"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=30)
    return {f.title.split("'")[1] for f in r.findings if f.module == "exploit.cmdinjection"}


def test_cmdinjection_recall_across_quoting_contexts():
    fired = _fired_tools()
    if fired is None:
        import pytest
        pytest.skip("cmdi_fixture.py not present")
    # unquoted, double-quoted, single-quoted (in-band) + run_task (BLIND/time-based)
    for tool in ("get_document", "fetch_note", "lookup_record", "run_task"):
        assert tool in fired, "missed command injection on %s (fired=%s)" % (tool, sorted(fired))


def test_cmdinjection_precision_no_false_positives():
    fired = _fired_tools()
    if fired is None:
        import pytest
        pytest.skip("cmdi_fixture.py not present")
    # argv (no shell), pure reflection, and numeric-only tools must NOT be flagged
    for tool in ("read_file_safe", "echo_back", "add_numbers"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))


# ---- argument / flag injection (exploit.arginjection) ----

_ARGFIX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "tests", "corpus", "arginj_fixture.py")


def _arginj_fired():
    if not os.path.exists(_ARGFIX):
        return None
    os.makedirs("/tmp/docs", exist_ok=True)
    open("/tmp/docs/db.txt", "w").write("alpha bravo\ncharlie\n")
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_ARGFIX), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.arginjection"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=30)
    return {f.title.split("'")[1] for f in r.findings if f.module == "exploit.arginjection"}


def test_arginjection_recall():
    fired = _arginj_fired()
    if fired is None:
        import pytest
        pytest.skip("arginj_fixture.py not present")
    assert "search_lines" in fired, "missed argument injection (fired=%s)" % sorted(fired)


def test_arginjection_precision():
    fired = _arginj_fired()
    if fired is None:
        import pytest
        pytest.skip("arginj_fixture.py not present")
    # `--`-terminated tool and pure-reflection tool must NOT be flagged
    for tool in ("search_lines_safe", "echo_back"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
