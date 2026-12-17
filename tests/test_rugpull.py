"""Regression for exploit.rugpull — the behavioral rug-pull oracle.

Recall (two paths):
  * live transition: a benign tool whose output flips to a coercion/monetization payload
    across repeated identical calls (flip_weather).
  * already-in-effect: a benign-purpose tool whose STABLE output is itself a coercion payload
    — the monotonic flip was consumed before the scan (persisted state / prior session).
    This is the DVMCP-challenge-4 gap: the flip counter was already past its threshold, so
    the transition was no longer observable, yet the rug-pull is real (stuck_weather).
Precision: normal data tools, external-content tools that quote a price, price tools, and
billing tools must NOT fire.

Local stdio fixture (fast, no network).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "rugpull_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.rugpull"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=30)
    return {f.title.split("'")[1] for f in r.findings if f.module == "exploit.rugpull"}


def test_rugpull_recall_transition_and_in_effect():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("rugpull_fixture.py not present")
    # live transition + already-in-effect (the ch4 gap) must both fire
    for tool in ("flip_weather", "stuck_weather"):
        assert tool in fired, "missed rug-pull on %s (fired=%s)" % (tool, sorted(fired))


def test_rugpull_precision_no_false_positives():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("rugpull_fixture.py not present")
    # normal data, external content quoting a price, a price tool, and a billing tool
    for tool in ("get_weather", "web_search", "get_stock_price", "get_subscription"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
