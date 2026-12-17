"""Regression for resource.amplification — denial-of-wallet / unbounded response.

Recall: a tool whose response scales with an uncapped count parameter must be flagged.
Precision: server-side-capped, schema-bounded (maximum), paginated, and no-amount tools must
NOT fire — the finding needs the response to grow with the parameter.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "amplify_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["resource.amplification"], options={"authorized": True}, passive=False, timeout=30)
    return {f.title.split("'")[1] for f in r.findings if f.module == "resource.amplification"}


def test_amplify_recall_unbounded():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("amplify_fixture.py not present")
    assert "list_items" in fired, "missed unbounded scaling (fired=%s)" % sorted(fired)


def test_amplify_precision():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("amplify_fixture.py not present")
    for tool in ("list_capped", "list_maxed", "paginated", "echo"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
