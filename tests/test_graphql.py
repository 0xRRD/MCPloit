"""Regression for the exploit.graphql oracle (introspection + validator envelope + injection break-out).

Recall:
  * graphql_query fires via introspection success (MEDIUM exposure).
  * gql_proxy fires via an injection break-out (HIGH) even though introspection is disabled.
Precision (must NOT fire):
  * secure_query — a variable-bound (parameterized) sink: GraphQL syntax is an inert literal.
  * echo         — pure (non-JSON) reflection.

Local stdio fixture (no network); fixture server in tests/corpus. Read-only; no mutation sent.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "graphql_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.graphql"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=40)
    return {f.title.split("'")[1] for f in r.findings if f.module == "exploit.graphql"}


def test_graphql_recall_introspection_and_injection():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("graphql_fixture.py not present")
    assert "graphql_query" in fired, "missed introspection exposure on graphql_query (fired=%s)" % sorted(fired)
    assert "gql_proxy" in fired, "missed GraphQL injection on gql_proxy (fired=%s)" % sorted(fired)


def test_graphql_precision_no_false_positives():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("graphql_fixture.py not present")
    for tool in ("secure_query", "echo"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
