"""Regression for the exploit.ldap oracle (3-way boolean differential + LDAP-namespaced parse error).

Recall: directory_search fires — a bare '*' returns all entries while a specific literal and the
RFC-4515-escaped twin '\\2a' return none (boolean-differential), and ')(' raises 'Bad search filter'.
Precision: safe_search (escapes input first -> no divergence, no error) and echo (pure reflection)
must NOT fire.

Local stdio fixture (no network); fixture server in tests/corpus. No writes/binds are sent.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "ldap_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.ldap"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=40)
    return {f.title.split("'")[1] for f in r.findings if f.module == "exploit.ldap"}


def test_ldap_recall_boolean_and_error_differential():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("ldap_fixture.py not present")
    assert "directory_search" in fired, "missed LDAP injection on directory_search (fired=%s)" % sorted(fired)


def test_ldap_precision_no_false_positives():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("ldap_fixture.py not present")
    for tool in ("safe_search", "echo"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
