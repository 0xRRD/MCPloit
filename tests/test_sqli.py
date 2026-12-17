"""Regression for the exploit.sqli oracle (error / boolean / time-based).

Recall: it must PROVE SQL injection on a string-concatenating tool both when the DB error
is surfaced (error-based) and when it is swallowed (boolean-differential).
Precision: a parameterized (prepared-statement) tool and a pure-reflection tool must NOT
fire — the boolean payload-strip + control differential make echo un-fakeable.

Local stdio fixture backed by a real in-memory sqlite (fast, no network).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "sqli_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.sqli"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=40)
    return {f.title.split("'")[1] for f in r.findings if f.module == "exploit.sqli"}


def test_sqli_recall_error_and_boolean():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("sqli_fixture.py not present")
    # error-based (get_user, search_products) + boolean-based (find_user_silent, errors swallowed)
    for tool in ("get_user", "search_products", "find_user_silent"):
        assert tool in fired, "missed SQLi on %s (fired=%s)" % (tool, sorted(fired))


def test_sqli_precision_no_false_positives():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("sqli_fixture.py not present")
    # parameterized (safe) and pure-reflection tools must NOT fire
    for tool in ("get_user_safe", "echo"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
