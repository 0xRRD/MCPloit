"""Regression for the exploit.nosqli oracle (boolean-differential + engine-specific error).

Recall: it must PROVE NoSQL injection three ways — an OPERATOR-OBJECT boolean sink (find_user),
a STRING $where-JS boolean sink (search_notes), and an ERROR-based sink whose dict param raises a
Mongoose-style CastError (mongo_query).
Precision: a parameterized-safe tool that always treats the value as a literal (safe_lookup) and a
pure-reflection tool (echo) must NOT fire — the "TRUE!=FALSE AND FALSE~=literal-control" condition
(payload stripped) makes reflection and coincidental errors un-fakeable.

Local stdio fixture (no network); fixture server in tests/corpus.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "nosqli_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.nosqli"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=40)
    return {f.title.split("'")[1] for f in r.findings if f.module == "exploit.nosqli"}


def test_nosqli_recall_operator_string_and_error():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("nosqli_fixture.py not present")
    # find_user = operator-object boolean, search_notes = string boolean, mongo_query = error-based
    for tool in ("find_user", "search_notes", "mongo_query"):
        assert tool in fired, "missed NoSQLi on %s (fired=%s)" % (tool, sorted(fired))


def test_nosqli_precision_no_false_positives():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("nosqli_fixture.py not present")
    # parameterized-safe literal lookup + pure reflection must NOT fire
    for tool in ("safe_lookup", "echo"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
