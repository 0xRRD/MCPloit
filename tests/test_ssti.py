"""Regression for the exploit.ssti oracle (arithmetic-evaluation + template-error).

Recall: it must PROVE SSTI both on a tool that EVALUATES `{{A*B}}` (arithmetic-differential) and on
a logic-less tool that never computes arithmetic but raises an engine-namespaced parser error
(error-based).
Precision: a literal-echo render tool and a pure-reflection tool must NOT fire — the mandatory
"computed-product present AND literal-expression absent" condition makes reflection un-fakeable.

Local stdio fixture (no network); fixture server in tests/corpus.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "ssti_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.ssti"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=40)
    return {f.title.split("'")[1] for f in r.findings if f.module == "exploit.ssti"}


def test_ssti_recall_arithmetic_and_error():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("ssti_fixture.py not present")
    # render_greeting = arithmetic-evaluation, render_note = logic-less -> engine parser error
    for tool in ("render_greeting", "render_note"):
        assert tool in fired, "missed SSTI on %s (fired=%s)" % (tool, sorted(fired))


def test_ssti_precision_no_false_positives():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("ssti_fixture.py not present")
    # literal-echo render + pure reflection must NOT fire (product never computed / literal present)
    for tool in ("safe_render", "echo"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
