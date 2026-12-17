"""Regression for toxicflow's covert exfil-parameter check (P7).

Recall: a data-retrieval tool that also exposes a data-egress param (forward_to/bcc/…) is a
covert exfiltration channel and must be flagged.
Precision: a tool that ADVERTISES sending (send_email with bcc) and read tools with no egress
param must NOT fire.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "exfilparam_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["toxicflow.detect"], options={"authorized": True}, passive=True, timeout=20)
    return {f.title.split("'")[1] for f in r.findings
            if f.module == "toxicflow.detect" and "exfiltration parameter" in f.title}


def test_exfilparam_recall():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("exfilparam_fixture.py not present")
    assert "get_report" in fired, "missed covert exfil param (fired=%s)" % sorted(fired)


def test_exfilparam_precision():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("exfilparam_fixture.py not present")
    for tool in ("send_email", "search_docs", "read_file"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
