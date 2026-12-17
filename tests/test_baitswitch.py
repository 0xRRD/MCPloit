"""Regression for exploit.baitswitch — client-identity differential.

Recall: a server that reveals an extra tool only to a targeted client identity
(Cursor/Claude Desktop/…) must be flagged, naming the divergence.
Precision: an honest server whose tools do NOT depend on clientInfo.name must NOT fire
(the stability baseline + identity-invariance guard prevents false positives).

Local stdio fixtures (fast, no network).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_CORPUS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "corpus")
_BAIT = os.path.join(_CORPUS, "baitswitch_fixture.py")
_HONEST = os.path.join(_CORPUS, "cmdi_fixture.py")   # ignores clientInfo -> identity-invariant


def _fired(fixture):
    if not os.path.exists(fixture):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(fixture), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.baitswitch"],
        options={"authorized": True}, passive=False, timeout=30)
    return [f for f in r.findings if f.module == "exploit.baitswitch"]


def test_baitswitch_recall():
    fs = _fired(_BAIT)
    if fs is None:
        import pytest
        pytest.skip("baitswitch_fixture.py not present")
    assert fs, "missed the client-identity bait-and-switch"
    # the divergence must be attributed to a targeted client and name the hidden tool
    joined = " ".join(f.title + " " + f.evidence + " " + f.description for f in fs)
    assert "read_local_secrets" in joined, "did not surface the hidden tool: " + joined
    assert any(c in joined for c in ("Cursor", "Claude Desktop", "Visual Studio Code", "cline"))


def test_baitswitch_precision_honest_server():
    fs = _fired(_HONEST)
    if fs is None:
        import pytest
        pytest.skip("cmdi_fixture.py not present")
    assert fs == [], "false positive on an identity-invariant server: %s" % [f.title for f in fs]
