"""Regression for the exploit.xxe oracle (out-of-band callback + bounded internal-entity expansion).

Recall:
  * parse_xml   fires via the OUT-OF-BAND callback (a real request reaches the MCPloit listener).
  * parse_local fires via internal-entity EXPANSION (no network) — the XXE-capable surface.
Precision (must NOT fire):
  * secure_parse — 'DTD is prohibited' (the SECURE signal) must SUPPRESS any finding.
  * echo         — pure reflection ('&ok;' / '<!ENTITY' survive, no socket opened).

Local stdio fixture (no external network beyond our own loopback listener); skips if absent.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "xxe_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.xxe"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=40)
    return {f.title.split("'")[1] for f in r.findings if f.module == "exploit.xxe"}


def test_xxe_recall_out_of_band_and_expansion():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("xxe_fixture.py not present")
    assert "parse_xml" in fired, "missed out-of-band XXE on parse_xml (fired=%s)" % sorted(fired)
    assert "parse_local" in fired, "missed DTD-processing surface on parse_local (fired=%s)" % sorted(fired)


def test_xxe_precision_no_false_positives():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("xxe_fixture.py not present")
    for tool in ("secure_parse", "echo"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
