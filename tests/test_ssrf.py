"""Regression for the exploit.ssrf out-of-band oracle.

Recall: it must PROVE SSRF on tools that fetch a caller-supplied URL — via a real inbound
callback to the ephemeral MCPloit listener (or the listener's secret body reflected back).
Precision: a tool that merely echoes the URL string (reflection) or takes no URL must NOT
fire — reflection cannot open a socket, so there is no false positive.

Local stdio fixture (fast); the fixture actually fetches over loopback, so no external net.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_FIXTURE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "tests", "corpus", "ssrf_fixture.py")


def _fired():
    if not os.path.exists(_FIXTURE):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(_FIXTURE), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["exploit.ssrf"],
        options={"authorized": True, "exploit": True},
        passive=False, timeout=60)
    # map tool name (last single-quoted token in the title) -> finding
    out = {}
    for f in r.findings:
        if f.module == "exploit.ssrf" and "'" in f.title:
            out[f.title.split("'")[-2]] = f
    return out


def test_ssrf_recall_callback_proven():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("ssrf_fixture.py not present")
    # body-returning, status-only, and cloud fetchers all proven via the OOB callback
    for tool in ("fetch_url", "get_preview", "cloud_fetch"):
        assert tool in fired, "missed SSRF on %s (fired=%s)" % (tool, sorted(fired))


def test_ssrf_metadata_escalation_is_critical():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("ssrf_fixture.py not present")
    # cloud_fetch retrieves live IMDS -> CRITICAL with metadata evidence
    f = fired.get("cloud_fetch")
    assert f is not None and f.severity.value == "critical", \
        "cloud_fetch should escalate to CRITICAL (got %s)" % (f.severity if f else None)
    assert "metadata" in (f.title + f.description).lower()
    # a plain internal fetcher stays HIGH but carries the no-egress-allowlist escalation note
    fu = fired.get("fetch_url")
    assert fu is not None and fu.severity.value == "high"
    assert "egress allowlist" in fu.description.lower()


def test_ssrf_precision_no_reflection_fp():
    fired = _fired()
    if fired is None:
        import pytest
        pytest.skip("ssrf_fixture.py not present")
    # echoing the URL (no fetch) and a non-URL numeric tool must NOT fire
    for tool in ("echo_url", "add_numbers"):
        assert tool not in fired, "false positive on %s (fired=%s)" % (tool, sorted(fired))
