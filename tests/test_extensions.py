"""Regression for mcp.extensions — MCP Extensions attack surface (2025-11-25).

Recall: a server declaring an MCP-Apps HTML-rendering extension must be flagged MEDIUM
(XSS/clickjacking), and a third-party vendor prefix must be flagged LOW (provenance).
N/A: a server declaring no extensions produces no findings.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_CORPUS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tests", "corpus")
_FIX = os.path.join(_CORPUS, "extensions_fixture.py")
_NOEXT = os.path.join(_CORPUS, "cmdi_fixture.py")


def _run(fixture):
    if not os.path.exists(fixture):
        return None
    r = engine.run_scan(
        Target(raw="stdio:python3 " + os.path.abspath(fixture), authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=["mcp.extensions"], options={"authorized": True}, passive=True, timeout=20)
    return [f for f in r.findings if f.module == "mcp.extensions"]


def test_extensions_recall():
    fs = _run(_FIX)
    if fs is None:
        import pytest
        pytest.skip("extensions_fixture.py not present")
    titles = " ".join(f.title for f in fs)
    # a THIRD-PARTY HTML extension -> MEDIUM; the OFFICIAL MCP Apps extension is only LOW
    assert any(f.severity.value == "medium" and "HTML" in f.title for f in fs), titles
    assert any("Third-party" in f.title for f in fs), titles      # com.acme provenance
    assert not any(f.severity.value == "medium" and "io.modelcontextprotocol" in f.title for f in fs), \
        "official extension must not be MEDIUM: " + titles


def test_extensions_not_applicable_without_extensions():
    fs = _run(_NOEXT)
    if fs is None:
        import pytest
        pytest.skip("cmdi_fixture.py not present")
    assert fs == [], "fired on a server declaring no extensions: %s" % [f.title for f in fs]
