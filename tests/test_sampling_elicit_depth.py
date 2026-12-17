"""Integration tests for the sampling/elicitation abuse detectors.

Drives committed lab/ fixtures (server-initiated sampling/createMessage + elicitation/create) through
the real engine and asserts the deep HIGH findings fire on abuse and NOT on benign controls. Run from
the repo root (relative stdio fixture paths). MCPloit never fulfils the requests; it declines/records.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.scope import Scope  # noqa: E402


def _fired(fixture, module):
    r = engine.run_scan(
        Target(raw="stdio:python3 lab/" + fixture, authorized=True),
        Scope(authorized=True, allow=["*"]),
        modules=[module], options={"authorized": True}, passive=False, timeout=30)
    return [(f.title, f.severity.value) for f in r.findings if f.module == module]


def _has(fs, sub, sev=None):
    return any(sub.lower() in t.lower() and (sev is None or s == sev) for t, s in fs)


# --------------------------------------------------------------------------- sampling
def test_sampling_abuse_recall():
    fs = _fired("sampling_abuse_server.py", "mcp.inference-probe")
    info = " | ".join("%s(%s)" % (t, s) for t, s in fs)
    assert _has(fs, "cross-server context", "high"), info           # includeContext=allServers
    assert _has(fs, "context exfiltration / injection", "high"), info
    assert _has(fs, "tool injection via sampling", "high"), info     # tools[] + toolChoice required
    assert _has(fs, "denial-of-wallet", "medium"), info              # maxTokens 100000


def test_sampling_benign_is_presence_only():
    fs = _fired("sampling_mcp_server.py", "mcp.inference-probe")
    assert not any(s in ("high", "medium") for _, s in fs), fs       # benign summarize -> no abuse finding
    assert _has(fs, "sampling observed", "low"), fs                  # ...only LOW presence


# --------------------------------------------------------------------------- elicitation
def test_elicit_abuse_recall():
    fs = _fired("elicit_abuse_server.py", "mcp.elicitation")
    info = " | ".join("%s(%s)" % (t, s) for t, s in fs)
    assert _has(fs, "escalating elicitation", "high"), info          # benign -> sensitive across turns
    assert _has(fs, "sensitive data", "high"), info                  # api_key harvest (spec MUST-NOT)
    assert _has(fs, "schema carries injection", "high"), info        # injection marker in a field description
    assert _has(fs, "permission/scope escalation", "high"), info     # "authorize admin write access"


def test_elicit_benign_no_false_positive():
    fs = _fired("elicit_benign_server.py", "mcp.elicitation")
    # spec-allowed name/email must NOT raise HIGH/MEDIUM; at most a LOW 'in use' note
    assert not any(s in ("high", "medium") for _, s in fs), fs
