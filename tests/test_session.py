"""Regression for mcp.session — predictable Mcp-Session-Id detection.

Recall: a Streamable-HTTP server that assigns sequential session IDs must be flagged (live).
Precision: the predictability heuristic must NOT flag high-entropy random IDs.
N/A: stdio targets (no session ID) produce no findings.
"""
import importlib.util
import os
import sys
import threading
import time
import uuid
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import mcploit.engine  # noqa: E402,F401
from mcploit.base import get_module  # noqa: E402
from mcploit.models import Target  # noqa: E402
from mcploit.modules_session import _predictable  # noqa: E402
from mcploit.scope import Scope  # noqa: E402

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_FIX = os.path.join(_REPO, "lab", "session_http_server.py")
_PORT = 8934
_started = [False]


def _ensure():
    if _started[0]:
        return
    spec = importlib.util.spec_from_file_location("session_fix", _FIX)
    sf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sf)
    threading.Thread(target=lambda: ThreadingHTTPServer(("127.0.0.1", _PORT), sf.Handler).serve_forever(), daemon=True).start()
    time.sleep(0.3)
    _started[0] = True


def test_predictable_heuristic():
    # sequential counter -> flagged; a fixed prefix + counter -> flagged; random UUIDs -> clean
    assert _predictable(["1", "2", "3", "4"])
    assert _predictable(["sess-1", "sess-2", "sess-3"])
    assert _predictable([uuid.uuid4().hex for _ in range(4)]) is None
    assert _predictable(["A" + uuid.uuid4().hex for _ in range(4)]) is None


def test_session_recall_sequential_ids():
    if not os.path.exists(_FIX):
        import pytest
        pytest.skip("session_http_server.py not present")
    _ensure()
    from mcploit.base import Context
    ctx = Context(target=Target(raw="http://127.0.0.1:%d" % _PORT, authorized=True),
                  endpoint=None, scope=Scope(authorized=True, allow=["*"]))
    # give the module a live endpoint via a lightweight scan
    r = mcploit.engine.run_scan(Target(raw="http://127.0.0.1:%d" % _PORT, authorized=True),
                                Scope(authorized=True, allow=["*"]), modules=["mcp.session"],
                                options={"authorized": True}, passive=False, timeout=20)
    fs = [f for f in r.findings if f.module == "mcp.session"]
    assert fs and fs[0].severity.value == "high", [f.title for f in fs]
    assert "session" in fs[0].title.lower()


def test_session_not_applicable_to_stdio():
    r = mcploit.engine.run_scan(
        Target(raw="stdio:python3 " + os.path.join(_REPO, "tests", "corpus", "cmdi_fixture.py"), authorized=True),
        Scope(authorized=True, allow=["*"]), modules=["mcp.session"],
        options={"authorized": True}, passive=False, timeout=20)
    assert [f for f in r.findings if f.module == "mcp.session"] == []
