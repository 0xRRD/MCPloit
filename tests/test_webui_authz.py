"""G1 regression: the web UI must NOT issue active operations against arbitrary
NETWORK targets without operator authorization (the audit's HIGH finding).

stdio targets (local launches) stay allowed for parity with the CLI; http(s)
targets require `serve --authorized` + an allowlist that contains the target.
"""
import json
import threading
import urllib.error
import urllib.request

from conftest import free_port, wait_ready
import mcploit.engine  # noqa: F401
from mcploit import webui
from mcploit.scope import Scope

_PORT = free_port()
_started = [False]


def _ensure():
    if _started[0]:
        return
    # started WITHOUT an operator scope -> active network ops must be denied
    threading.Thread(target=lambda: webui.serve(host="127.0.0.1", port=_PORT, open_browser=False, scope=None),
                     daemon=True).start()
    wait_ready(_PORT)
    _started[0] = True


def _post(path, body):
    return urllib.request.urlopen(urllib.request.Request(
        "http://127.0.0.1:%d%s" % (_PORT, path),
        data=json.dumps(body).encode(), method="POST",
        headers={"Host": "127.0.0.1", "X-MCPloit-Token": webui._TOKEN, "Content-Type": "application/json"}),
        timeout=40)


def test_active_scope_helper_gates_network_only():
    assert webui._active_scope("python3 server.py", stdio=True) is not None      # local launch ok
    old = webui._SCOPE
    try:
        webui._SCOPE = None
        assert webui._active_scope("http://10.1.2.3/sse", stdio=False) is None   # no operator scope -> deny
        webui._SCOPE = Scope(authorized=True, allow=["10.1.2.3"])
        assert webui._active_scope("http://10.1.2.3/sse", stdio=False) is not None  # allowlisted -> allow
        assert webui._active_scope("http://8.8.8.8/sse", stdio=False) is None    # not in allowlist -> deny
    finally:
        webui._SCOPE = old


def test_network_scan_denied_without_authorization():
    _ensure()
    try:
        _post("/api/scans", {"target": "http://evil.example.com/sse", "stdio": False})
        assert False, "network scan must be 403 without operator authorization"
    except urllib.error.HTTPError as e:
        assert e.code == 403


def test_bola_confirm_denied_without_authorization():
    _ensure()
    try:
        _post("/api/authz/confirm", {"url": "http://evil.example.com/mcp", "tool": "get_doc",
                                     "param": "id", "value": "1"})
        assert False, "credentialed BOLA confirm must be 403 without operator authorization"
    except urllib.error.HTTPError as e:
        assert e.code == 403


def test_stdio_scan_still_allowed():
    _ensure()
    r = _post("/api/scans", {"target": "python3 lab/mini_mcp_server.py", "stdio": True, "profile": "quick"})
    assert r.status == 200
