"""End-to-end test of the two-identity BOLA confirmation against a real (local,
vulnerable) HTTP MCP fixture. Closes the gap where confirm_bola's I/O path was
only verified by logic, never against a live server."""
import importlib.util
import os
import threading
from http.server import ThreadingHTTPServer

from conftest import free_port, wait_ready
from mcploit import modules_authz

_FIX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lab", "bola_http_server.py")
_PORT = free_port()
_URL = "http://127.0.0.1:%d/mcp" % _PORT
_A = {"Authorization": "Bearer A"}
_B = {"Authorization": "Bearer B"}
_started = [False]


def _ensure():
    if _started[0]:
        return
    spec = importlib.util.spec_from_file_location("bola_fix", _FIX)
    fix = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fix)
    httpd = ThreadingHTTPServer(("127.0.0.1", _PORT), fix.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    wait_ready(_PORT)
    _started[0] = True


def test_bola_confirmed_on_vulnerable_tool():
    _ensure()
    r = modules_authz.confirm_bola(_URL, "get_user_info", "user_id", "1001", _A, _B)
    assert r["a_ok"] and r["b_ok"]
    assert r["confirmed"] is True and r["verdict"] == "BOLA confirmed"


def test_authorized_on_ownership_enforced_tool():
    _ensure()
    r = modules_authz.confirm_bola(_URL, "get_user_secure", "user_id", "1001", _A, _B)
    # A owns 1001 (gets the object); B does not (denied) -> responses differ -> authorized
    assert r["confirmed"] is False and r["verdict"] == "authorized"


def test_authorized_via_iserror_denial():
    """Denial signalled by the MCP tool-result isError flag must read as 'authorized' (layer 3)."""
    _ensure()
    r = modules_authz.confirm_bola(_URL, "get_user_iserror", "user_id", "1001", _A, _B)
    assert r["a_ok"] is True and r["b_ok"] is False
    assert r["confirmed"] is False and r["verdict"] == "authorized"


def test_authorized_via_http_403_denial():
    """Denial at the HTTP transport (403) must read as 'authorized', not raise (layer 1)."""
    _ensure()
    r = modules_authz.confirm_bola(_URL, "get_user_http403", "user_id", "1001", _A, _B)
    assert r["a_ok"] is True and r["b_ok"] is False
    assert r["confirmed"] is False and r["verdict"] == "authorized"
