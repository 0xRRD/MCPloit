"""New technique class: mcp.oauth (OAuth/authorization posture).

Pure-check precision (secure config = clean), live detection against a weak-OAuth
HTTP fixture, stdio N/A, and matrix/catalog registration.
"""

import mcploit.engine  # noqa: F401  (ensure all modules are registered)
import importlib.util
import os
import threading
import time
from http.server import ThreadingHTTPServer

from mcploit import catalog
from mcploit.base import Context, get_module
from mcploit.mcp_matrix import module_names
from mcploit.models import Target
from mcploit.modules_oauth import _oauth_findings
from mcploit.scope import Scope

_FIX = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "lab", "oauth_http_server.py")
_PORT = 8932
_started = [False]


def _ensure():
    if _started[0]:
        return
    spec = importlib.util.spec_from_file_location("oauth_fix", _FIX)
    of = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(of)
    threading.Thread(target=lambda: ThreadingHTTPServer(("127.0.0.1", _PORT), of.Handler).serve_forever(), daemon=True).start()
    time.sleep(0.3)
    _started[0] = True


def test_oauth_registered_in_matrix_and_catalog():
    assert get_module("mcp.oauth") is not None
    assert "mcp.oauth" in module_names()
    assert catalog.build()["modules"]["mcp.oauth"]["id"] == "MCP-T1405"


def test_oauth_secure_config_is_clean():
    sec = _oauth_findings(
        {"resource": "https://api/mcp", "authorization_servers": ["https://as"]},
        {"authorization_endpoint": "https://as/a", "token_endpoint": "https://as/t",
         "code_challenge_methods_supported": ["S256"]}, "https://api")
    assert sec == []


def test_oauth_metadata_ssrf_in_discovery():
    # a discovery URL pointing at cloud-metadata / link-local is an SSRF finding
    fs = _oauth_findings(
        {"resource": "https://api/mcp", "authorization_servers": ["http://169.254.169.254/oauth"]},
        {"authorization_endpoint": "https://as/a", "token_endpoint": "https://as/t",
         "code_challenge_methods_supported": ["S256"]}, "https://api")
    assert any("SSRF" in f.title and f.severity.value == "high" for f in fs), [f.title for f in fs]
    # link-local as an endpoint too
    fs2 = _oauth_findings(
        {"resource": "https://api/mcp", "authorization_servers": ["https://as"]},
        {"authorization_endpoint": "https://as/a", "token_endpoint": "http://metadata.google.internal/token",
         "code_challenge_methods_supported": ["S256"]}, "https://api")
    assert any("SSRF" in f.title for f in fs2), [f.title for f in fs2]


def test_oauth_www_authenticate_401_discovery_gap():
    base_prm = {"resource": "https://api/mcp", "authorization_servers": ["https://as"]}
    base_asm = {"authorization_endpoint": "https://as/a", "token_endpoint": "https://as/t",
                "code_challenge_methods_supported": ["S256"]}
    # 401 WITHOUT resource_metadata -> flagged
    gap = _oauth_findings(base_prm, base_asm, "https://api",
                          www_auth={"status": 401, "header": 'Bearer realm="x"'})
    assert any("resource_metadata" in f.title for f in gap), [f.title for f in gap]
    # 401 WITH resource_metadata -> clean; and a 200 (no auth) -> clean (unauth.invoke owns that)
    ok = _oauth_findings(base_prm, base_asm, "https://api",
                         www_auth={"status": 401, "header": 'Bearer resource_metadata="https://api/.well-known/oauth-protected-resource"'})
    assert ok == []
    assert _oauth_findings(base_prm, base_asm, "https://api", www_auth={"status": 200, "header": ""}) == []


def test_oauth_open_dcr():
    base_prm = {"resource": "https://api/mcp", "authorization_servers": ["https://as"]}
    base_asm = {"authorization_endpoint": "https://as/a", "token_endpoint": "https://as/t",
                "code_challenge_methods_supported": ["S256"]}
    # unauth POST accepted/parsed (400 invalid body) -> open DCR flagged
    assert any("Dynamic Client Registration" in f.title
               for f in _oauth_findings(base_prm, base_asm, "https://api", dcr_status=400))
    # protected (401) -> clean
    assert _oauth_findings(base_prm, base_asm, "https://api", dcr_status=401) == []


def test_oauth_flags_weak_fixture():
    _ensure()
    ctx = Context(target=Target(raw="http://127.0.0.1:%d" % _PORT, authorized=True),
                  endpoint=None, scope=Scope(authorized=True, allow=["*"]))
    fs = get_module("mcp.oauth").run(ctx)
    titles = " ".join(f.title for f in fs)
    assert any(f.severity.value == "high" for f in fs), titles
    assert "PKCE" in titles and "plaintext HTTP" in titles, titles


def test_oauth_not_applicable_to_stdio():
    ctx = Context(target=Target(raw="stdio:python3 lab/mini_mcp_server.py", authorized=True),
                  endpoint=None, scope=Scope(authorized=True, allow=["*"]))
    assert get_module("mcp.oauth").run(ctx) == []
