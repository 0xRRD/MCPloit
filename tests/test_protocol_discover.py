"""Dual-stack initialize(): modern `server/discover` first, legacy handshake
fallback, version-downgrade retry, per-host verdict cache, and a REAL modern/stateless lab server
enumerated discover-first with no session."""
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error

import pytest

import mcploit
from mcploit.mcp import client as mcp_client
from mcploit.mcp.client import MCPClient
from mcploit.mcp.versions import HANDSHAKE_VERSION, LATEST_VERSION

LAB = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(mcploit.__file__))),
                   "lab", "discover_http_server.py")


@pytest.fixture(autouse=True)
def _clear_discover_cache():
    mcp_client._DISCOVER_CACHE.clear()
    yield
    mcp_client._DISCOVER_CACHE.clear()


class FakeHttp:
    """Minimal HTTP-like transport driven by a `script(msg, version) -> response | Exception`."""
    name = "http"

    def __init__(self, url, script):
        self.url = url
        self.script = script
        self.session = None
        self.protocol_version = HANDSHAKE_VERSION
        self.sent = []          # request() methods, in order
        self.notified = []      # notify() methods

    def request(self, msg, tolerate_errors=False):
        self.sent.append(msg.get("method"))
        r = self.script(msg, self.protocol_version)
        if isinstance(r, Exception):
            raise r
        return r

    def notify(self, msg):
        self.notified.append(msg.get("method"))

    def close(self):
        pass


def _discover_ok(mid, version, name="modern"):
    return {"jsonrpc": "2.0", "id": mid, "result": {
        "resultType": "complete", "supportedVersions": [version], "capabilities": {"tools": {}},
        "_meta": {"io.modelcontextprotocol/serverInfo": {"name": name, "version": "1"}},
        "instructions": "hi"}}


def _err(mid, code, message, data=None):
    e = {"code": code, "message": message}
    if data is not None:
        e["data"] = data
    return {"jsonrpc": "2.0", "id": mid, "error": e}


# --- unit: LEGACY-FIRST dual-stack logic via a fake transport --------------------------------

def test_legacy_server_never_probes_discover():
    """The 99% case: a legacy server's initialize succeeds -> ZERO discover probe (byte-identical,
    no overhead). This is the property that fixes the modern-first slowdown."""
    def script(msg, ver):
        if msg["method"] == "initialize":
            assert ver == HANDSHAKE_VERSION
            return {"jsonrpc": "2.0", "id": msg["id"], "result": {
                "protocolVersion": HANDSHAKE_VERSION, "capabilities": {"tools": {}},
                "serverInfo": {"name": "legacy"}}}
        raise AssertionError("legacy server must NOT be probed with " + msg["method"])
    cl = MCPClient(FakeHttp("http://h/mcp", script))
    cl.initialize()
    assert cl.modern is False and cl.server_info["name"] == "legacy"
    assert cl.t.sent == ["initialize"]                          # no discover probe at all
    assert cl.t.notified == ["notifications/initialized"]       # legacy path sends it


def test_modern_server_falls_to_discover_after_initialize_gone():
    """A modern server removed initialize (-32601) -> fall to server/discover, no handshake notify."""
    def script(msg, ver):
        if msg["method"] == "initialize":
            return _err(msg["id"], -32601, "method not found (modern server)")
        if msg["method"] == "server/discover":
            assert ver == LATEST_VERSION
            return _discover_ok(msg["id"], LATEST_VERSION, name="acme")
        raise AssertionError
    cl = MCPClient(FakeHttp("http://h/mcp", script))
    res = cl.initialize()
    assert cl.modern is True and cl.stateless is True
    assert cl.capabilities == {"tools": {}} and cl.server_info["name"] == "acme"
    assert cl.protocol_version == LATEST_VERSION and cl.t.protocol_version == LATEST_VERSION
    assert res["capabilities"] == {"tools": {}}                 # legacy-shaped return for callers
    assert cl.t.sent == ["initialize", "server/discover"]       # legacy-first, then modern fallback
    assert cl.t.notified == []                                  # NO initialized notification on modern


def test_version_downgrade_after_initialize_gone():
    def script(msg, ver):
        if msg["method"] == "initialize":
            return _err(msg["id"], -32601, "nf")
        if ver == LATEST_VERSION:
            return _err(msg["id"], -32000, "UnsupportedProtocolVersionError",
                        data={"supportedVersions": ["2025-11-25"]})
        if ver == "2025-11-25":
            return _discover_ok(msg["id"], "2025-11-25")
        raise AssertionError("unexpected version " + ver)
    cl = MCPClient(FakeHttp("http://h/mcp", script))
    cl.initialize()
    assert cl.modern is True and cl.protocol_version == "2025-11-25"
    assert cl.t.sent == ["initialize", "server/discover", "server/discover"]   # +downgrade retry


def test_non_gone_initialize_error_does_not_probe_discover():
    """An auth/other initialize error is NOT a modern signal -> discover must NOT be attempted."""
    def script(msg, ver):
        if msg["method"] == "initialize":
            return _err(msg["id"], -32001, "unauthorized")      # not a 'method gone' code
        raise AssertionError("must not probe discover on a non-gone error")
    cl = MCPClient(FakeHttp("http://h/mcp", script))
    with pytest.raises(Exception):
        cl.initialize()
    assert cl.t.sent == ["initialize"]                          # discover never attempted


def test_known_modern_host_skips_initialize_on_next_connect():
    """Once a host is known modern, the next connect goes straight to discover (skips dead initialize)."""
    calls = []

    def script(msg, ver):
        calls.append(msg["method"])
        if msg["method"] == "initialize":
            return _err(msg["id"], -32601, "nf")
        return _discover_ok(msg["id"], LATEST_VERSION)
    MCPClient(FakeHttp("http://same/mcp", script)).initialize()   # conn1: initialize(gone) + discover
    MCPClient(FakeHttp("http://same/mcp", script)).initialize()   # conn2: discover only (cached modern)
    assert calls == ["initialize", "server/discover", "server/discover"]
    assert calls.count("initialize") == 1                        # 2nd connect skipped the dead initialize


def test_stdio_transport_is_legacy_only():
    """A non-HTTP transport never falls to the modern path, even if initialize looks 'gone'."""
    class FakeStdio(FakeHttp):
        name = "stdio"

    def script(msg, ver):
        if msg["method"] == "initialize":
            return _err(msg["id"], -32601, "nf")
        raise AssertionError("stdio must not probe server/discover")
    cl = MCPClient(FakeStdio("stdio:x", script))
    with pytest.raises(Exception):
        cl.initialize()
    assert cl.t.sent == ["initialize"]                           # name != http -> no modern fallback


def test_http_401_does_not_probe_discover():
    """A legacy server needing auth (HTTP 401) is NOT a 'method gone' signal -> no discover probe."""
    err = urllib.error.HTTPError("http://h/mcp", 401, "Unauthorized", None, None)

    def script(msg, ver):
        if msg["method"] == "initialize":
            return err
        raise AssertionError("HTTP 401 must not trigger a discover probe")
    cl = MCPClient(FakeHttp("http://h/mcp", script))
    with pytest.raises(urllib.error.HTTPError):
        cl.initialize()
    assert cl.t.sent == ["initialize"]                           # discover never attempted


def test_http_404_on_initialize_falls_to_discover():
    """A modern server 404-ing the removed `initialize` IS a 'method gone' signal -> discover."""
    err = urllib.error.HTTPError("http://h/mcp", 404, "Not Found", None, None)

    def script(msg, ver):
        if msg["method"] == "initialize":
            return err
        if msg["method"] == "server/discover":
            return _discover_ok(msg["id"], LATEST_VERSION)
        raise AssertionError
    cl = MCPClient(FakeHttp("http://h/mcp", script))
    cl.initialize()
    assert cl.modern is True
    assert cl.t.sent == ["initialize", "server/discover"]


def test_concurrent_connects_to_modern_host_are_cache_safe():
    """hunt --concurrency: many threads connecting to the SAME modern host must not corrupt the
    lock-protected per-host cache — all resolve modern, the cache stays consistent, no exceptions."""
    def script(msg, ver):
        if msg["method"] == "initialize":
            return _err(msg["id"], -32601, "nf")
        return _discover_ok(msg["id"], LATEST_VERSION)
    results, errors = [], []

    def worker():
        try:
            cl = MCPClient(FakeHttp("http://shared-modern/mcp", script))
            cl.initialize()
            results.append(cl.modern)
        except Exception as e:                                   # pragma: no cover
            errors.append(e)
    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert results == [True] * 20                                # every thread resolved modern
    assert mcp_client._DISCOVER_CACHE.get("http://shared-modern/mcp") == LATEST_VERSION


# --- integration: a real modern, STATELESS server enumerated discover-first ------------------

def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait(port, timeout=8.0):
    dl = time.time() + timeout
    while time.time() < dl:
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def test_real_modern_stateless_server_enumerated_discover_first():
    from mcploit import discovery
    from mcploit.models import Target
    from mcploit.scope import Scope
    port = _free_port()
    proc = subprocess.Popen([sys.executable, LAB, str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert _wait(port), "modern fixture did not start"
        eps = discovery.discover(Target(raw="http://127.0.0.1:%d/mcp" % port),
                                 scope=Scope(authorized=True, allow=["127.0.0.1"]))
        ep = eps[0]
        assert not ep.capabilities.get("error"), ep.capabilities
        assert any(getattr(t, "name", None) == "echo" for t in ep.tools)   # enumerated the tool
        assert ep.protocol_version == LATEST_VERSION                        # via the modern path
        assert ep.modern is True and ep.stateless is True                  # surfaced on the Endpoint
    finally:
        try:
            proc.terminate()
        except Exception:
            pass
