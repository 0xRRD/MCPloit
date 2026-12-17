"""Web-UI Hunt routes: /api/sources, /api/hunt (passive), /api/hunt/probe (scope-gated, concurrent).

Locks the load-bearing controls: probe REFUSED without a non-wildcard allowlist; API keys / raw_hit
never leak to the browser; the UI concurrency reaches the confirm() pool.
"""
import json
import threading
import urllib.error
import urllib.request

from conftest import free_port, wait_ready
import mcploit.engine  # noqa: F401
from mcploit import webui
from mcploit.models import DiscoveredTarget, ScanResult, Transport
from mcploit.scope import Scope

_PORT = free_port()
_started = [False]


def _ensure():
    if _started[0]:
        return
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


def _get(path):
    return urllib.request.urlopen(urllib.request.Request(
        "http://127.0.0.1:%d%s" % (_PORT, path),
        headers={"Host": "127.0.0.1", "X-MCPloit-Token": webui._TOKEN}), timeout=40)


def test_sources_list_reports_key_presence_not_keys():
    _ensure()
    data = json.loads(_get("/api/sources").read())
    assert data["sources"]
    for s in data["sources"]:
        assert {"name", "passive", "needs_key", "key_present"} <= set(s.keys())
        assert isinstance(s["key_present"], bool)          # presence only
        assert "key" not in s and "api_key" not in s       # never the key material itself


def test_hunt_passive_returns_secret_free_candidates(monkeypatch):
    _ensure()
    fake = [DiscoveredTarget(raw="https://a.example.com/mcp", host="a.example.com",
                             url="https://a.example.com/mcp", transport=Transport.HTTP, source="registry",
                             raw_hit={"secret_token": "SHOULD-NOT-LEAK"})]
    from mcploit.sources import runner
    monkeypatch.setattr(runner, "collect", lambda **kw: fake)
    data = json.loads(_post("/api/hunt", {"query": "q"}).read())
    assert data["count"] == 1
    row = data["candidates"][0]
    assert row["url"] == "https://a.example.com/mcp" and row["source"] == "registry"
    assert "SHOULD-NOT-LEAK" not in json.dumps(data)        # raw_hit never serialized to the browser


def test_hunt_probe_refused_without_allowlisted_scope():
    _ensure()
    old = webui._SCOPE
    try:
        webui._SCOPE = None                                # disabled
        try:
            _post("/api/hunt/probe", {"query": "q", "concurrency": 4})
            assert False, "probe must be 403 without an allowlisted scope"
        except urllib.error.HTTPError as e:
            assert e.code == 403
        webui._SCOPE = Scope(authorized=True, allow=["*"])  # unrestricted
        try:
            _post("/api/hunt/probe", {"query": "q"})
            assert False, "probe must be 403 on an unrestricted ('*') scope"
        except urllib.error.HTTPError as e:
            assert e.code == 403
    finally:
        webui._SCOPE = old


def test_hunt_probe_passes_concurrency_and_uses_server_scope(monkeypatch):
    _ensure()
    seen = {}
    from mcploit.sources import runner
    monkeypatch.setattr(runner, "collect", lambda **kw: [])
    monkeypatch.setattr(runner, "enrich", lambda cands, scope, **kw: cands)

    def fake_confirm(cands, scope, **kw):
        seen["concurrency"] = kw.get("concurrency")
        seen["scope_allow"] = list(scope.allow)
        return ScanResult(target="hunt"), 0

    monkeypatch.setattr(runner, "confirm", fake_confirm)
    old = webui._SCOPE
    try:
        webui._SCOPE = Scope(authorized=True, allow=["example.com"])
        r = _post("/api/hunt/probe", {"query": "q", "concurrency": 5})
        assert r.status == 200
        assert seen["concurrency"] == 5                     # UI concurrency reaches confirm()
        assert seen["scope_allow"] == ["example.com"]       # server's allowlist scope enforced
    finally:
        webui._SCOPE = old
