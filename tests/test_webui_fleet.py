"""Web-UI Fleet routes (items 4/7/8 UI surface): /api/assets (list/clear/forget), /api/correlate,
/api/hunt/rediff.

Locks: the asset store is viewable + prunable from the browser and stays SECRET-FREE (a projection,
never provenance queries / keys / raw_hit); correlate runs the offline analyzer over the store;
re-hunt&diff is scope-gated EXACTLY like probe and returns a fleet diff (new/changed/gone-dark). The
session-autouse conftest isolation redirects state._DIR to a temp, so these never touch ~/.mcploit.
"""
import json
import threading
import urllib.error
import urllib.request

from conftest import free_port, wait_ready
import mcploit.engine  # noqa: F401
from mcploit import state, webui
from mcploit.models import ScanResult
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


def _req(path, method, body=None, key=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Host": "127.0.0.1", "X-MCPloit-Token": webui._TOKEN, "Content-Type": "application/json"}
    if key is not None:
        h["X-AI-Key"] = key
    return urllib.request.urlopen(urllib.request.Request(
        "http://127.0.0.1:%d%s" % (_PORT, path), data=data, method=method, headers=h), timeout=40)


def _fp(tools):
    tools = sorted(tools)
    return {"tools": tools, "tools_hash": state._tools_hash(tools), "server": "srv"}


def test_assets_list_is_secret_free_and_filterable():
    _ensure()
    state.save_assets({
        "https|a.example.com|443": {"host": "a.example.com", "sources": ["registry"], "confidence": "high",
                                    "times_seen": 3, "confirmed": True, "fingerprint": _fp(["x", "y"]),
                                    "provenance": {"registry": {"query": "SECRETDORK"}}},
        "https|b.example.com|443": {"host": "b.example.com", "sources": ["shodan"], "confidence": "low",
                                    "times_seen": 1, "fingerprint": _fp(["z"])},
    })
    data = json.loads(_req("/api/assets", "GET").read())
    assert data["count"] == 2 and data["total"] == 2
    assert {r["key"] for r in data["assets"]} == {"https|a.example.com|443", "https|b.example.com|443"}
    a = [r for r in data["assets"] if r["host"] == "a.example.com"][0]
    assert a["confirmed"] is True and a["tools_count"] == 2 and a["confidence"] == "high"
    # projection is secret-free: no provenance/raw_hit, and the dork query never leaks
    assert "provenance" not in a and "SECRETDORK" not in json.dumps(data)
    # filters
    assert json.loads(_req("/api/assets?source=shodan", "GET").read())["count"] == 1
    d3 = json.loads(_req("/api/assets?host=a.example", "GET").read())
    assert d3["count"] == 1 and d3["assets"][0]["host"] == "a.example.com"


def test_assets_forget_then_clear():
    _ensure()
    state.save_assets({"k1": {"host": "h1.example.com", "sources": ["registry"]},
                       "k2": {"host": "h2.example.com", "sources": ["registry"]}})
    r = json.loads(_req("/api/assets/h1.example.com", "DELETE").read())    # forget by host substring
    assert r["forgot"] == 1 and set(state.load_assets()) == {"k2"}
    r2 = json.loads(_req("/api/assets", "DELETE").read())                  # clear all
    assert r2["cleared"] == 1 and state.load_assets() == {}


def test_correlate_flags_recurring_fingerprint_across_hosts():
    _ensure()
    fp = _fp(["alpha", "beta", "gamma"])   # identical tools_hash on two distinct hosts -> recurring cluster
    state.save_assets({
        "https|a.example.com|443": {"host": "a.example.com", "sources": ["registry"], "alive": True, "fingerprint": fp},
        "https|b.example.com|443": {"host": "b.example.com", "sources": ["registry"], "alive": True, "fingerprint": fp},
    })
    data = json.loads(_req("/api/correlate", "POST", {"min_hosts": 2}).read())
    assert data["assets"] == 2
    findings = data["result"]["findings"]
    assert findings, "correlate found no cluster for two identical-fingerprint hosts"
    assert any((f.get("module") or "").startswith("fleet") for f in findings), findings


def test_correlate_empty_store_returns_no_findings():
    _ensure()
    state.save_assets({})
    data = json.loads(_req("/api/correlate", "POST", {}).read())
    assert data["findings"] == 0 and data["result"]["findings"] == []


def test_rediff_refused_without_allowlisted_scope():
    _ensure()
    old = webui._SCOPE
    try:
        webui._SCOPE = None                                  # disabled
        try:
            _req("/api/hunt/rediff", "POST", {"query": "q"})
            assert False, "rediff must be 403 without an allowlisted scope"
        except urllib.error.HTTPError as e:
            assert e.code == 403
        webui._SCOPE = Scope(authorized=True, allow=["*"])   # unrestricted wildcard
        try:
            _req("/api/hunt/rediff", "POST", {"query": "q"})
            assert False, "rediff must be 403 on an unrestricted ('*') scope"
        except urllib.error.HTTPError as e:
            assert e.code == 403
    finally:
        webui._SCOPE = old


def test_rediff_returns_fleet_diff(monkeypatch):
    _ensure()
    state.save_assets({})                                    # empty 'before'
    from mcploit.sources import normalize, runner
    key = "https|new.example.com|443"

    def fake_collect(**kw):
        # a real collect(persist=True) merges a NEW asset into the store this cycle
        state.save_assets({key: {"host": "new.example.com", "sources": ["registry"],
                                 "last_seen": kw.get("now"), "fingerprint": _fp(["t"])}})
        return [object()]                                    # one opaque candidate

    monkeypatch.setattr(runner, "collect", fake_collect)
    monkeypatch.setattr(normalize, "canon_key", lambda c: key)
    monkeypatch.setattr(runner, "enrich", lambda cands, scope, **kw: cands)
    monkeypatch.setattr(runner, "confirm", lambda cands, scope, **kw: (ScanResult(target="hunt"), 0))
    old = webui._SCOPE
    try:
        webui._SCOPE = Scope(authorized=True, allow=["new.example.com"])
        data = json.loads(_req("/api/hunt/rediff", "POST", {"query": "q"}).read())
        assert {"new", "changed", "gone_dark"} <= set(data["diff"].keys())
        assert data["new"] == 1 and key in data["diff"]["new"]
        assert data["probed"] == 1                            # the one new candidate was confirmed in-scope
    finally:
        webui._SCOPE = old


def test_ai_config_set_get_clear_and_never_echoes_key():
    _ensure()
    try:
        r = json.loads(_req("/api/ai/config", "POST",
                            {"provider": "openai", "model": "gpt-4o-mini", "base": "http://127.0.0.1:9"},
                            key="sk-SECRET-EXPLOIT-KEY").read())
        assert r["configured"] and r["source"] == "session" and r["provider"] == "openai"
        assert "sk-SECRET-EXPLOIT-KEY" not in json.dumps(r) and "key" not in r      # key never echoed
        g = json.loads(_req("/api/ai/config", "GET").read())
        assert g["configured"] and g["source"] == "session" and g["model"] == "gpt-4o-mini"
        assert "sk-SECRET-EXPLOIT-KEY" not in json.dumps(g)                          # GET never echoes it
        # the session key IS threaded into engine options for an AI scan (but never sent to the browser)
        on = webui._ai_scan_opts({"exploit": False, "osv": False, "ai_exploit": True, "ai_allow_remote": False})
        assert on.get("ai_key") == "sk-SECRET-EXPLOIT-KEY" and on.get("ai_provider") == "openai"
        # and it does NOT leak into a scan where the AI tier is off
        off = webui._ai_scan_opts({"exploit": False, "osv": False, "ai_exploit": False, "ai_allow_remote": False})
        assert "ai_key" not in off
    finally:
        _req("/api/ai/config", "DELETE").read()
    assert json.loads(_req("/api/ai/config", "GET").read())["source"] in ("none", "env")
