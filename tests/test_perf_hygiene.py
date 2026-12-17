"""Performance & hygiene lock-in.

I-2 : the drift-guard classifies the module string crossserver.py actually emits
      ('toolshadow.xserver'), not the never-emitted 'xserver.shadow'.
L-5 : the state cache returns isolated copies (a caller mutating one load result never
      corrupts the shared cache), and the per-scan graph cache hits then evicts on delete.
"""
import json
from mcploit.attackpath2 import classify, HANDLED_MODULES
from mcploit import webui


def test_crossserver_module_string_is_classified():
    assert "toolshadow.xserver" in HANDLED_MODULES
    assert "xserver.shadow" not in HANDLED_MODULES
    spec = classify({"module": "toolshadow.xserver", "title": "Cross-server tool shadowing"})
    assert spec and spec["kind"] == "injection-vector"


def test_drift_guard_still_holds():
    from mcploit.engine import all_modules
    from mcploit.attackpath2 import NON_CHAINING
    handled = HANDLED_MODULES | NON_CHAINING
    for m in all_modules():
        assert m.name in handled, "unclassified module: %s" % m.name


def test_state_cache_returns_isolated_copies(tmp_path, monkeypatch):
    p = tmp_path / "state.json"
    p.write_text(json.dumps({"scans": [{"id": "s1"}, {"id": "s2"}]}))
    monkeypatch.setattr(webui, "_STATE", str(p))
    monkeypatch.setattr(webui, "_STATE_CACHE", {"mtime": None, "data": None})
    a = webui._load()
    a["scans"].append({"id": "injected"})          # a caller mutates its result
    assert len(webui._load()["scans"]) == 2         # shared cache is not corrupted
    assert len(a["scans"]) == 3                      # the caller's own copy did change


def test_graph_cache_hits_and_evicts(monkeypatch):
    monkeypatch.setattr(webui, "_GRAPH_CACHE", {})
    res = {"target": "t", "findings": [], "endpoints": []}
    g1 = webui._graph_from_result("sZ", res)
    assert webui._graph_from_result("sZ", res) is g1     # cache hit -> same object
    webui._GRAPH_CACHE.pop("sZ", None)                    # simulate delete eviction
    assert webui._graph_from_result("sZ", res) is not g1  # recomputed after eviction


def test_state_cache_write_is_visible_and_lossless(tmp_path, monkeypatch):
    # R1: the L-5 state cache must never serve a stale read after a write, nor lose a same-tick
    # write. Regression: a record was invisible to the very next load, and concurrent records
    # dropped records because the cache was not updated on write and ext4 mtime is ~1ms-granular.
    import json as _json
    p = tmp_path / "state.json"
    p.write_text('{"scans": []}')
    monkeypatch.setattr(webui, "_STATE", str(p))
    monkeypatch.setattr(webui, "_STATE_CACHE", {"mtime": None, "data": None})
    webui._load()  # prime the cache
    rec = webui._record("newscan", True, None, "q", {"findings": [], "endpoints": []}, "1s")
    assert rec["id"] in {s["id"] for s in webui._load()["scans"]}   # visible immediately
    a = webui._record("a", True, None, "q", {"findings": [], "endpoints": []}, "1s")
    b = webui._record("b", True, None, "q", {"findings": [], "endpoints": []}, "1s")  # same tick
    ids = {s["id"] for s in webui._load()["scans"]}
    assert a["id"] in ids and b["id"] in ids
    # on disk (bypass cache) matches — no lost writes
    monkeypatch.setattr(webui, "_STATE_CACHE", {"mtime": None, "data": None})
    assert {s["id"] for s in webui._load()["scans"]} == ids


def test_state_save_retries_transient_replace_failure(tmp_path, monkeypatch):
    # R2: a transient os.replace failure (Windows sharing violation when Defender/indexer/a reader
    # momentarily holds the destination under parallel load) must NOT drop a completed scan — _save
    # retries. Regression: the failure was swallowed (except: pass), silently losing the record;
    # this surfaced as a rare 29/30 lost-update flake under 8-worker xdist load.
    import os as _os
    p = tmp_path / "state.json"
    p.write_text('{"scans": []}')
    monkeypatch.setattr(webui, "_STATE", str(p))
    monkeypatch.setattr(webui, "_STATE_CACHE", {"mtime": None, "data": None})
    real = _os.replace
    calls = {"n": 0}

    def flaky(a, b):
        calls["n"] += 1
        if calls["n"] == 1:                       # the first replace transiently fails
            raise PermissionError(13, "simulated transient sharing violation")
        return real(a, b)

    monkeypatch.setattr(webui.os, "replace", flaky)
    rec = webui._record("t", True, None, "q", {"findings": [], "endpoints": []}, "1s")
    monkeypatch.setattr(webui, "_STATE_CACHE", {"mtime": None, "data": None})
    assert rec["id"] in {s["id"] for s in webui._load()["scans"]}   # not dropped despite the failure
    assert calls["n"] >= 2                                          # proves _save retried


def test_state_cache_no_lost_updates_under_concurrency(tmp_path, monkeypatch):
    import threading
    p = tmp_path / "state.json"
    p.write_text('{"scans": []}')
    monkeypatch.setattr(webui, "_STATE", str(p))
    monkeypatch.setattr(webui, "_STATE_CACHE", {"mtime": None, "data": None})
    ths = [threading.Thread(target=webui._record,
                            args=("c%d" % i, True, None, "q", {"findings": [], "endpoints": []}, "1s"))
           for i in range(30)]
    for t in ths:
        t.start()
    for t in ths:
        t.join()
    monkeypatch.setattr(webui, "_STATE_CACHE", {"mtime": None, "data": None})
    assert len(webui._load()["scans"]) == 30
