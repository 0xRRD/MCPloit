"""Continuous hunt->diff (fleet-scale watch) + cross-process store lock.

The stdlib cross-process lock in state.py (context-manager behaviour, best-effort fallback,
and REAL cross-process mutual exclusion via a child process).
Below: the pure asset diff (watch.diff_assets) and the `hunt --watch` fleet loop.
"""
import os
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import audit, cli, state, watch  # noqa: E402
from mcploit.models import DiscoveredTarget, ScanResult, Transport  # noqa: E402
from mcploit.sources import normalize, runner  # noqa: E402

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _dt(host, tools, server):
    return DiscoveredTarget(raw="https://%s/mcp" % host, host=host, port=443,
                            url="https://%s/mcp" % host, transport=Transport.HTTP,
                            source="registry", query="q", confidence="high",
                            raw_hit={"server_card": {"name": server, "tools": [{"name": t} for t in tools]}})


def _fake_collect(cycles):
    """A runner.collect replacement: cycle i persists cycles[i] the REAL way (asset_record+merge)
    with the loop's injected `now`, and returns the DiscoveredTargets — no network."""
    st = {"i": 0}

    def fake(**kw):
        specs = cycles[min(st["i"], len(cycles) - 1)]
        st["i"] += 1
        dts = [_dt(*s) for s in specs]
        state.merge_assets([(normalize.canon_key(d), normalize.asset_record(d)) for d in dts],
                           now=kw.get("now"))
        return dts
    return fake


def _has_os_lock():
    try:
        import fcntl  # noqa: F401
        return True
    except ImportError:
        try:
            import msvcrt  # noqa: F401
            return True
        except ImportError:
            return False


# --------------------------------------------------------------------------- cross-process lock
def test_process_lock_is_a_working_context_manager(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    with state._process_lock():
        pass
    assert os.path.exists(os.path.join(str(tmp_path), state._LOCKFILE))
    # re-acquire proves it was released
    with state._process_lock():
        pass


def test_process_lock_best_effort_when_lockfile_unavailable(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    monkeypatch.setattr(state, "_lock_path", lambda: (_ for _ in ()).throw(OSError("no lockfile")))
    # must NOT raise — falls back to no-lock so a scan never breaks
    with state._process_lock():
        ran = True
    assert ran


def test_store_writes_still_work_under_the_lock(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    r = state.merge_assets([("h.example.com:443/mcp", {"host": "h.example.com"})], now="t0")
    assert r["added"] == 1 and r["total"] == 1
    assert state.record_or_compare("k", "hash1") == ("new", None)
    assert state.mark_confirmed([("h.example.com:443/mcp", True)], now="t1") == 1
    assert state.load_assets()["h.example.com:443/mcp"]["alive"] is True


def test_cross_process_mutual_exclusion(tmp_path, monkeypatch):
    if not _has_os_lock():
        pytest.skip("no stdlib OS file lock (fcntl/msvcrt) on this platform")
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    marker = tmp_path / "locked.marker"
    child_src = (
        "import sys, time\n"
        "sys.path.insert(0, %r)\n"
        "from mcploit import state\n"
        "state._DIR = %r\n"
        "with state._process_lock():\n"
        "    open(%r, 'w').close()\n"
        "    time.sleep(0.6)\n"
    ) % (_REPO, str(tmp_path), str(marker))
    proc = subprocess.Popen([sys.executable, "-c", child_src])
    try:
        # wait until the child actually holds the lock
        deadline = time.time() + 8.0
        while not marker.exists() and time.time() < deadline:
            time.sleep(0.02)
        assert marker.exists(), "child never acquired the lock"
        # now OUR merge must WAIT for the child to release (proves cross-process exclusion)
        t0 = time.time()
        state.merge_assets([("x.example.com:443/mcp", {"host": "x.example.com"})], now="t")
        waited = time.time() - t0
        assert waited >= 0.25, "merge did not wait for the cross-process lock (%.3fs)" % waited
        assert "x.example.com:443/mcp" in state.load_assets()
    finally:
        proc.wait(timeout=10)


def test_process_lock_bounded_timeout_then_best_effort(tmp_path, monkeypatch):
    """A pathological cross-process holder must NOT hang a writer forever: after _PROC_LOCK_TIMEOUT
    the writer proceeds best-effort (last-writer-wins) and the write still lands."""
    if not _has_os_lock():
        pytest.skip("no stdlib OS file lock (fcntl/msvcrt) on this platform")
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    monkeypatch.setattr(state, "_PROC_LOCK_TIMEOUT", 0.4)      # affects only THIS (parent) process
    marker = tmp_path / "held.marker"
    child_src = (
        "import sys, time\n"
        "sys.path.insert(0, %r)\n"
        "from mcploit import state\n"
        "state._DIR = %r\n"
        "with state._process_lock():\n"
        "    open(%r, 'w').close()\n"
        "    time.sleep(60)\n"                                 # hold FAR longer than the parent's timeout
    ) % (_REPO, str(tmp_path), str(marker))
    proc = subprocess.Popen([sys.executable, "-c", child_src])
    try:
        deadline = time.time() + 30
        while not marker.exists() and time.time() < deadline:
            time.sleep(0.02)
        assert marker.exists(), "child never acquired the lock"
        t0 = time.time()
        state.merge_assets([("y.example.com:443/mcp", {"host": "y.example.com"})], now="t")
        waited = time.time() - t0
        assert proc.poll() is None and 0.3 <= waited < 30, "expected bounded-timeout proceed, waited %.3fs" % waited
        assert "y.example.com:443/mcp" in state.load_assets()   # best-effort write still landed
    finally:
        proc.kill()
        proc.wait(timeout=10)


# --------------------------------------------------------------------------- diff_assets (pure)
def test_diff_assets_new_changed_gone_dark():
    before = {
        "a:1": {"fingerprint": {"tools_hash": "h1"}, "last_seen": "t0", "alive": True},
        "b:1": {"fingerprint": {"tools_hash": "h1"}, "last_seen": "t0", "alive": True},
        "d:1": {"fingerprint": {"tools_hash": "h1"}, "last_seen": "t0", "alive": True},   # pre-existing
    }
    after = {
        "a:1": {"fingerprint": {"tools_hash": "h1"}, "last_seen": "NOW", "alive": True},   # re-seen, same
        "b:1": {"fingerprint": {"tools_hash": "h2"}, "last_seen": "NOW", "alive": True},   # CHANGED
        "c:1": {"fingerprint": {"tools_hash": "h9"}, "last_seen": "NOW"},                  # NEW
        "d:1": {"fingerprint": {"tools_hash": "h1"}, "last_seen": "t0", "alive": True},    # GONE-DARK (not re-seen)
    }
    d = watch.diff_assets(before, after, "NOW")
    assert d["new"] == ["c:1"]
    assert d["changed"] == ["b:1"]
    assert d["gone_dark"] == ["d:1"]


def test_diff_assets_stable_store_is_empty():
    store = {"a:1": {"fingerprint": {"tools_hash": "h1"}, "last_seen": "NOW", "alive": True}}
    assert watch.diff_assets(store, store, "NOW") == {"new": [], "changed": [], "gone_dark": []}


def test_diff_assets_new_alive_host_is_not_also_gone_dark():
    after = {"c:1": {"fingerprint": {"tools_hash": "h9"}, "last_seen": "NOW", "alive": True}}
    d = watch.diff_assets({}, after, "NOW")
    assert d["new"] == ["c:1"] and d["gone_dark"] == []


# --------------------------------------------------------------------------- the fleet loop
def test_hunt_watch_once_emits_diff_and_audits(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    monkeypatch.setattr(runner, "collect",
                        _fake_collect([[("a.example.com", ["t1"], "srv"), ("b.example.com", ["t1"], "srv")]]))
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    recs = []
    monkeypatch.setattr(audit, "record", lambda e: recs.append(e) or e)
    rc = cli.main(["hunt", "q", "--watch", "--once"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "cycle 1" in out and "new=2" in out
    assert recs[-1]["command"] == "hunt-watch" and recs[-1]["new"] == 2 and recs[-1]["cycle"] == 1


def test_hunt_watch_two_cycles_detects_new_and_changed(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    cycles = [
        [("a.example.com", ["t1"], "srv"), ("b.example.com", ["t1"], "srv")],
        [("a.example.com", ["t1"], "srv"), ("b.example.com", ["t1", "t2"], "srv"),
         ("c.example.com", ["t1"], "srv")],
    ]
    monkeypatch.setattr(runner, "collect", _fake_collect(cycles))
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    monkeypatch.setattr(audit, "record", lambda e: None)
    rc = cli.main(["hunt", "q", "--watch", "--max-cycles", "2"])
    assert rc == 0
    c2 = [ln for ln in capsys.readouterr().out.splitlines() if "cycle 2" in ln][0]
    assert "new=1" in c2 and "changed=1" in c2


def test_hunt_watch_probe_confirms_only_new_and_changed(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    cycles = [
        [("a.example.com", ["t1"], "srv"), ("b.example.com", ["t1"], "srv")],
        [("a.example.com", ["t1"], "srv"), ("b.example.com", ["t1", "t2"], "srv"),
         ("c.example.com", ["t1"], "srv")],
    ]
    monkeypatch.setattr(runner, "collect", _fake_collect(cycles))
    monkeypatch.setattr(runner, "enrich", lambda cands, scope, **kw: cands)
    seen = []
    monkeypatch.setattr(runner, "confirm",
                        lambda cands, scope, **kw: (seen.append({normalize.canon_key(d) for d in cands})
                                                    or (ScanResult(target="hunt"), 0)))
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    monkeypatch.setattr(audit, "record", lambda e: None)
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("example.com\n", encoding="utf-8")
    rc = cli.main(["hunt", "q", "--watch", "--max-cycles", "2", "--probe",
                   "--authorized", "--scope-file", str(scope_file)])
    assert rc == 0
    assert seen[0] == {"a.example.com:443/mcp", "b.example.com:443/mcp"}       # cycle 1: both new
    assert seen[1] == {"b.example.com:443/mcp", "c.example.com:443/mcp"}       # cycle 2: changed + new only
    assert "a.example.com:443/mcp" not in seen[1]                              # unchanged NOT re-probed


def test_hunt_watch_probe_refused_without_scope_every_cycle(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    monkeypatch.setattr(runner, "collect", _fake_collect([[("a.example.com", ["t1"], "srv")]]))
    called = []
    monkeypatch.setattr(runner, "confirm",
                        lambda *a, **k: called.append(1) or (ScanResult(target="hunt"), 0))
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    monkeypatch.setattr(audit, "record", lambda e: None)
    rc = cli.main(["hunt", "q", "--watch", "--once", "--probe", "--authorized"])  # open ('*') scope
    assert rc == 0
    assert not called, "probe must be refused without a non-wildcard scope"
    assert "requires --scope-file" in capsys.readouterr().err


def test_hunt_watch_survives_a_cycle_error(tmp_path, monkeypatch, capsys):
    """A transient collect/network/store error in ONE cycle is isolated + audited; the daemon
    rolls on to the next cycle instead of dying (the whole point of a continuous watch)."""
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    good = _fake_collect([[("z.example.com", ["t1"], "srv")]])
    st = {"i": 0}

    def flaky(**kw):
        st["i"] += 1
        if st["i"] == 1:
            raise RuntimeError("source boom")     # cycle 1 blows up
        return good(**kw)                          # cycle 2 recovers

    monkeypatch.setattr(runner, "collect", flaky)
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    recs = []
    monkeypatch.setattr(audit, "record", lambda e: recs.append(e) or e)
    rc = cli.main(["hunt", "q", "--watch", "--max-cycles", "2"])
    assert rc == 0                                             # loop did not die on the cycle-1 error
    assert "cycle 1  ERROR" in capsys.readouterr().err        # error surfaced, not swallowed
    assert any(r.get("error") for r in recs)                  # ...and audited
    assert recs[-1].get("new") == 1                           # cycle 2 ran a real diff
    assert "z.example.com:443/mcp" in state.load_assets()     # ...and persisted


# --------------------------------------------------------------------------- stress / stability
def test_hunt_watch_50_cycles_is_stable(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    cycles = [[("h%03d.example.com" % i, ["t"], "srv")] for i in range(50)]   # a fresh host each cycle
    monkeypatch.setattr(runner, "collect", _fake_collect(cycles))
    monkeypatch.setattr(time, "sleep", lambda *_: None)
    monkeypatch.setattr(audit, "record", lambda e: None)
    rc = cli.main(["hunt", "q", "--watch", "--max-cycles", "50"])
    assert rc == 0
    assert len(state.load_assets()) == 50           # all persisted, no corruption over 50 cycles


def test_concurrent_writers_under_locks_no_lost_update(tmp_path, monkeypatch):
    import threading
    monkeypatch.setattr(state, "_DIR", str(tmp_path))

    def worker(i):
        state.merge_assets([("h%03d:443/mcp" % i, {"host": "h%03d" % i})], now="t")

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(30)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(state.load_assets()) == 30           # nested _LOCK+_process_lock: no lost update, no deadlock
