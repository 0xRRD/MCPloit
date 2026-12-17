"""state.py — atomic, thread-safe TOFU baseline store (safe under hunt --concurrency)."""
import threading

from mcploit import state


def test_record_or_compare_semantics(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    assert state.record_or_compare("k1", "hashA") == ("new", None)          # first-seen -> record
    assert state.record_or_compare("k1", "hashA") == ("match", "hashA")     # unchanged
    assert state.record_or_compare("k1", "hashB") == ("changed", "hashA")   # differs -> finding, baseline kept
    assert state.record_or_compare("k1", "hashB") == ("changed", "hashA")   # still the ORIGINAL baseline
    assert state.record_or_compare("k1", "hashB", re_pin=True) == ("repinned", "hashA")  # re-pin updates it
    assert state.record_or_compare("k1", "hashB") == ("match", "hashB")     # baseline is now B


def test_record_or_compare_atomic_no_lost_updates(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    n = 50
    errors = []

    def worker(i):
        try:
            v, _ = state.record_or_compare("key-%d" % i, "h-%d" % i)
            assert v == "new"
        except Exception as exc:                       # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    base = state.load_baselines()
    assert len(base) == n                              # NO lost updates under concurrent RMW
    assert all(base["key-%d" % i] == "h-%d" % i for i in range(n))
    assert not list(tmp_path.glob("*.tmp"))            # atomic write left no orphan temp files


def test_record_or_compare_same_key_concurrent(tmp_path, monkeypatch):
    """Contention on the SAME key: exactly one thread records 'new', all others see 'match' — the
    atomic RMW must never double-record or lose the write."""
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    n = 40
    verdicts, lock = [], threading.Lock()

    def worker():
        v, _ = state.record_or_compare("shared", "H")
        with lock:
            verdicts.append(v)

    threads = [threading.Thread(target=worker) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert verdicts.count("new") == 1
    assert verdicts.count("match") == n - 1
    assert state.load_baselines() == {"shared": "H"}
