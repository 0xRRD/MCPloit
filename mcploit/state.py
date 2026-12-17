"""TOFU baseline store for rug-pull detection (stdlib json + sha256).

Concurrency: all writers use an atomic temp-file + ``os.replace`` (same-filesystem rename); every
read-modify-write path (``record_or_compare``, ``merge_assets``, ``mark_confirmed``) holds the thread
``_LOCK`` so parallel scans (``hunt --concurrency > 1``) never lose an update or tear the file, AND a
best-effort cross-PROCESS ``_process_lock`` (stdlib flock/msvcrt) so a continuous ``hunt --watch``
daemon and any concurrent ``mcploit`` process cannot lose an update either.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import sys
import threading
import time
import uuid
from datetime import datetime, timezone

_DIR = os.path.expanduser("~/.mcploit/state")
_LOCK = threading.Lock()
_LOCKFILE = ".state.lock"
_PROC_LOCK_TIMEOUT = 10.0   # bounded wait, then proceed best-effort (a live RMW is ms; a dead
#                             holder auto-releases its flock/msvcrt lock, so this only ever bites
#                             a pathological multi-second holder — never a normal write).


def _path() -> str:
    os.makedirs(_DIR, exist_ok=True)
    return os.path.join(_DIR, "baselines.json")


def _atomic_write(path: str, obj) -> None:
    """Write JSON atomically: a uniquely-named temp file in the SAME dir + ``os.replace``.
    Best-effort — a failure is swallowed exactly as the previous direct write was."""
    tmp = path + "." + uuid.uuid4().hex[:8] + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(obj, f, indent=2)
            f.flush()
            os.fsync(f.fileno())   # durability: survive a crash between write and replace
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except Exception:
            pass


def _lock_path() -> str:
    os.makedirs(_DIR, exist_ok=True)
    return os.path.join(_DIR, _LOCKFILE)


@contextlib.contextmanager
def _process_lock():
    """Cross-PROCESS exclusive lock over the state dir (assets.json + baselines.json read-modify-write),
    so a continuous ``hunt --watch`` daemon and any concurrent ``mcploit`` process cannot lose an update.
    Stdlib only — ``fcntl.flock`` (POSIX) / ``msvcrt.locking``
    (Windows), a ``.state.lock`` sidecar in ``_DIR``. Held INSIDE the thread ``_LOCK`` (which already
    serializes intra-process), so the file lock is contended only ACROSS processes.

    Best-effort by contract: if locking is unavailable (no fcntl/msvcrt) or errors, it yields WITHOUT a
    lock — falling back to the previous thread-lock-only + last-writer-wins behaviour rather than ever
    breaking a scan. Acquisition is non-blocking with a bounded retry (``_PROC_LOCK_TIMEOUT``); on
    timeout it proceeds best-effort. Both flock and msvcrt locks auto-release on process death, so a
    crashed holder never leaves a stale lock."""
    fd = None
    try:
        fd = open(_lock_path(), "a+")
    except Exception:
        yield
        return
    acquire = release = None
    try:
        import fcntl
        def acquire():
            fcntl.flock(fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        def release():
            fcntl.flock(fd.fileno(), fcntl.LOCK_UN)
    except ImportError:
        try:
            import msvcrt
            def acquire():
                fd.seek(0)
                msvcrt.locking(fd.fileno(), msvcrt.LK_NBLCK, 1)
            def release():
                fd.seek(0)
                msvcrt.locking(fd.fileno(), msvcrt.LK_UNLCK, 1)
        except ImportError:
            acquire = release = None
    if acquire is None:                     # no OS lock primitive -> best-effort, no lock
        try:
            yield
        finally:
            _close_quietly(fd)
        return
    locked = False
    deadline = time.time() + _PROC_LOCK_TIMEOUT
    while True:
        try:
            acquire()
            locked = True
            break
        except OSError:
            if time.time() >= deadline:
                sys.stderr.write("mcploit: state lock busy >%.0fs; proceeding best-effort\n"
                                 % _PROC_LOCK_TIMEOUT)
                break
            time.sleep(0.05)
    try:
        yield
    finally:
        if locked:
            try:
                release()
            except Exception:
                pass
        _close_quietly(fd)


def _close_quietly(fd) -> None:
    try:
        fd.close()
    except Exception:
        pass


def load_baselines() -> dict:
    try:
        with open(_path(), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_baselines(b: dict) -> None:
    _atomic_write(_path(), b)


def record_or_compare(key: str, h: str, re_pin: bool = False):
    """Atomic TOFU under the process lock. Returns ``(verdict, prev_hash)`` where verdict is one of:
      ``'new'``      — key was absent; baseline recorded (prev is None).
      ``'match'``    — key present, hash unchanged.
      ``'changed'``  — key present, hash DIFFERS (caller emits the rug-pull finding using prev).
      ``'repinned'`` — changed, but ``re_pin=True`` so the baseline was updated (no finding).
    Preserves the exact semantics of the previous inline load->check->save, made atomic so
    concurrent scans of different endpoints can't lose each other's baseline writes."""
    with _LOCK, _process_lock():
        base = load_baselines()
        prev = base.get(key)
        if prev is None:
            base[key] = h
            save_baselines(base)
            return "new", None
        if prev == h:
            return "match", prev
        if re_pin:
            base[key] = h
            save_baselines(base)
            return "repinned", prev
        return "changed", prev


def _cursors_path() -> str:
    os.makedirs(_DIR, exist_ok=True)
    return os.path.join(_DIR, "source_cursors.json")


def load_cursors() -> dict:
    """Per-source incremental-sync cursors, e.g. {'registry': {'updated_since': '<iso>'}}."""
    try:
        with open(_cursors_path(), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_cursors(c: dict) -> None:
    _atomic_write(_cursors_path(), c)


# ---------------------------------------------------------------------------
# Persistent asset store — the OSINT inventory of candidate MCP servers,
# keyed by canonical host+path (== the runner dedupe key). Candidates only, NEVER
# secrets: the caller passes a pre-projected, sanitized, secret-free record (see
# sources.normalize.asset_record), so this layer stays a pure store with zero
# knowledge of the source layer (no import cycle).
# ---------------------------------------------------------------------------
_ASSETS_VERSION = 1
_CONF_RANK = {"low": 0, "medium": 1, "high": 2}
_MAX_ASSETS = 50000   # hard bound: a noisy/poisoned source (× a future continuous watch) can't grow
                      # the store without limit; over-cap merges evict the least-recently-seen (logged).


def _assets_path() -> str:
    os.makedirs(_DIR, exist_ok=True)
    return os.path.join(_DIR, "assets.json")


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat()


def _backup_corrupt(path: str) -> None:
    """A corrupt store is a RECOVERY event, never silent data loss: move it aside under a unique
    name so it's preserved and the store self-heals on the next write. Best-effort."""
    sidecar = path + ".corrupt-" + uuid.uuid4().hex[:8]
    try:
        os.replace(path, sidecar)
        sys.stderr.write("  [warn] asset store %s was corrupt; backed up to %s, starting fresh\n"
                         % (os.path.basename(path), os.path.basename(sidecar)))
    except Exception:
        pass


def _read_envelope():
    """Returns (version:int, assets:dict). Missing file -> (current, {}). Corrupt JSON -> the bad
    file is BACKED UP (never silently discarded) then (current, {}). Wrong shape -> (current, {})."""
    path = _assets_path()
    try:
        with open(path, encoding="utf-8") as f:
            raw = f.read()
    except FileNotFoundError:
        return _ASSETS_VERSION, {}
    except Exception:
        return _ASSETS_VERSION, {}
    try:
        doc = json.loads(raw)
    except Exception:
        _backup_corrupt(path)
        return _ASSETS_VERSION, {}
    if isinstance(doc, dict) and isinstance(doc.get("assets"), dict):
        ver = doc.get("version")
        return (ver if isinstance(ver, int) else _ASSETS_VERSION), doc["assets"]
    return _ASSETS_VERSION, {}


def load_assets() -> dict:
    """The asset inventory as a bare {canon_key: record} map ({} on missing/unreadable). Fail-soft
    like load_baselines; a corrupt file is preserved (see _backup_corrupt), not lost."""
    return _read_envelope()[1]


def save_assets(assets: dict) -> None:
    """Persist the asset map inside a {version, assets} envelope, keys sorted for stable,
    diff-friendly output, atomically."""
    ordered = {k: assets[k] for k in sorted(assets)}
    _atomic_write(_assets_path(), {"version": _ASSETS_VERSION, "assets": ordered})


def _tools_hash(tools) -> str:
    return hashlib.sha256("\n".join(tools).encode()).hexdigest()[:12]


def _norm_fingerprint(fp: dict) -> dict:
    """Store shape for an advertised fingerprint: sorted/deduped tool names + a stable set-hash."""
    tools = sorted({t for t in (fp.get("tools") or []) if t})
    out = {"tools": tools, "tools_hash": _tools_hash(tools)}
    if fp.get("server"):
        out["server"] = fp["server"]
    return out


def _merge_fingerprint(existing: dict, fp: dict) -> None:
    cur = existing.get("fingerprint")
    if not cur:
        existing["fingerprint"] = _norm_fingerprint(fp)
        return
    if fp.get("server") and not cur.get("server"):
        cur["server"] = fp["server"]
    tools = sorted(set(cur.get("tools") or []) | {t for t in (fp.get("tools") or []) if t})
    cur["tools"] = tools
    cur["tools_hash"] = _tools_hash(tools)


def _touch_provenance(prov: dict, sources, query, now: str) -> None:
    """Per-source sighting: first_seen immutable, last_seen advances, count increments, latest
    non-empty query kept. Gives fleet correlation the provenance-weighting substrate (who saw it, when, how)."""
    for s in sources or []:
        p = prov.get(s)
        if p is None:
            prov[s] = {"first_seen": now, "last_seen": now, "count": 1, "query": query or ""}
        else:
            p["last_seen"] = now
            p["count"] = int(p.get("count", 1)) + 1
            if query:
                p["query"] = query


def _new_asset(rec: dict, now: str) -> dict:
    """First sighting: identity + provenance + advertised fingerprint + timestamps. Built explicitly
    (not a blind copy) so the transient `query` lives only inside provenance, not at the top level."""
    a = {
        "host": rec.get("host"),
        "port": rec.get("port"),
        "url": rec.get("url"),
        "transport": rec.get("transport"),
        "confidence": rec.get("confidence", "medium"),
        "sources": list(rec.get("sources") or []),
        "provenance": {},
        "first_seen": now,
        "last_seen": now,
        "times_seen": 1,
    }
    _touch_provenance(a["provenance"], rec.get("sources"), rec.get("query"), now)
    if rec.get("fingerprint"):
        a["fingerprint"] = _norm_fingerprint(rec["fingerprint"])
    return a


def _merge_one(existing: dict, rec: dict, now: str) -> None:
    """Union a fresh sighting into an existing asset IN PLACE (so a newer build's unknown fields
    survive). first_seen immutable; last_seen/times_seen advance; sources union (order-stable);
    confidence upgrades; identity fills only if absent; provenance + fingerprint accumulate."""
    existing["last_seen"] = now
    existing["times_seen"] = int(existing.get("times_seen", 1)) + 1
    ex_sources = existing.get("sources") or []
    for s in rec.get("sources") or []:
        if s and s not in ex_sources:
            ex_sources.append(s)
    existing["sources"] = ex_sources
    if _CONF_RANK.get(rec.get("confidence"), -1) > _CONF_RANK.get(existing.get("confidence"), -1):
        existing["confidence"] = rec["confidence"]
    for f in ("host", "port", "url", "transport"):
        if not existing.get(f) and rec.get(f):
            existing[f] = rec[f]
    _touch_provenance(existing.setdefault("provenance", {}), rec.get("sources"), rec.get("query"), now)
    if rec.get("fingerprint"):
        _merge_fingerprint(existing, rec["fingerprint"])


def _evict(store: dict) -> int:
    """Bound the store to _MAX_ASSETS by dropping the least-recently-seen entries. Returns the
    number evicted (0 if under cap). Never silent — the caller surfaces the count."""
    over = len(store) - _MAX_ASSETS
    if over <= 0:
        return 0
    victims = sorted(store, key=lambda k: store[k].get("last_seen") or "")[:over]
    for k in victims:
        del store[k]
    return over


def merge_assets(records, now: str | None = None) -> dict:
    """Merge a batch of (canon_key, projection) sightings into the store under the process lock
    (load -> merge -> save ONCE). Returns {'added','updated','total','evicted'}. `now` is injectable
    (tests pass a fixed ISO string); defaults to UTC now. An empty batch writes NOTHING (no mtime
    churn). Candidates are deduped by the caller before persist, so times_seen counts RUNS, not
    per-source sightings.

    Robustness: a merge only touches known keys in place, so a newer build's unknown
    per-asset fields SURVIVE; and if the on-disk schema is NEWER than this build understands, the
    write is REFUSED (never downgrade a v2 file from a v1 binary) — reads still work."""
    records = [r for r in records if r and r[0]]
    if not records:
        return {"added": 0, "updated": 0, "total": len(load_assets()), "evicted": 0}
    now = now or _utcnow()
    added = updated = evicted = 0
    with _LOCK, _process_lock():
        version, store = _read_envelope()
        if version > _ASSETS_VERSION:
            sys.stderr.write("  [warn] asset store schema v%d is newer than this build (v%d); "
                             "refusing to write (upgrade MCPloit)\n" % (version, _ASSETS_VERSION))
            return {"added": 0, "updated": 0, "total": len(store), "evicted": 0,
                    "skipped": "newer-schema"}
        for key, rec in records:
            if key in store:
                _merge_one(store[key], rec, now)   # in place -> unknown fields preserved
                updated += 1
            else:
                store[key] = _new_asset(rec, now)
                added += 1
        evicted = _evict(store)
        save_assets(store)
        total = len(store)
    if evicted:
        sys.stderr.write("  [evict] asset store at cap %d; dropped %d least-recently-seen entr%s\n"
                         % (_MAX_ASSETS, evicted, "y" if evicted == 1 else "ies"))
    return {"added": added, "updated": updated, "total": total, "evicted": evicted}


def mark_confirmed(stamps, now: str | None = None) -> int:
    """Stamp confirmed/last_confirmed/alive on EXISTING assets after a scope-gated
    probe. `stamps` = list[(canon_key, alive_bool)]; keys not already in the store are skipped
    (probe never CREATES an asset — collect owns creation). A newer-schema store is not written.
    Returns the number stamped."""
    stamps = [s for s in stamps if s and s[0]]
    if not stamps:
        return 0
    now = now or _utcnow()
    n = 0
    with _LOCK, _process_lock():
        version, store = _read_envelope()
        if version > _ASSETS_VERSION:
            return 0
        for key, alive in stamps:
            a = store.get(key)
            if a is None:
                continue
            a["confirmed"] = True
            a["last_confirmed"] = now
            a["alive"] = bool(alive)
            n += 1
        if n:
            save_assets(store)
    return n


def endpoint_hash(ep) -> str:
    items = sorted(
        (t.name, t.description, json.dumps(getattr(t, "input_schema", {}), sort_keys=True))
        for t in getattr(ep, "tools", []) or []
    )
    blob = json.dumps({"tools": items, "instructions": getattr(ep, "instructions", "") or ""},
                      sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()
