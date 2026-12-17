"""Hunt orchestration: passive collection across sources, then the SINGLE scope-gated
active-confirm handoff into the existing engine.run_scan pipeline.

Safety spine:
  - collect() is PASSIVE: it only queries third-party APIs and emits candidate
    DiscoveredTargets (never a Finding). It touches no discovered host, so it is not
    scope-gated for the query itself (same posture as `mcploit clients`).
  - confirm() is the ONLY path to a handshake. It requires an authorized, non-open scope
    and filters EVERY candidate through scope.contains() before the first packet. Out-of-
    scope candidates are reported as dropped, never probed.
  - external sources have their candidates run through the internal-address (SSRF) reject.
"""
from __future__ import annotations

import sys
import threading

from ..base import SourceContext, all_sources
from ..models import ScanResult
from . import normalize
from .keys import KeyStore
from .session import SourceSession

# Census hardening for confirm(): an upper bound on the thread pool (a big --concurrency must not
# fork thousands of threads) and a default per-module watchdog applied ONLY on the concurrent path
# (so a single stuck host can't block a worker forever and hang the pool's join). The serial default
# path keeps the caller's exact timeout, so it stays byte-identical.
_MAX_CONCURRENCY = 64
_DEFAULT_PROBE_TIMEOUT = 30.0


def select_sources(include=None, exclude=None, keys=None, warn=True) -> list:
    inc = set(include) if include else None
    exc = set(exclude) if exclude else set()
    out = []
    for s in all_sources():
        if s.name in exc:
            continue
        if inc is not None:
            if s.name not in inc:
                continue
        elif not getattr(s, "default", True):
            continue   # not named and not a default source -> skip
        if getattr(s, "needs_key", False) and keys is not None:
            missing = [k for k in (s.required_keys or ()) if not keys.has(k)]
            if missing:
                if warn:   # enrich() re-selects after collect() already warned -> don't repeat
                    sys.stderr.write("  [skip] source '%s' needs key(s) %s — not configured\n"
                                     % (s.name, ",".join(missing)))
                continue
        out.append(s)
    return out


def collect(query=None, include=None, exclude=None, limit=100, keys=None, session=None,
            on_event=None, persist=False, now=None) -> list:
    """PASSIVE OSINT collection. Returns deduped, SSRF-filtered candidate DiscoveredTargets.
    Sends no packet to any discovered host; performs no scope check on the query.

    persist=True folds the deduped candidates into the persistent asset store —
    a secret-free, sanitized identity+provenance projection keyed by the SAME canonical key as
    dedupe. Default False = byte-identical to before (no disk side effect). `now` is injectable
    for tests. Persisting is safe here (collect touches no host), so it needs no scope gate."""
    keys = keys if keys is not None else KeyStore.load()
    session = session or SourceSession(keys=keys)
    cands = []
    for s in select_sources(include, exclude, keys):
        if not getattr(s, "passive", True):
            # ACTIVE source (dials the discovered host): never runs in the passive,
            # non-scope-gated collect phase. It runs only via enrich() under hunt --probe.
            sys.stderr.write("  [skip] source '%s' is ACTIVE — runs only under `hunt --probe` "
                             "(scope-gated). See enrich().\n" % s.name)
            continue
        ctx = SourceContext(query=query, limit=limit, session=session, keys=keys)
        try:
            hits = list(s.collect(ctx) or [])
        except Exception as exc:   # one dead API is one warning, never aborts the sweep
            sys.stderr.write("  [warn] source '%s' failed: %s\n" % (s.name, type(exc).__name__))
            hits = []
        if getattr(s, "external", True):
            kept = [h for h in hits if h and not normalize.is_internal_host(h.host)]
            if len(kept) != len(hits):
                sys.stderr.write("  [drop] source '%s': %d internal/metadata host(s) rejected (SSRF guard)\n"
                                 % (s.name, len(hits) - len(kept)))
            hits = kept
        cands.extend(hits)
        if on_event:
            try:
                on_event("source", {"source": s.name, "candidates": len(hits)})
            except Exception:
                pass
    deduped = normalize.dedupe(cands)
    if persist:
        from .. import state   # lazy: keep collect import-light; state has no source-layer deps
        records = [(normalize.canon_key(t), normalize.asset_record(t)) for t in deduped if t]
        summary = state.merge_assets(records, now=now)
        if on_event:
            try:
                on_event("assets", summary)
            except Exception:
                pass
    return deduped


def enrich(candidates, scope, session=None, keys=None, query=None, include=None, exclude=None):
    """ACTIVE enrichment (scope-gated): run each selected active source (passive=False)
    over the already-collected in-scope candidates — and, in standalone mode, over a
    host/domain query — folding its advertised metadata back into the candidate set.

    Opt-in: an active source is only selected when named via --source (it is default=False),
    so a generic --probe never silently starts touching hosts. The caller MUST have already
    enforced scope.require() + a non-open scope; each active source ALSO re-checks
    is_internal_host + scope.contains per host/redirect-hop as defense in depth.
    """
    session = session or SourceSession(keys=keys)
    active = [s for s in select_sources(include, exclude, keys, warn=False)
              if not getattr(s, "passive", True)]
    if not active:
        return candidates
    extra = []
    for s in active:
        ctx = SourceContext(query=query, session=session, keys=keys, scope=scope,
                            options={"targets": list(candidates)})
        try:
            extra.extend(s.collect(ctx) or [])
        except Exception as exc:
            sys.stderr.write("  [warn] active source '%s' failed: %s\n" % (s.name, type(exc).__name__))
    # Defense in depth: an active-target source is external=False, so runner.collect's SSRF
    # filter never saw it — reject any internal host it (or a redirect) produced here too.
    extra = [t for t in extra if t and not normalize.is_internal_host(t.host)]
    return normalize.dedupe(list(candidates) + extra)


def confirm(candidates, scope, modules=None, options=None, timeout=None, limiter=None,
            on_event=None, concurrency=1, persist=False, now=None):
    """ACTIVE: hand each IN-SCOPE candidate to the unchanged engine.run_scan. Returns
    (ScanResult, dropped_count). Caller MUST have already enforced scope.require() and a non-open
    scope; this re-checks scope.contains() per candidate as defense in depth.

    concurrency>1 probes candidates through a bounded stdlib thread pool. Default 1 = serial,
    output-identical to before. The per-candidate scope filter runs INSIDE each worker (defense in
    depth); the RateLimiter stays the global throttle (thread-safe); results merge in deterministic
    input order (ex.map). on_event (if any) is called from worker threads under concurrency>1 —
    callers passing one must make it thread-safe (hunt passes none)."""
    from .. import engine, triage   # lazy import: avoid a sources<->engine cycle at load

    # Phase 1 (serial, deterministic): scope-filter + dedup, preserving input order + drop semantics.
    # NB: `dropped` counts EVERY out-of-scope occurrence; dedup applies only to in-scope repeats —
    # identical to the previous inline loop.
    plan, seen, dropped = [], set(), 0
    for dt in candidates:
        tgt_raw = dt.url or dt.raw
        if not tgt_raw or not scope.contains(tgt_raw):
            dropped += 1
            continue
        if tgt_raw in seen:
            continue
        seen.add(tgt_raw)
        plan.append((dt, tgt_raw))

    # Concurrent-census hardening (all no-ops on the serial default path):
    #  - `pool`: only fan out when concurrency>1 AND >1 target (a 0/1-worker pool is invalid/pointless).
    #  - `eff_timeout`: bound each module with a default watchdog under the pool if the caller set none,
    #    so one stuck host can't block a worker forever and hang the pool join. Serial keeps caller's timeout.
    #  - `ev`: serialize progress callbacks so worker threads don't interleave a caller's on_event.
    pool = bool(concurrency and concurrency > 1 and len(plan) > 1)
    eff_timeout = timeout if timeout is not None else (_DEFAULT_PROBE_TIMEOUT if pool else None)
    ev = on_event
    if on_event and pool:
        _ev_lock = threading.Lock()

        def ev(kind, data, _raw=on_event, _lk=_ev_lock):
            with _lk:
                _raw(kind, data)

    def _probe(item):
        """Fully exception-safe worker -> (dt, ScanResult) or None. Never raises, so ex.map keeps
        input order and one dead host can't abort the pool."""
        dt, tgt_raw = item
        try:
            if not scope.contains(tgt_raw):        # defense in depth: re-check inside the worker
                return None
            if limiter:
                limiter.acquire()
            # PER-CANDIDATE advertised metadata (server-card / PRM / registry) so metadata.spoof can
            # diff it vs the enumerated endpoint. Never mutate the shared options dict, or candidate
            # N's card leaks into N+1.
            opts = dict(options or {})
            opts["advertised"] = dt.raw_hit or {}
            opts["advertised_source"] = dt.source
            r = engine.run_scan(dt.to_target(authorized=True), scope, modules=modules,
                                options=opts, timeout=eff_timeout, on_event=ev)
            for f in r.findings:
                prov = " | osint-source=" + (dt.source or "?")
                f.detection = ((f.detection or "") + prov).strip(" |")
            return dt, r
        except Exception:                          # per-candidate error isolation
            return None

    # Phase 2: probe. Serial unless the pool applies; the pool is bounded by _MAX_CONCURRENCY so a
    # huge --concurrency can't fork thousands of threads.
    if pool:
        from concurrent.futures import ThreadPoolExecutor
        workers = min(int(concurrency), len(plan), _MAX_CONCURRENCY)
        with ThreadPoolExecutor(max_workers=workers) as ex:
            probed_results = list(ex.map(_probe, plan))   # ex.map preserves INPUT order
    else:
        probed_results = [_probe(item) for item in plan]

    # Phase 3 (serial merge, deterministic order).
    result = ScanResult(target="hunt")
    errors = 0
    for pr in probed_results:
        if not pr:
            errors += 1
            continue
        _dt, r = pr
        result.endpoints.extend(r.endpoints)
        result.findings.extend(r.findings)
    triage.score(result)
    result.risk_factors = dict(result.risk_factors or {})
    result.risk_factors["osint_probed"] = len(plan)          # candidates committed to probing
    result.risk_factors["osint_probe_errors"] = errors       # probes that failed / were isolated
    result.risk_factors["osint_dropped_out_of_scope"] = dropped

    # Stamp confirmed/alive on the assets we actually probed (secret-free). alive = the probe
    # produced an endpoint (pr is not None). Never CREATES an asset (collect owns creation);
    # best-effort so persistence can never break a scan.
    if persist:
        try:
            from .. import state
            stamps = [(normalize.canon_key(dt), pr is not None)
                      for (dt, _tgt), pr in zip(plan, probed_results)]
            state.mark_confirmed(stamps, now=now)
        except Exception:
            pass
    return result, dropped
