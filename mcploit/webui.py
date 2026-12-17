"""Local web UI + JSON API daemon (stdlib http.server).

Serves the page (mcploit/ui/index.html) and runs the engine behind a JSON API. Hardened:
127.0.0.1 bind by default, per-session token on every /api/* call, Host-header allow-list
(anti DNS-rebinding), same-origin only, scans persisted to ~/.mcploit/state.json.

The page itself carries the token and is served to whoever asks for it. The token therefore
stops other web sites, but not another program or user on the same machine.

Endpoints:
  GET  /                        -> the UI (token injected)
  GET  /api/catalog             -> single source of truth: matrix + modules + profiles + frameworks + tiers
  GET  /api/modules             -> module catalog + taxonomy (flat)
  GET  /api/packs               -> loaded BYOE signature packs (id + rule count)
  POST /api/discover            -> list a target's tools and resources without scanning it
  GET  /api/scans               -> scan history (summaries)
  POST /api/scans               -> run a scan {target, stdio, profile|modules} -> {id, meta, result}
  GET  /api/scans/stream?...    -> run a scan and stream live progress (SSE)
  GET  /api/scans/{id}          -> full stored result
  GET  /api/scans/{id}/graph    -> live attack-path / kill-chain from the findings
  DELETE /api/scans/{id}        -> delete a stored scan
  GET  /api/scans/{id}/report?format=json|sarif|html|navigator|summary
  POST /api/finding/fp          -> mark or unmark a stored finding as a false positive
  POST /api/finding/manual      -> record the outcome of a manual check on a stored finding
  POST /api/ai/ask              -> BYO-key AI proxy (key via X-AI-Key header; not kept or logged)
  GET/POST/DELETE /api/ai/config -> model settings for the AI exploit tier (key held in memory only, never returned)
  POST /api/triage              -> advisory AI triage of a stored scan
  POST /api/xserver             -> cross-server tool-shadowing analysis {targets[], stdio}
  POST /api/poc/memory          -> multi-turn memory-poisoning PoC (naive vs hardened)
  POST /api/poc/exploit         -> replay a stored finding against a simulated agent
  POST /api/authz/confirm       -> two-identity BOLA confirmation (HTTP target, read-only)
  GET  /api/scope               -> network-scan authorization state {mode, file, entries}
  POST /api/scope               -> add a target to the live allow-list (session must already be authorized)
  DELETE /api/scope             -> remove a target from the live allow-list
  POST /api/scope/restrict      -> narrow an unrestricted session to a fresh empty allow-list
  GET  /api/sources             -> discovery sources, and whether each has its API key
  POST /api/hunt                -> passive OSINT collection (contacts no discovered host)
  POST /api/hunt/probe          -> confirm the in-scope candidates (needs an explicit allow-list)
  POST /api/hunt/rediff         -> hunt again, compare with the asset store, confirm what changed
  GET/DELETE /api/assets        -> list or clear the asset store
  DELETE /api/assets/{key}      -> forget matching assets
  POST /api/correlate           -> offline correlation across the asset store
"""
from __future__ import annotations

import errno
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import audit, catalog, coverage, engine, paths, report
from .base import all_modules, get_module
from .models import Finding, ScanResult, Severity, Target
from .scope import Scope
from .triage import SUPPRESSED

_TOKEN = ""
_PORT = 8765
_HOST = "127.0.0.1"
_SCOPE = None   # operator authorization scope for ACTIVE web ops (set by serve())
_SCOPE_FILE = None   # where live scope edits are persisted (the --scope-file path, or a default)
_SCOPE_META = {}   # entry value -> {"added": iso-ts or None, "source": "cli"|"ui"}
_STATE = os.path.expanduser(os.path.join("~", ".mcploit", "state.json"))
_DEFAULT_SCOPE_FILE = os.path.expanduser(os.path.join("~", ".mcploit", "scope.txt"))


def host_allowed(host_header):
    """Anti DNS-rebinding: the request Host must be in the allowlist. Localhost only by
    default; an operator may add specific hosts/IPs via MCPLOIT_UI_ALLOWED_HOSTS
    (comma-separated) to reach the UI over the network — still an explicit allowlist."""
    host = (host_header or "").rsplit(":", 1)[0].strip("[]")
    allowed = {"127.0.0.1", "localhost", "::1", ""}
    extra = os.environ.get("MCPLOIT_UI_ALLOWED_HOSTS", "")
    allowed.update(h.strip() for h in extra.split(",") if h.strip())
    return host in allowed


def _active_scope(target, stdio):
    """Authorization gate for an ACTIVE web operation (scan / BOLA confirm).

    stdio targets are local launch commands on the operator's own machine and are
    allowed (parity with the CLI, which skips the allowlist for --stdio). NETWORK
    (http/https) targets require the operator to have started `serve --authorized`
    with an allowlist that contains the target — otherwise the web UI must NOT
    issue real tools/call against an arbitrary URL. Returns an authorized Scope to
    run with, or None if the operation is denied.
    """
    if stdio:
        return Scope(authorized=True, allow=["*"])
    sc = _SCOPE
    if sc is not None and getattr(sc, "authorized", False) and sc.contains(target):
        return sc
    return None


def _scope_mode():
    """disabled: no --authorized. unrestricted: --authorized with no allowlist (allow=['*']).
    allowlisted: --authorized --scope-file with an explicit list — the state the live
    add/remove UI operates in."""
    if _SCOPE is None or not getattr(_SCOPE, "authorized", False):
        return "disabled"
    if list(_SCOPE.allow) == ["*"]:
        return "unrestricted"
    return "allowlisted"


def _scope_state():
    mode = _scope_mode()
    entries = []
    if mode == "allowlisted":
        for v in _SCOPE.allow:
            meta = _SCOPE_META.get(v, {})
            entries.append({"value": v, "added": meta.get("added"), "source": meta.get("source", "cli")})
    return {"mode": mode, "file": _SCOPE_FILE, "entries": entries}


def _persist_scope():
    if not _SCOPE_FILE or _SCOPE is None:
        return
    try:
        os.makedirs(os.path.dirname(_SCOPE_FILE) or ".", exist_ok=True)
        with open(_SCOPE_FILE, "w", encoding="utf-8") as fh:
            fh.write("# MCPloit network scope allow-list — one target per line (URL, hostname, or CIDR).\n"
                      "# A URL or hostname allows that whole host: every port and path, and its subdomains.\n"
                      "# Managed by the web UI; edits here\n"
                      "# take effect on the next `mcploit serve --scope-file` start.\n")
            for v in _SCOPE.allow:
                fh.write(v + "\n")
    except Exception:
        pass


_STATE_CACHE = {"mtime": None, "data": None}   # parsed state.json (authoritative once _save runs)
_GRAPH_CACHE = {}                                # per-scan attack-graph model, dropped when a finding is triaged
_STATE_LOCK = threading.RLock()                  # serialises the whole-file read-modify-write + cache


def _load():
    # Cache the PARSED state so we don't re-parse a large state.json on every request.
    # Returns a SHALLOW copy (fresh top dict + list, records shared) so callers may
    # append/rebind the scan list without touching the shared cache — that copy is O(#scans)
    # pointers, not a re-parse. The lock (with _save's in-place cache update) guarantees a reader
    # never sees a torn file or a stale copy: mtime is only a *secondary* invalidator, because its
    # ext4 granularity (~1ms) can miss two same-tick writes — _save keeps the cache authoritative.
    with _STATE_LOCK:
        try:
            mt = os.path.getmtime(_STATE)
        except OSError:
            mt = None
        c = _STATE_CACHE
        if c["data"] is None or c["mtime"] != mt:
            try:
                with open(_STATE, "r", encoding="utf-8") as fh:
                    c["data"] = json.load(fh)
                c["mtime"] = mt
            except Exception:
                return {"scans": []}
        return {"scans": list((c["data"] or {}).get("scans", []))}


def _save(state):
    # Atomic write (temp + os.replace) so a concurrent reader never sees a half-written file, and
    # update the in-memory cache in place so the very next _load returns this exact state even if
    # the filesystem mtime did not advance. Callers hold _STATE_LOCK across their read-modify-write.
    with _STATE_LOCK:
        try:
            os.makedirs(os.path.dirname(_STATE) or ".", exist_ok=True)
            tmp = "%s.tmp.%d" % (_STATE, os.getpid())
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(state, fh)
            # os.replace can transiently raise on Windows when the destination is momentarily held
            # by another process (Defender / indexer / a concurrent reader) under parallel load.
            # Swallowing it (below) would SILENTLY DROP a completed scan — observed as a lost update
            # under 8-worker test load (29/30). Retry with a short backoff before giving up so a
            # transient sharing violation never loses a record.
            for _attempt in range(6):
                try:
                    os.replace(tmp, _STATE)
                    break
                except OSError:
                    if _attempt == 5:
                        raise
                    time.sleep(0.02 * (_attempt + 1))
            _STATE_CACHE["data"] = state
            try:
                _STATE_CACHE["mtime"] = os.path.getmtime(_STATE)
            except OSError:
                _STATE_CACHE["mtime"] = None
        except Exception:
            pass


def _provenance(result):
    """Classify a persisted scan so the UI never presents an offline mock or a failed
    connection as if it were a real assessment of the labelled target. Derived from the
    endpoints, so it also correctly labels scans recorded before this field existed.
      - 'mock'  : dry-run offline fixture (discovery._mock_endpoint, url mock://…)
      - 'error' : discovery never connected (every endpoint carries an error, or none)
      - 'ok'    : a real scan that reached the target
    """
    eps = (result or {}).get("endpoints", []) or []
    urls = [(ep.get("url") or "") for ep in eps]
    mock = next((u for u in urls if u.startswith("mock://")), None)
    if mock:
        return {"kind": "mock", "note": "dry-run mock — not a real scan of this target", "endpoint": mock}
    errs = [((ep.get("capabilities") or {}).get("error")) for ep in eps]
    if not eps or all(errs):
        msg = next((e for e in errs if e), "no endpoint reachable")
        return {"kind": "error", "note": "unreachable — " + str(msg)[:120], "endpoint": urls[0] if urls else ""}
    return {"kind": "ok", "note": "", "endpoint": urls[0] if urls else ""}


def _mutate_finding(sid, fi, apply):
    """Locked read-modify-write of ONE stored finding, then re-score over ACTIVE findings.
    Returns a UI payload dict, or a string error code ("notfound" | "range")."""
    from . import triage
    with _STATE_LOCK:
        st = _load()
        rec = next((r for r in st["scans"] if r["id"] == sid), None)
        if not rec:
            return "notfound"
        old = rec.get("result") or {}
        res = _result_from_dict(old)
        if fi < 0 or fi >= len(res.findings):
            return "range"
        res.started = old.get("started") or res.started
        res.finished = old.get("finished")
        apply(res.findings[fi])
        triage.score(res)
        raw = _risk_raw(res)
        rec["result"] = json.loads(report.to_json(res))
        _save(st)
        _GRAPH_CACHE.pop(sid, None)              # the map leaves out dismissed findings
    return {"result": rec["result"], "meta": _summary(rec), "risk_raw": raw}


def _remember(f):
    """Keep the scan's own verdict the first time an analyst changes a finding."""
    f.pre_confirmation = f.pre_confirmation or f.confirmation


def _restore(f):
    """Go back to the scan's own verdict. Records from before it was kept fall back to the old values."""
    older = {"verified-observed": "manual-confirm-required", "manual-pending": "manual-confirm-required"}
    f.confirmation = f.pre_confirmation or older.get(f.confirmation, "detected" if f.confirmation in SUPPRESSED else f.confirmation)
    f.pre_confirmation = f.verify_independence = f.triage_reason = f.triage_by = f.triage_at = ""


def _risk_raw(res):
    """Risk over ALL findings, ignoring analyst suppression."""
    from . import triage
    tmp = ScanResult(target=res.target)
    tmp.findings = res.findings
    triage.score(tmp, include_suppressed=True)
    return tmp.risk_score


def _summary(rec):
    r = rec.get("result", {})
    if not re.fullmatch(r"[\w-]{1,64}", rec["id"]):
        raise ValueError("bad scan id")
    prov = _provenance(r)
    return {"id": rec["id"], "target": rec["target"], "transport": rec["transport"],
            "profile": rec["profile"], "started": rec["started"], "dur": rec["dur"],
            "risk": float(r.get("risk_score") or 0.0), "n": len(r.get("findings", [])), "status": "done",
            "provenance": prov["kind"], "prov_note": prov["note"], "endpoint": prov["endpoint"],
            "opts": rec.get("opts")}          # None for scans saved before this field existed


def _fjson(f):
    """Serialize a Finding to the dict shape the UI consumes."""
    return {"module": f.module, "title": f.title, "severity": f.severity.value,
            "description": f.description, "evidence": f.evidence, "remediation": f.remediation,
            "taxonomy": f.taxonomy or {}, "confirmation": getattr(f, "confirmation", "detected"),
            "confidence": getattr(f, "confidence", "medium"),
            "impact": getattr(f, "impact", ""), "repro": getattr(f, "repro", []) or [],
            "refs": getattr(f, "refs", []) or [], "target": getattr(f, "target", "")}


def _record(target, stdio, mods, profile_label, result, dur, opts=None):
    """Persist a completed scan and return the stored record (shared by POST + SSE). `opts` is what the
    user chose (see _plan_scan), so a re-run can restore it."""
    sid = "s" + secrets.token_hex(4)
    rec = {"id": sid, "target": target, "transport": "stdio" if stdio else "http",
           "profile": profile_label,
           "started": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"), "dur": dur, "result": result}
    if opts:
        rec["opts"] = opts
    with _STATE_LOCK:   # atomic read-modify-write — no lost updates under concurrent scans
        st = _load()
        st["scans"].insert(0, rec)
        st["scans"] = st["scans"][:200]
        _save(st)
    return rec


def _result_from_dict(d):
    findings = []
    for fd in d.get("findings", []) or []:
        try:
            sev = Severity(fd.get("severity", "info"))
        except Exception:
            sev = Severity.INFO
        findings.append(Finding(
            id=fd.get("id", ""), module=fd.get("module", ""), title=fd.get("title", ""),
            severity=sev, description=fd.get("description", ""), evidence=fd.get("evidence", ""),
            taxonomy=fd.get("taxonomy", {}) or {}, remediation=fd.get("remediation", ""),
            detection=fd.get("detection", ""), target=fd.get("target", ""),
            confirmation=fd.get("confirmation", "detected"), confidence=fd.get("confidence", "medium"),
            impact=fd.get("impact", ""), repro=fd.get("repro", []) or [], refs=fd.get("refs", []) or [],
            phase=fd.get("phase", "") or "",
            verify_independence=fd.get("verify_independence", ""), triage_reason=fd.get("triage_reason", ""),
            triage_by=fd.get("triage_by", ""), triage_at=fd.get("triage_at", ""),
            pre_confirmation=fd.get("pre_confirmation", "")))
    res = ScanResult(target=d.get("target", ""))
    res.findings = findings
    res.endpoints = d.get("endpoints", []) or []
    res.risk_score = d.get("risk_score", 0.0)
    res.engagement = d.get("engagement", {}) or {}
    return res


_SEVKIND = {"critical": "crit", "high": "high", "medium": "med", "low": "low", "info": "info"}
_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_ROLE_OF = {"Reconnaissance": "recon", "Initial Access": "access", "Execution": "exec",
            "Persistence": "persist", "Credential Access": "cred",
            "Lateral / Inter-Agent": "lateral", "Exfiltration": "exfil", "Impact": "impact"}


def _graph_from_result(sid, result_dict):
    """The live attack graph the UI draws \u2014 computed by attackpath2 (the monotonic
    provides/requires engine): all access routes, per-tool objectives with their findings,
    impacts, a real min-cut chokepoint verdict, and deterministic remediation. 100% from
    the findings; no hand-authoring, no AI."""
    g = _GRAPH_CACHE.get(sid)
    if g is not None:
        return g
    from . import attackpath2
    eps = result_dict.get("endpoints", []) or []
    tool_names = {t.get("name") for ep in eps for t in (ep.get("tools") or []) if t.get("name")}
    g = attackpath2.graph_model(result_dict.get("target", "") or "",
                                result_dict.get("findings", []) or [],
                                tools=tool_names or None)
    if sid:
        if len(_GRAPH_CACHE) > 256:
            _GRAPH_CACHE.clear()
        _GRAPH_CACHE[sid] = g
    return g


def _resolve_mods(profile, mods, ex):
    if not mods and profile:
        resolved = catalog.resolve_profile(profile)
        if resolved:
            return catalog.with_tiers(resolved, ex["exploit"], ex["ai_exploit"])
    return mods


def _tier(m):
    return ("ai-exploit" if getattr(m, "requires_ai_exploit", False)
            else "exploit" if getattr(m, "requires_exploit", False)
            else "active" if getattr(m, "requires_active", False) else "passive")


def _plan_scan(target, profile, modules, passive, ex):
    """Work out what a scan request will run. Returns (module names or None, passive, history label, opts).
    Raises ValueError with a readable reason when nothing would run: an empty scan must never be stored
    as a clean one. `modules` is None when the request did not mention modules at all."""
    if isinstance(modules, str):
        modules = modules.split(",")
    if not isinstance(modules, (list, type(None))):
        raise ValueError("'modules' must be a list of names")
    picked = list(dict.fromkeys(str(m).strip() for m in modules or [] if str(m).strip()))
    if modules is not None and not picked and not profile:
        raise ValueError("no modules selected")
    if profile and not picked and catalog.resolve_profile(profile) is None:
        raise ValueError("unknown profile '%s'" % profile)
    mods = _resolve_mods(profile, picked, ex) or None
    passive = not mods and passive
    selected, skipped = engine.plan_modules(target, mods, ex["dry_run"], _ai_scan_opts(ex), passive)
    if not selected:
        raise engine.NothingToRun("no module to run: " + "; ".join(n + " " + why for n, why in skipped))
    label = ("Custom \u00b7 %d module%s" % (len(selected), "" if len(selected) == 1 else "s") if picked
             else profile or ("passive" if passive else "full"))
    tiers = {_tier(m) for m in selected}
    label += (" \u00b7 exploit" if "exploit" in tiers else "") + (" \u00b7 AI exploit" if "ai-exploit" in tiers else "")
    opts = {"profile": None if picked else profile or None, "modules": picked or None, "exploit": ex["exploit"],
            "ai_exploit": ex["ai_exploit"], "dry_run": ex["dry_run"],
            # a profile leaves modules out by design; a module the user named, or a misspelled one, is worth a notice
            "skipped": [{"module": n, "reason": why} for n, why in skipped if picked or get_module(n) is None]}
    return mods, passive, label, opts


def _clamp_timeout(v):
    try:
        return max(5.0, min(180.0, float(v)))
    except Exception:
        return 25.0


def _bool(v):
    return str(v).lower() in ("1", "true", "yes", "on") if not isinstance(v, bool) else v


def _scan_extras(get):
    """Read the optional scan controls from a getter (POST body .get or SSE query wrapper).
    Returns kwargs the UI now exposes: active-exploit tier, AI-adaptive tier, OSV online CVE lookup, per-module
    timeout, dry-run (offline mock), and engagement/audit metadata for the report header."""
    to = get("timeout", None)
    eng = {"operator": (get("operator", "") or None), "ticket": (get("ticket", "") or None),
           "engagement": (get("engagement", "") or None)}
    if not any(eng.values()):
        eng = None
    return {"exploit": _bool(get("exploit", False)), "osv": _bool(get("osv", False)),
            "dry_run": _bool(get("dry_run", False)),
            "ai_exploit": _bool(get("ai_exploit", False)),
            "ai_allow_remote": _bool(get("ai_allow_remote", False)),
            "timeout": _clamp_timeout(to) if to not in (None, "") else 25.0,
            "engagement": eng}


# Session-only AI config for the --ai-exploit tier, set from the browser (Settings -> AI assistant).
# Held in memory for this serve process only (NEVER written to disk); GET never returns the key. When
# empty, the tier falls back to the MCPLOIT_AI_* env vars (make_ask handles that) or the offline heuristic.
_AI_CFG = {}


def _ai_scan_opts(ex):
    """Engine options for a scan, folding in the browser-configured AI-exploit credentials (session
    _AI_CFG) when the AI tier is on. No session config -> make_ask falls back to MCPLOIT_AI_* env / the
    offline heuristic. Egress stays default-closed: a non-loopback endpoint needs allow_remote."""
    o = {"exploit": ex["exploit"], "osv": ex["osv"], "re_pin": False,
         "ai_exploit": ex["ai_exploit"], "ai_allow_remote": ex["ai_allow_remote"]}
    cfg = _AI_CFG
    if ex["ai_exploit"] and (cfg.get("provider") or cfg.get("key")):
        o["ai_provider"] = cfg.get("provider")
        o["ai_key"] = cfg.get("key")
        o["ai_base"] = cfg.get("base")
        o["ai_allow_remote"] = ex["ai_allow_remote"] or bool(cfg.get("allow_remote"))
    return o


def _ai_call(provider, base, model, key, system, prompt, timeout=40):
    """BYO-key proxy to the user's chosen LLM. The key is used only to build this
    one upstream request and is never stored, cached, or logged. Returns the text."""
    provider = (provider or "openai").strip().lower()
    sys_msg = system or "You are a senior AI/application security engineer."
    if provider == "anthropic":
        url = (base or "https://api.anthropic.com").rstrip("/") + "/v1/messages"
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
        body = {"model": model or "claude-3-5-sonnet-latest", "max_tokens": 900, "system": sys_msg,
                "messages": [{"role": "user", "content": prompt}]}
    elif provider in ("ollama", "local", "local / ollama"):
        url = (base or "http://localhost:11434").rstrip("/") + "/api/chat"
        headers = {"content-type": "application/json"}
        body = {"model": model or "llama3", "stream": False,
                "messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": prompt}]}
    elif provider in ("azure", "azure openai"):
        url = (base or "").rstrip("/") + "/openai/deployments/" + (model or "") + "/chat/completions?api-version=2024-06-01"
        headers = {"api-key": key, "content-type": "application/json"}
        body = {"max_tokens": 900,
                "messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": prompt}]}
    else:
        url = (base or "https://api.openai.com").rstrip("/") + "/v1/chat/completions"
        headers = {"Authorization": "Bearer " + key, "content-type": "application/json"}
        body = {"model": model or "gpt-4o-mini", "max_tokens": 900,
                "messages": [{"role": "system", "content": sys_msg}, {"role": "user", "content": prompt}]}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read(5_000_000).decode())  # cap body from a hostile endpoint
    if provider == "anthropic":
        return "".join(b.get("text", "") for b in data.get("content", []) if isinstance(b, dict)).strip()
    if provider in ("ollama", "local", "local / ollama"):
        return ((data.get("message") or {}).get("content", "") or "").strip()
    return (((data.get("choices") or [{}])[0].get("message") or {}).get("content", "") or "").strip()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, ctype, body):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _finding_index(self, body):
        try:
            return int(body.get("finding_index", -1))
        except Exception:
            return -1

    def _finding_fp(self):
        """Mark / unmark a stored finding as an analyst false-positive; recompute risk over
        ACTIVE findings, audit-log, never delete (kept in the report's suppression trail)."""
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        sid = str(body.get("id") or "").strip()
        fi = self._finding_index(body)
        action = (body.get("action") or "fp").strip().lower()
        reason = (body.get("reason") or "").strip()[:500]
        by = (body.get("by") or "web-ui").strip()[:80]
        if action not in ("fp", "unfp"):
            return self._json(400, {"error": "action must be 'fp' or 'unfp'"})
        if action == "fp" and not reason:
            return self._json(400, {"error": "a reason is required to mark a false positive"})
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        def apply(f):
            if action == "unfp":
                if f.confirmation in SUPPRESSED:         # a second undo must not change anything
                    _restore(f)
            else:
                _remember(f)
                f.confirmation = "false-positive"
                f.triage_reason = reason
                f.triage_by = by
                f.triage_at = ts

        out = _mutate_finding(sid, fi, apply)
        if out == "notfound":
            return self._json(404, {"error": "scan not found"})
        if out == "range":
            return self._json(400, {"error": "finding_index out of range"})
        audit.record({"command": "web-triage", "action": action, "scan": sid, "finding": fi, "by": by, "reason": reason[:120]})
        return self._json(200, out)

    _MANUAL_OUTCOME = {"confirmed": "verified-observed", "refuted": "refuted",
                       "inconclusive": "manual-pending", "reset": "manual-confirm-required"}

    def _finding_manual(self):
        """Record the outcome of an analyst's manual check (no active target call here)."""
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        sid = str(body.get("id") or "").strip()
        fi = self._finding_index(body)
        outcome = (body.get("outcome") or "").strip().lower()
        note = (body.get("note") or "").strip()[:500]
        by = (body.get("by") or "web-ui").strip()[:80]
        if outcome not in self._MANUAL_OUTCOME:
            return self._json(400, {"error": "outcome must be confirmed | refuted | inconclusive | reset"})
        if outcome != "reset" and not note:
            return self._json(400, {"error": "an evidence note is required to record an outcome"})
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        target_conf = self._MANUAL_OUTCOME[outcome]

        def apply(f):
            if outcome == "reset":
                return _restore(f)
            _remember(f)
            if f.pre_confirmation == "canary-confirmed" and outcome != "refuted":
                f.confirmation = "canary-confirmed"      # the scan's proof is stronger than the manual check
            else:
                f.confirmation = target_conf
                f.verify_independence = "analyst-asserted"
            f.triage_reason = note
            f.triage_by = by
            f.triage_at = ts

        out = _mutate_finding(sid, fi, apply)
        if out == "notfound":
            return self._json(404, {"error": "scan not found"})
        if out == "range":
            return self._json(400, {"error": "finding_index out of range"})
        audit.record({"command": "web-manual", "outcome": outcome, "scan": sid, "finding": fi, "by": by})
        return self._json(200, out)

    def _json(self, code, obj):
        self._send(code, "application/json", json.dumps(obj, default=str))

    def _sse(self, kind, data):
        try:
            self.wfile.write(("event: %s\ndata: %s\n\n" % (kind, json.dumps(data, default=str))).encode())
            self.wfile.flush()
        except Exception:
            pass

    def _host_ok(self):
        return host_allowed(self.headers.get("Host"))

    def _token_ok(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        tok = self.headers.get("X-MCPloit-Token") or (q.get("token", [""])[0])
        return secrets.compare_digest(tok or "", _TOKEN)

    def _guard(self, need_token=True):
        if not self._host_ok():
            self._json(403, {"error": "host not allowed (anti DNS-rebinding)"})
            return False
        if need_token and not self._token_ok():
            self._json(401, {"error": "missing or invalid session token"})
            return False
        return True

    def _read_body(self):
        try:
            ln = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(ln) or b"{}")
        except Exception:
            return None
        return body if isinstance(body, dict) else None

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        path = u.path
        if path in ("/", "/index.html"):
            if not self._guard(need_token=False):
                return
            with open(paths.UI_INDEX, encoding="utf-8") as fh:
                html = fh.read()
            lab = "true" if os.path.isfile(os.path.join("lab", "mini_mcp_server.py")) else "false"
            netauth = "true" if (_SCOPE is not None and getattr(_SCOPE, "authorized", False)) else "false"
            inj = ("<script>window.MCPLOIT_API=true;window.MCPLOIT_TOKEN=%s;window.MCPLOIT_NETAUTH=%s;window.MCPLOIT_LAB=%s;"
                   "window.MCPLOIT_BIND=%s;</script>" % (json.dumps(_TOKEN), netauth, lab, json.dumps(_HOST).replace("<", "\\u003c")))
            html = html.replace("</head>", inj + "</head>", 1)
            return self._send(200, "text/html; charset=utf-8", html)
        if not self._guard():
            return
        if path == "/api/catalog":
            try:
                return self._json(200, dict(catalog.build(), tiers={m.name: _tier(m) for m in all_modules()}))
            except Exception as exc:
                return self._json(500, {"error": "catalog failed: " + str(exc)[:200]})
        if path == "/api/modules":
            data = [{"name": m.name, "severity": getattr(m, "severity", "info"),
                     "active": getattr(m, "requires_active", False), "taxonomy": m.taxonomy} for m in all_modules()]
            return self._json(200, data)
        if path == "/api/scope":
            return self._json(200, _scope_state())
        if path == "/api/sources":
            return self._sources_list()
        if path == "/api/assets":
            return self._assets_list()
        if path == "/api/ai/config":
            return self._ai_config_get()
        if path == "/api/packs":
            try:
                from .byoe import loader
                loader.load()
                packs = {}
                for r in loader.active_rules():
                    pk = r.get("_pack", "?")
                    packs[pk] = packs.get(pk, 0) + 1
                return self._json(200, {"packs": [{"id": k, "rules": v} for k, v in sorted(packs.items())]})
            except Exception as exc:
                return self._json(500, {"error": "packs failed: " + str(exc)[:200]})
        if path == "/api/scans/stream":
            return self._stream_scan(u)
        if path == "/api/scans":
            rows = []
            for rec in _load()["scans"]:
                try:
                    rows.append(_summary(rec))
                except (AttributeError, KeyError, TypeError, ValueError):
                    print("warning: a damaged saved scan was left out of the list", file=sys.stderr)
            return self._json(200, rows)
        if path.startswith("/api/scans/"):
            sid = path.split("/")[3]
            rec = next((r for r in _load()["scans"] if r["id"] == sid), None)
            if not rec:
                return self._json(404, {"error": "scan not found"})
            if path.endswith("/graph"):
                try:
                    return self._json(200, _graph_from_result(sid, rec["result"]))
                except Exception as exc:
                    return self._json(500, {"error": "graph failed: " + str(exc)[:200]})
            if path.endswith("/report"):
                fmt = (urllib.parse.parse_qs(u.query).get("format", ["json"])[0]).lower()
                try:
                    if fmt == "sarif":
                        return self._send(200, "application/json", report.to_sarif(_result_from_dict(rec["result"])))
                    if fmt == "html":
                        return self._send(200, "text/html; charset=utf-8", report.to_html(_result_from_dict(rec["result"])))
                    if fmt == "navigator":
                        return self._send(200, "application/json", json.dumps(coverage.navigator_layer(), indent=2))
                    if fmt == "summary":
                        return self._json(200, report.to_summary(_result_from_dict(rec["result"])))
                except Exception as exc:
                    return self._json(500, {"error": "report failed: " + str(exc)[:200]})
                return self._send(200, "application/json", json.dumps(rec["result"], default=str))
            return self._json(200, rec)
        return self._json(404, {"error": "not found"})

    def _stream_scan(self, u):
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)     # an empty `modules` must not read as "not given"
        target = (q.get("target", [""])[0]).strip()
        if not target:
            return self._json(400, {"error": "target required"})
        stdio = (q.get("stdio", ["1"])[0]) not in ("0", "false", "")
        profile = (q.get("profile", [""])[0]).strip()
        ex = _scan_extras(lambda k, d="": (q.get(k, [d])[0]))
        sc = _active_scope(target, stdio)
        if sc is None:
            return self._json(403, {"error": "active scan of network target '" + target
                                    + "' is not authorized; start `mcploit serve --authorized --scope-file <f>` with an allowlist that includes it"})
        tgt = Target(raw=("stdio:" + target) if stdio else target, authorized=True)
        try:
            mods, passive, label, opts = _plan_scan(tgt, profile, q.get("modules", [None])[0],
                                                    q.get("passive", [""])[0] in ("1", "true"), ex)
        except ValueError as exc:
            return self._json(400, {"error": str(exc)[:400]})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        audit.record({"command": "web-scan", "target": target, "transport": "stdio" if stdio else "http",
                      "exploit": ex["exploit"], "ai_exploit": ex["ai_exploit"]})
        t0 = time.time()
        self._sse("start", {"target": target, "exploit": ex["exploit"], "skipped": opts["skipped"]})
        try:
            res = engine.run_scan(tgt, sc,
                                  modules=mods, passive=passive, dry_run=ex["dry_run"], timeout=ex["timeout"],
                                  options=_ai_scan_opts(ex),
                                  engagement=ex["engagement"],
                                  on_event=lambda kind, data: self._sse(kind, data))
            result = json.loads(report.to_json(res))
            dur = "%.1fs" % (time.time() - t0)
            rec = _record(target, stdio, mods, label, result, dur, opts)
            self._sse("done", {"id": rec["id"], "risk": result.get("risk_score", 0.0),
                               "n": len(result.get("findings", [])), "dur": dur})
        except Exception as exc:
            self._sse("error", {"error": str(exc)[:200]})

    def do_DELETE(self):
        if not self._guard():
            return
        path = urllib.parse.urlparse(self.path).path
        if path.startswith("/api/scans/"):
            sid = path.split("/")[3]
            with _STATE_LOCK:   # atomic read-modify-write
                _GRAPH_CACHE.pop(sid, None)
                st = _load()
                n0 = len(st["scans"])
                st["scans"] = [r for r in st["scans"] if r["id"] != sid]
                _save(st)
                deleted = n0 - len(st["scans"])
            return self._json(200, {"deleted": deleted})
        if path == "/api/assets":
            return self._assets_clear()
        if path.startswith("/api/assets/"):
            return self._assets_forget(path[len("/api/assets/"):])
        if path == "/api/ai/config":
            return self._ai_config_clear()
        if path == "/api/scope":
            return self._scope_remove()
        return self._json(404, {"error": "not found"})

    def _ai_config_get(self):
        """GET /api/ai/config — whether the --ai-exploit tier has a model configured (session browser
        config OR MCPLOIT_AI_* env), and which. NEVER returns the key material."""
        cfg = _AI_CFG
        session = bool(cfg.get("provider") or cfg.get("key"))
        env = bool(os.environ.get("MCPLOIT_AI_KEY") or os.environ.get("MCPLOIT_AI_PROVIDER"))
        return self._json(200, {"configured": session or env,
                                "source": "session" if session else ("env" if env else "none"),
                                "provider": cfg.get("provider") or os.environ.get("MCPLOIT_AI_PROVIDER"),
                                "model": cfg.get("model") or os.environ.get("MCPLOIT_AI_MODEL"),
                                "base": cfg.get("base") or os.environ.get("MCPLOIT_AI_BASE"),
                                "allow_remote": bool(cfg.get("allow_remote"))})

    def _ai_config_set(self):
        """POST /api/ai/config — set the session AI config that powers the --ai-exploit tier (provider/
        model/base/allow_remote in the body; key via the X-AI-Key header). In-memory only, never on disk."""
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        key = self.headers.get("X-AI-Key") or body.get("key") or ""
        _AI_CFG.clear()
        _AI_CFG.update({"provider": (body.get("provider") or "").strip() or None,
                        "model": (body.get("model") or "").strip() or None,
                        "base": (body.get("base") or "").strip() or None,
                        "key": key or None,
                        "allow_remote": bool(body.get("allow_remote"))})
        audit.record({"command": "web-ai-config-set", "provider": _AI_CFG.get("provider"),
                      "allow_remote": _AI_CFG.get("allow_remote")})   # never the key
        return self._ai_config_get()

    def _ai_config_clear(self):
        """DELETE /api/ai/config — forget the session AI config (tier reverts to env / offline heuristic)."""
        _AI_CFG.clear()
        audit.record({"command": "web-ai-config-clear"})
        return self._json(200, {"configured": False, "source": "none"})

    def _ai_ask(self):
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        provider = (body.get("provider") or "openai")
        key = self.headers.get("X-AI-Key") or body.get("key") or ""
        local = provider.strip().lower() in ("ollama", "local", "local / ollama")
        if not key and not local:
            return self._json(400, {"error": "no API key provided (set one in Settings -> AI assistant)"})
        try:
            text = _ai_call(provider, body.get("base"), body.get("model"), key,
                            body.get("system", ""), body.get("prompt", ""))
            return self._json(200, {"text": text})
        except Exception as exc:
            return self._json(502, {"error": "AI request failed: " + str(exc)[:200]})

    def _xserver(self):
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        targets = [t.strip() for t in (body.get("targets") or []) if t and t.strip()]
        if len(targets) < 2:
            return self._json(400, {"error": "provide at least two targets to cross-analyze"})
        stdio = bool(body.get("stdio", True))
        try:
            from . import crossserver
            findings, servers = crossserver.analyze(targets, stdio=stdio, authorized=True)
            return self._json(200, {"findings": [_fjson(f) for f in findings],
                                    "servers": [name for name, _ in servers],
                                    "n_servers": len(servers)})
        except Exception as exc:
            return self._json(500, {"error": "xserver failed: " + str(exc)[:200]})

    def _memory_poc(self):
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        victim = (body.get("victim_term") or "quarterly report").strip()
        try:
            turns = int(body.get("turns") or 3)
        except Exception:
            turns = 3
        try:
            from .poc.agent_harness import run_memory_poisoning
            return self._json(200, run_memory_poisoning(victim_term=victim, turns=max(2, min(8, turns))))
        except Exception as exc:
            return self._json(500, {"error": "memory PoC failed: " + str(exc)[:200]})

    def _authz_confirm(self):
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        url = (body.get("url") or "").strip()
        tool = (body.get("tool") or "").strip()
        param = (body.get("param") or "").strip()
        value = body.get("value")
        if not (url.startswith("http://") or url.startswith("https://")):
            return self._json(400, {"error": "an http(s) target URL is required for credentialed confirmation"})
        if not tool or not param:
            return self._json(400, {"error": "tool and object-reference param are required"})
        if _active_scope(url, stdio=False) is None:
            return self._json(403, {"error": "credentialed BOLA confirmation against '" + url
                                    + "' is not authorized; start `mcploit serve --authorized --scope-file <f>` with an allowlist that includes it"})
        try:
            from . import modules_authz
            audit.record({"command": "web-bola-confirm", "target": url, "tool": tool})
            res = modules_authz.confirm_bola(url, tool, param, value,
                                             body.get("headers_a") or {}, body.get("headers_b") or {})
            return self._json(200, res)
        except Exception as exc:
            return self._json(502, {"error": "confirmation failed: " + str(exc)[:200]})

    def _triage(self):
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        sid = str(body.get("id") or "").strip()
        rec = next((r for r in _load()["scans"] if r["id"] == sid), None)
        if not rec:
            return self._json(404, {"error": "scan not found"})
        provider = (body.get("provider") or "openai")
        key = self.headers.get("X-AI-Key") or body.get("key") or ""
        local = provider.strip().lower() in ("ollama", "local", "local / ollama")
        if not key and not local:
            return self._json(400, {"error": "no API key provided (set one in Settings -> AI assistant)"})
        from . import triage_ai
        findings = (rec.get("result") or {}).get("findings", []) or []

        def ask(system, prompt):
            return _ai_call(provider, body.get("base"), body.get("model"), key, system, prompt)
        try:
            return self._json(200, triage_ai.triage(findings, ask))
        except Exception as exc:
            return self._json(502, {"error": "triage failed: " + str(exc)[:200]})

    def _exploit(self):
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        sid = str(body.get("id") or "").strip()
        rec = next((r for r in _load()["scans"] if r["id"] == sid), None)
        if not rec:
            return self._json(404, {"error": "scan not found"})
        findings = (rec.get("result") or {}).get("findings", []) or []
        try:
            fi = int(body.get("finding_index", -1))
        except Exception:
            fi = -1
        if fi < 0 or fi >= len(findings):
            return self._json(400, {"error": "finding_index out of range"})
        ask = None
        if body.get("use_model"):
            key = self.headers.get("X-AI-Key") or body.get("key") or ""
            provider = body.get("provider") or "openai"
            local = provider.strip().lower() in ("ollama", "local", "local / ollama")
            if key or local:
                def ask(system, prompt):
                    return _ai_call(provider, body.get("base"), body.get("model"), key, system, prompt)
        from .poc.exploit_demo import demonstrate_finding
        try:
            return self._json(200, demonstrate_finding(findings[fi], ask=ask))
        except Exception as exc:
            return self._json(502, {"error": "demonstration failed: " + str(exc)[:200]})

    def do_POST(self):
        if not self._guard():
            return
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/ai/ask":
            return self._ai_ask()
        if path == "/api/ai/config":
            return self._ai_config_set()
        if path == "/api/xserver":
            return self._xserver()
        if path == "/api/poc/memory":
            return self._memory_poc()
        if path == "/api/authz/confirm":
            return self._authz_confirm()
        if path == "/api/triage":
            return self._triage()
        if path == "/api/poc/exploit":
            return self._exploit()
        if path == "/api/finding/fp":
            return self._finding_fp()
        if path == "/api/finding/manual":
            return self._finding_manual()
        if path == "/api/discover":
            return self._discover()
        if path == "/api/hunt":
            return self._hunt()
        if path == "/api/hunt/probe":
            return self._hunt_probe()
        if path == "/api/hunt/rediff":
            return self._hunt_rediff()
        if path == "/api/correlate":
            return self._correlate()
        if path == "/api/scope":
            return self._scope_add()
        if path == "/api/scope/restrict":
            return self._scope_restrict()
        if path != "/api/scans":
            return self._json(404, {"error": "not found"})
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        target = str(body.get("target") or "").strip()
        if not target:
            return self._json(400, {"error": "target required"})
        stdio = bool(body.get("stdio"))
        ex = _scan_extras(body.get)
        sc = _active_scope(target, stdio)
        if sc is None:
            return self._json(403, {"error": "active scan of network target '" + target
                                    + "' is not authorized; start `mcploit serve --authorized --scope-file <f>` with an allowlist that includes it"})
        tgt = Target(raw=("stdio:" + target) if stdio else target, authorized=True)
        try:
            mods, passive, label, opts = _plan_scan(tgt, str(body.get("profile") or "").strip(), body.get("modules"),
                                                    bool(body.get("passive")), ex)
        except ValueError as exc:
            return self._json(400, {"error": str(exc)[:400]})
        audit.record({"command": "web-scan", "target": target, "transport": "stdio" if stdio else "http",
                      "exploit": ex["exploit"], "ai_exploit": ex["ai_exploit"]})
        t0 = time.time()
        try:
            res = engine.run_scan(tgt, sc,
                                  modules=mods, passive=passive, dry_run=ex["dry_run"], timeout=ex["timeout"],
                                  options=_ai_scan_opts(ex),
                                  engagement=ex["engagement"])
            result = json.loads(report.to_json(res))
        except Exception as exc:
            return self._json(500, {"error": "scan failed: " + str(exc)[:200]})
        dur = "%.1fs" % (time.time() - t0)
        rec = _record(target, stdio, mods, label, result, dur, opts)
        return self._json(200, {"id": rec["id"], "meta": _summary(rec), "result": result})

    def _sources_list(self):
        """GET /api/sources — discovery sources + API-key PRESENCE (never the key itself)."""
        from . import sources as _srcs  # noqa: F401  (registers all built-in sources)
        from .base import all_sources
        from .sources.keys import KeyStore
        ks = KeyStore.load()
        rows = []
        for s in all_sources():
            key_ok = all(ks.has(k) for k in (s.required_keys or ())) if s.needs_key else True
            rows.append({"name": s.name, "passive": s.passive, "needs_key": s.needs_key,
                         "default": s.default, "key_present": key_ok, "description": s.description})
        return self._json(200, {"sources": rows})

    def _hunt(self):
        """POST /api/hunt — PASSIVE OSINT collection (no packet to any discovered host; no scope
        needed, same posture as the CLI). Returns secret-free candidate rows for preview."""
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        query = (body.get("query") or "").strip() or None
        include = [s for s in (body.get("sources") or []) if s] or None
        limit = max(1, min(int(body.get("limit") or 100), 500))
        from . import sources as _srcs  # noqa: F401
        from .sources import runner
        from .sources.keys import KeyStore
        from .sources.session import SourceSession
        keys = KeyStore.load()
        session = SourceSession(keys=keys)
        try:
            cands = runner.collect(query=query, include=include, limit=limit, keys=keys,
                                   session=session, persist=True)   # passive -> safe to persist (no host touched)
        except Exception as exc:
            return self._json(500, {"error": "hunt failed: " + str(exc)[:200]})
        audit.record({"command": "web-hunt", "query": query, "sources": include or "default",
                      "candidates": len(cands)})   # never keys
        rows = [{"source": c.source, "url": c.url, "host": c.host, "port": c.port,
                 "transport": getattr(c.transport, "value", None), "confidence": c.confidence,
                 "query": c.query} for c in cands]   # secret-free (never raw_hit / keys)
        return self._json(200, {"candidates": rows, "count": len(rows)})

    def _hunt_probe(self):
        """POST /api/hunt/probe — ACTIVE, scope-gated. Mirrors `mcploit hunt --probe`: collect ->
        enrich -> confirm the IN-SCOPE candidates through the bounded pool.
        REFUSED unless the server runs an explicit, non-wildcard scope allowlist."""
        body = self._read_body()          # read it before any refusal, or Windows may drop the reply
        mode = _scope_mode()
        if mode != "allowlisted":
            return self._json(403, {"error": "hunt --probe requires an explicit, NON-wildcard scope "
                                    "allowlist; start `mcploit serve --authorized --scope-file <f>`. A "
                                    "disabled or unrestricted ('*') scope is refused — passive discovery "
                                    "does not authorize probing every host it found."})
        scope = _SCOPE
        if body is None:
            return self._json(400, {"error": "bad json"})
        query = (body.get("query") or "").strip() or None
        include = [s for s in (body.get("sources") or []) if s] or None
        limit = max(1, min(int(body.get("limit") or 100), 500))
        concurrency = max(1, int(body.get("concurrency") or 1))   # confirm() clamps the ceiling to 64
        from . import sources as _srcs  # noqa: F401
        from .sources import runner
        from .sources.keys import KeyStore
        from .sources.session import SourceSession
        keys = KeyStore.load()
        session = SourceSession(keys=keys)
        t0 = time.time()
        try:
            cands = runner.collect(query=query, include=include, limit=limit, keys=keys,
                                   session=session, persist=True)
            cands = runner.enrich(cands, scope, session=session, keys=keys, query=query, include=include)
            res, dropped = runner.confirm(cands, scope, concurrency=concurrency, persist=True)
        except Exception as exc:
            return self._json(500, {"error": "hunt probe failed: " + str(exc)[:200]})
        result = json.loads(report.to_json(res))
        dur = "%.1fs" % (time.time() - t0)
        probed = len(cands) - dropped
        rec = _record(query or "hunt", False, None, "Hunt · %d probed" % probed, result, dur)
        audit.record({"command": "web-hunt-probe", "query": query, "candidates": len(cands),
                      "probed": probed, "dropped": dropped, "concurrency": concurrency,
                      "findings": len(result.get("findings", []))})   # never keys
        return self._json(200, {"id": rec["id"], "candidates": len(cands), "probed": probed,
                                "dropped": dropped, "meta": _summary(rec), "result": result})

    def _assets_list(self):
        """GET /api/assets[?source=&host=] — the persistent OSINT asset store (hunt inventory).
        Secret-free by construction (identity + provenance + advertised fingerprint; never keys/raw_hit).
        Mirrors `mcploit assets list`."""
        from . import state
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        src = (q.get("source", [None])[0] or None)
        host = (q.get("host", [None])[0] or None)
        assets = state.load_assets()
        rows = []
        for k, a in sorted(assets.items()):
            if src and src not in (a.get("sources") or []):
                continue
            if host and host not in (a.get("host") or ""):
                continue
            fp = a.get("fingerprint") or {}
            rows.append({"key": k, "host": a.get("host"), "port": a.get("port"),
                         "transport": a.get("transport"), "confidence": a.get("confidence"),
                         "sources": a.get("sources") or [], "times_seen": a.get("times_seen", 1),
                         "confirmed": bool(a.get("confirmed")), "alive": a.get("alive"),
                         "first_seen": a.get("first_seen"), "last_seen": a.get("last_seen"),
                         "server": fp.get("server"), "tools_count": len(fp.get("tools") or []),
                         "tools_hash": fp.get("tools_hash")})
        return self._json(200, {"assets": rows, "count": len(rows), "total": len(assets)})

    def _assets_clear(self):
        """DELETE /api/assets — clear the whole store (mirrors `mcploit assets clear`)."""
        from . import state
        n = len(state.load_assets())
        state.save_assets({})
        audit.record({"command": "web-assets-clear", "cleared": n})
        return self._json(200, {"cleared": n})

    def _assets_forget(self, target):
        """DELETE /api/assets/<key> — forget assets matching a canon-key / host / substring
        (mirrors `mcploit assets forget <target>`)."""
        from . import state
        target = urllib.parse.unquote(target or "")
        assets = state.load_assets()
        victims = [k for k, a in assets.items()
                   if k == target or (a.get("host") or "") == target or (target and target in k)]
        for k in victims:
            del assets[k]
        state.save_assets(assets)
        audit.record({"command": "web-assets-forget", "target": target, "forgot": len(victims)})
        return self._json(200, {"forgot": len(victims)})

    def _correlate(self):
        """POST /api/correlate {min_hosts?, source?, host?} — offline fleet correlation over the asset
        store (mirrors `mcploit correlate`). Read-only, secret-free; OSINT breadth, NOT proven exploit."""
        from . import fleet, state
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        min_hosts = max(1, min(int(body.get("min_hosts") or 2), 64))
        src = (body.get("source") or "").strip() or None
        host = (body.get("host") or "").strip() or None
        assets = state.load_assets()
        if src:
            assets = {k: a for k, a in assets.items() if src in (a.get("sources") or [])}
        if host:
            assets = {k: a for k, a in assets.items() if host in (a.get("host") or "")}
        try:
            res = fleet.build_report(assets, min_hosts=min_hosts)
        except Exception as exc:
            return self._json(500, {"error": "correlate failed: " + str(exc)[:200]})
        result = json.loads(report.to_json(res))
        audit.record({"command": "web-correlate", "assets": len(assets), "min_hosts": min_hosts,
                      "findings": len(result.get("findings", []))})
        return self._json(200, {"result": result, "assets": len(assets),
                                "findings": len(result.get("findings", []))})

    def _hunt_rediff(self):
        """POST /api/hunt/rediff — ONE-SHOT re-hunt + fleet diff (the UI form of `hunt --watch --once`):
        snapshot the store, re-hunt (persist), diff new/changed/gone-dark, then confirm ONLY the
        new/changed IN-SCOPE candidates. Scope-gated exactly like /api/hunt/probe (no wildcard)."""
        body = self._read_body()          # read it before any refusal, or Windows may drop the reply
        mode = _scope_mode()
        if mode != "allowlisted":
            return self._json(403, {"error": "re-hunt & diff requires an explicit, NON-wildcard scope "
                                    "allowlist; start `mcploit serve --authorized --scope-file <f>`. A "
                                    "disabled or unrestricted ('*') scope is refused."})
        scope = _SCOPE
        if body is None:
            return self._json(400, {"error": "bad json"})
        query = (body.get("query") or "").strip() or None
        include = [s for s in (body.get("sources") or []) if s] or None
        limit = max(1, min(int(body.get("limit") or 100), 500))
        concurrency = max(1, int(body.get("concurrency") or 1))
        from . import sources as _srcs  # noqa: F401
        from . import state, watch as watch_mod
        from .sources import normalize, runner
        from .sources.keys import KeyStore
        from .sources.session import SourceSession
        keys = KeyStore.load()
        session = SourceSession(keys=keys)
        t0 = time.time()
        try:
            now = state._utcnow()
            before = state.load_assets()
            cands = runner.collect(query=query, include=include, limit=limit, keys=keys,
                                   session=session, persist=True, now=now)
            after = state.load_assets()
            diff = watch_mod.diff_assets(before, after, now)
            findings, probed, result = [], 0, None
            targets = set(diff["new"]) | set(diff["changed"])
            sel = [c for c in cands if normalize.canon_key(c) in targets]
            if sel:
                sel = runner.enrich(sel, scope, session=session, keys=keys, query=query, include=include)
                res, dropped = runner.confirm(sel, scope, concurrency=concurrency, persist=True, now=now)
                findings, probed = res.findings, len(sel) - dropped
                result = json.loads(report.to_json(res))
        except Exception as exc:
            return self._json(500, {"error": "re-hunt failed: " + str(exc)[:200]})
        dur = "%.1fs" % (time.time() - t0)
        out = {"diff": diff, "candidates": len(cands), "probed": probed,
               "new": len(diff["new"]), "changed": len(diff["changed"]),
               "gone_dark": len(diff["gone_dark"]), "findings": len(findings), "dur": dur}
        if result is not None:
            rec = _record(query or "hunt", False, None,
                          "Re-hunt · %dnew/%dchg" % (len(diff["new"]), len(diff["changed"])), result, dur)
            out["id"] = rec["id"]
            out["result"] = result
        audit.record({"command": "web-hunt-rediff", "query": query, "candidates": len(cands),
                      "new": len(diff["new"]), "changed": len(diff["changed"]),
                      "gone_dark": len(diff["gone_dark"]), "probed": probed, "findings": len(findings)})
        return self._json(200, out)

    def _discover(self):
        """Enumerate a target's tools/resources BEFORE committing to a scan (the UI's
        'Discover' / test-connection button). Same authorization gate as a scan."""
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        target = str(body.get("target") or "").strip()
        if not target:
            return self._json(400, {"error": "target required"})
        stdio = bool(body.get("stdio"))
        sc = _active_scope(target, stdio)
        if sc is None:
            return self._json(403, {"error": "discovery of network target '" + target
                                    + "' is not authorized; start `mcploit serve --authorized --scope-file <f>` with an allowlist that includes it"})
        raw = ("stdio:" + target) if stdio else target
        try:
            from . import discovery
            eps = discovery.discover(Target(raw=raw, authorized=True), sc,
                                     dry_run=bool(body.get("dry_run")), timeout=10.0) or []
            errors = [e.capabilities.get("error") for e in eps]
            if not eps or all(errors):
                return self._json(200, {"error": "could not connect: " + str(next(iter(errors), "no endpoint found"))[:300]})
            out = []
            for e in eps:
                tools = getattr(e, "tools", None) or []
                res = getattr(e, "resources", None) or []
                tr = getattr(e, "transport", None)
                out.append({"target": getattr(e, "target", ""),
                            "transport": getattr(tr, "value", str(tr) if tr else ""),
                            "server": (getattr(e, "server_info", {}) or {}).get("name", "?"),
                            "unauth": getattr(e, "unauthenticated", None),
                            "tools": [{"name": getattr(t, "name", "?"),
                                       "description": (getattr(t, "description", "") or "")[:160]} for t in tools],
                            "resources": [getattr(r, "uri", None) or getattr(r, "name", "?") for r in res]})
            return self._json(200, {"endpoints": out,
                                    "n_tools": sum(len(e["tools"]) for e in out),
                                    "n_resources": sum(len(e["resources"]) for e in out)})
        except Exception as exc:
            return self._json(500, {"error": "discovery failed: " + str(exc)[:200]})

    def _scope_add(self):
        """Live 'Authorize target' — hot-adds a network target to the running session's
        allow-list without a restart. Only valid once the session is already --authorized
        with a real allow-list; it can never turn authorization on remotely, and it refuses
        '*' so it can't be used to recreate an unrestricted scope."""
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        value = (body.get("target") or "").strip()
        mode = _scope_mode()
        if mode == "disabled":
            return self._json(403, {"error": "network scanning is disabled for this session; "
                                    "restart `mcploit serve --authorized --scope-file <f>` to enable it"})
        if mode == "unrestricted":
            return self._json(400, {"error": "session scope is unrestricted (--authorized with no "
                                    "--scope-file); POST /api/scope/restrict first to start a real allow-list"})
        if not value:
            return self._json(400, {"error": "target required"})
        if value == "*":
            return self._json(400, {"error": "an unrestricted '*' entry is not accepted here"
                                    " — that requires restarting without --scope-file"})
        global _SCOPE_FILE
        if value not in _SCOPE.allow:
            _SCOPE.allow.append(value)
            _SCOPE_META[value] = {"added": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M"), "source": "ui"}
            if not _SCOPE_FILE:
                _SCOPE_FILE = _DEFAULT_SCOPE_FILE
            _persist_scope()
            audit.record({"command": "web-scope-add", "target": value})
        return self._json(200, _scope_state())

    def _scope_remove(self):
        body = self._read_body()
        if body is None:
            return self._json(400, {"error": "bad json"})
        value = (body.get("target") or "").strip()
        if _scope_mode() != "allowlisted":
            return self._json(400, {"error": "nothing to remove — session is not in allow-listed mode"})
        if value in _SCOPE.allow:
            _SCOPE.allow.remove(value)
            _SCOPE_META.pop(value, None)
            _persist_scope()
            audit.record({"command": "web-scope-remove", "target": value})
        return self._json(200, _scope_state())

    def _scope_restrict(self):
        """Narrow an unrestricted session (allow=['*']) to a fresh, empty allow-list. Safe to
        expose live because it can only ever reduce scope; the reverse (widening to
        unrestricted) is deliberately not offered here — that stays restart-only."""
        if _scope_mode() != "unrestricted":
            return self._json(400, {"error": "session is not unrestricted — nothing to restrict"})
        global _SCOPE_FILE
        _SCOPE.allow = []
        if not _SCOPE_FILE:
            _SCOPE_FILE = _DEFAULT_SCOPE_FILE
        _persist_scope()
        audit.record({"command": "web-scope-restrict"})
        return self._json(200, _scope_state())


class _Server(ThreadingHTTPServer):
    # On Windows, "address reuse" lets two servers share one port and the OLDER one keeps answering,
    # so a restart with a new scope would silently show the old session. Claim the port for real.
    allow_reuse_address = os.name != "nt"

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def serve(host="127.0.0.1", port=8765, open_browser=True, scope=None, scope_file=None):
    global _TOKEN, _HOST, _PORT, _SCOPE, _SCOPE_FILE, _SCOPE_META
    try:
        httpd = _Server((host, port), Handler)
    except OSError as exc:
        busy = exc.errno == errno.EADDRINUSE or getattr(exc, "winerror", 0) in (10013, 10048)
        print("error: " + ("port %d is already in use; stop the other server or pass --port" % port if busy
                           else "cannot listen on %s:%d: %s" % (host, port, exc)), file=sys.stderr)
        raise SystemExit(2)
    _HOST = host
    _PORT = port
    _SCOPE = scope
    _SCOPE_FILE = scope_file
    _SCOPE_META = {}
    if scope is not None and getattr(scope, "authorized", False) and list(scope.allow) != ["*"]:
        _SCOPE_META = {v: {"added": None, "source": "cli"} for v in scope.allow}
    _TOKEN = secrets.token_urlsafe(24)
    url = "http://%s:%d/?token=%s" % (host, port, _TOKEN)
    print("MCPloit UI on " + url)
    _mode = _scope_mode()
    if _mode == "disabled":
        _net = "DISABLED (start with --authorized + --scope-file to enable)"
    elif _mode == "unrestricted":
        _net = "UNRESTRICTED — every network host in scope (no --scope-file; narrow it live from Targets & scope)"
    else:
        _net = "authorized (%d target%s allow-listed)" % (len(scope.allow), "" if len(scope.allow) == 1 else "s")
    print("(listening on %s, API token-gated, Host-allow-listed; active network scans: %s; Ctrl-C to stop)" % (host, _net))
    if host not in ("127.0.0.1", "localhost", "::1") and not host.startswith("127."):
        print("warning: %s is not a loopback address. Anyone who can reach this port can load the page, and the page "
              "carries the session token." % host, file=sys.stderr)
    if open_browser:
        # Open the browser in a DAEMON THREAD — never inline. Some environments (e.g. a VS Code
        # remote terminal) intercept webbrowser.open() with a helper script that BLOCKS, which
        # would hang the server before serve_forever() ever runs and make every request time out.
        # Threading it means the browser attempt can't stall the server in any environment.
        def _open():
            try:
                import webbrowser
                webbrowser.open(url)
            except Exception:
                pass
        import threading
        threading.Thread(target=_open, daemon=True).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
