"""Pipeline: gate -> discover -> run modules (optional passive/timeout) -> score."""
from __future__ import annotations

import threading
from datetime import datetime, timezone

from . import discovery, triage
from .base import Context, all_modules, get_module
from .models import Finding, ScanResult, Severity, Target

# registration side effects
from . import modules as _m            # noqa: F401
from . import modules_pkg as _mp       # noqa: F401
from . import modules_auth as _ma      # noqa: F401
from . import modules_a2a as _maa      # noqa: F401
from . import modules_squat as _msq    # noqa: F401
from . import modules_indirect as _mi  # noqa: F401
from . import modules_extra as _mex  # noqa: F401
from . import modules_osv as _mosv  # noqa: F401
from . import modules_leastpriv as _mlp  # noqa: F401
from . import modules_secrets as _msec  # noqa: F401
from . import modules_fuzz as _mfz  # noqa: F401
from . import modules_sysprompt as _msp  # noqa: F401
from . import modules_discover_hidden as _mdh  # noqa: F401
from . import modules_authz as _maz  # noqa: F401
from . import modules_inference as _minf  # noqa: F401
from . import modules_elicit as _mel  # noqa: F401
from . import modules_oauth as _moa  # noqa: F401
from . import modules_roots as _mrt  # noqa: F401
from . import modules_exploit as _mexp  # noqa: F401
from . import modules_toxicflow as _mtf  # noqa: F401
from . import modules_baitswitch as _mbs  # noqa: F401
from . import modules_tasks as _mtsk  # noqa: F401
from . import modules_session as _msess  # noqa: F401
from . import modules_amplify as _mamp  # noqa: F401
from . import modules_extensions as _mext2  # noqa: F401
from . import modules_metadata_spoof as _mms  # noqa: F401
from . import modules_ssti as _mssti  # noqa: F401
from . import modules_nosqli as _mnosql  # noqa: F401
from . import modules_deserial as _mdes  # noqa: F401
from . import modules_xxe as _mxxe  # noqa: F401
from . import modules_ldap as _mldap  # noqa: F401
from . import modules_graphql as _mgql  # noqa: F401
from . import modules_ai_exploit as _mae  # noqa: F401

from . import taxonomy_map as _tx
_tx.apply()  # stamp 5-framework mapping onto modules


def _run_module(module, ctx, timeout):
    if timeout is None:
        try:
            return module.run(ctx)
        except Exception:
            return []
    box = {}

    def runner():
        try:
            box["r"] = module.run(ctx)
        except Exception as exc:
            box["e"] = exc

    t = threading.Thread(target=runner, daemon=True)
    t.start()
    t.join(timeout)
    if t.is_alive():
        tgt = getattr(ctx.endpoint, "target", "") if ctx.endpoint else ctx.target.raw
        return [Finding(id="timeout", module=module.name,
                        title="module timed out (> " + str(timeout) + "s) and was abandoned",
                        severity=Severity.INFO, description="Per-module watchdog fired; scan continued.",
                        target=tgt)]
    if "e" in box:
        return []
    return box.get("r", [])


def run_scan(target, scope, modules=None, dry_run=False, options=None,
             passive=False, timeout=None, engagement=None, on_event=None):
    """Run a scan. If on_event(kind, data) is provided, it is called with live
    progress (discover / module-start / finding / module-done) so callers can
    stream the run (e.g. the web UI's SSE endpoint). Strictly additive: with
    on_event=None behaviour is identical to before."""
    def _emit(kind, data):
        if on_event:
            try:
                on_event(kind, data)
            except Exception:
                pass

    scope.require()
    result = ScanResult(target=target.raw)
    if engagement:
        result.engagement = {k: v for k, v in engagement.items() if v is not None}
    result.endpoints = discovery.discover(target, scope, dry_run=dry_run, timeout=10.0)
    selected = [get_module(m) for m in modules] if modules else all_modules()
    selected = [m for m in selected if m is not None]
    # dry-run is an OFFLINE preview (mock endpoint); active modules have no live target to
    # probe and would try to connect (and can hang on name resolution), so dry-run is passive too.
    if passive or dry_run:
        selected = [m for m in selected if not getattr(m, "requires_active", False)]
    # Active-exploit modules fire NON-DESTRUCTIVE canary payloads at dangerous tools to
    # PROVE critical vulns; they run only when the operator opts in with --exploit.
    if not (options or {}).get("exploit"):
        selected = [m for m in selected if not getattr(m, "requires_exploit", False)]
    # AI-adaptive tier: opt-in (--ai-exploit) AND an authorized target, fail-closed. Mirrors the
    # --exploit gate plus the authorization requirement; getattr keeps pre-AI callers unaffected.
    if not ((options or {}).get("ai_exploit") and getattr(target, "authorized", False)):
        selected = [m for m in selected if not getattr(m, "requires_ai_exploit", False)]

    eps = result.endpoints or [None]
    real_eps = [e for e in eps if e is not None]
    tools = sum(len(getattr(e, "tools", []) or []) for e in real_eps)
    _emit("discover", {"endpoints": len(real_eps), "tools": tools, "modules": len(selected)})

    for endpoint in eps:
        ctx = Context(target=target, endpoint=endpoint, scope=scope, options=options or {})
        for module in selected:
            _emit("module-start", {"module": module.name})
            fs = _run_module(module, ctx, timeout)
            for f in fs:
                _emit("finding", {"module": f.module, "title": f.title,
                                  "severity": getattr(f.severity, "value", str(f.severity)),
                                  "confirmation": getattr(f, "confirmation", "detected")})
            result.findings.extend(fs)
            _emit("module-done", {"module": module.name, "n": len(fs)})

    triage.score(result)
    result.finished = datetime.now(timezone.utc).isoformat()
    return result
