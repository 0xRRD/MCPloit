"""Pipeline: gate -> discover -> run modules (optional passive/timeout) -> score."""
from __future__ import annotations

import threading
from dataclasses import replace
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


class NothingToRun(ValueError):
    """Every requested module is unknown or switched off. Raised so it can never read as a clean scan."""


def plan_modules(target, modules=None, dry_run=False, options=None, passive=False):
    """Apply the safety gates. Returns (modules that will run, [(name, reason)] for those that will not)."""
    options = options or {}
    selected, skipped = [], []
    if modules:
        chosen = []
        for name in dict.fromkeys(modules):             # a repeated name must not run twice
            m = get_module(name)
            if m is None:
                skipped.append((name, "is not a known module"))
            else:
                chosen.append(m)
    else:
        chosen = all_modules()
    # A dry run previews against a mock endpoint, so anything that would contact the real target is
    # off, as it is in passive mode. Exploit modules make tool calls without setting requires_active.
    offline = "cannot run in a dry run" if dry_run else "cannot run with --passive" if passive else None
    for m in chosen:
        exploit, ai = getattr(m, "requires_exploit", False), getattr(m, "requires_ai_exploit", False)
        if offline and (exploit or ai or getattr(m, "requires_active", False)):
            reason = offline
        # Active-exploit modules fire NON-DESTRUCTIVE canary payloads at dangerous tools to
        # PROVE critical vulns; they run only when the operator opts in with --exploit.
        elif exploit and not options.get("exploit"):
            reason = "needs the exploit tier (--exploit)"
        # AI-adaptive tier: opt-in (--ai-exploit) AND an authorized target, fail-closed.
        elif ai and not (options.get("ai_exploit") and getattr(target, "authorized", False)):
            reason = "needs the AI-adaptive tier (--ai-exploit)"
        else:
            selected.append(m)
            continue
        skipped.append((m.name, reason))
    return selected, skipped


def _connected_target(target, endpoint):
    """The target as discovery reached it. For `host:port` the server may really be at /mcp, and a module
    that went back to the typed address would find nothing there and look like a clean result."""
    if endpoint is None or endpoint.transport.value not in ("http", "sse") or endpoint.capabilities.get("error"):
        return target
    if not (endpoint.url or "").startswith(("http://", "https://")):
        return target
    return replace(target, url=endpoint.url, transport=endpoint.transport.value)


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
    selected, skipped = plan_modules(target, modules, dry_run, options, passive)
    if not selected:
        raise NothingToRun("no module to run: " + "; ".join(n + " " + why for n, why in skipped))
    result = ScanResult(target=target.raw)
    if engagement:
        result.engagement = {k: v for k, v in engagement.items() if v is not None}
    result.endpoints = discovery.discover(target, scope, dry_run=dry_run, timeout=10.0)

    eps = result.endpoints or [None]
    real_eps = [e for e in eps if e is not None]
    tools = sum(len(getattr(e, "tools", []) or []) for e in real_eps)
    _emit("discover", {"endpoints": len(real_eps), "tools": tools, "modules": len(selected)})

    for endpoint in eps:
        ctx = Context(target=_connected_target(target, endpoint), endpoint=endpoint, scope=scope, options=options or {})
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
