"""MCPloit command-line interface (stdlib argparse — zero third-party deps)."""
from __future__ import annotations

import argparse
import json as _json
import os
import sys

from . import __version__, catalog, engine, profiles as profiles_mod, report
from .a2a import cards as a2a_cards
from .base import all_modules, get_module
from .byoe import loader as byoe_loader, payloads as byoe_payloads, plugins as byoe_plugins
from .mcp.transport_stdio import split_command
from .models import Target
from . import audit
from .scope import Scope, ScopeError


def _scope(authorized, scope_file):
    if scope_file:
        return Scope.from_file(scope_file, authorized=authorized)
    return Scope(authorized=authorized, allow=["*"] if authorized else [])


def _load_advertised_card(spec):
    """Load an advertised server-card / pinned baseline for metadata.spoof from a FILE path or
    inline JSON. Returns a raw_hit-shaped dict (passthrough if it already carries
    server_card/oauth_protected_resource, else wrapped as {'server_card': <card>}), or None.
    File/JSON only — a card URL belongs to the scope-gated `hunt --probe` wellknown source."""
    if not spec:
        return None
    text = spec
    try:
        if os.path.exists(spec):
            with open(spec, encoding="utf-8") as fh:
                text = fh.read()
    except Exception:
        pass
    try:
        data = _json.loads(text)
    except Exception:
        print("warning: --advertised-card is not readable JSON; ignoring", file=sys.stderr)
        return None
    if not isinstance(data, dict):
        return None
    if "server_card" in data or "oauth_protected_resource" in data:
        return data
    return {"server_card": data}


def _semantic_cfg(args):
    """Build the optional semantic-layer config from CLI flags, or None when --semantic is absent.
    Default OFF => the base tool stays zero-dependency. Egress stays loopback-only unless
    --semantic-allow-remote is passed (enforced fail-closed in llm_provider)."""
    if not getattr(args, "semantic", False):
        return None
    return {"url": getattr(args, "semantic_url", None),
            "model": getattr(args, "semantic_model", None),
            "timeout": getattr(args, "semantic_timeout", None),
            "allow_remote": getattr(args, "semantic_allow_remote", False)}


def _warn_open_scope(args):
    """G2: `--authorized` without `--scope-file` leaves the scope UNRESTRICTED
    (allow=['*']). Warn on network targets so a fail-closed allowlist is a
    conscious choice rather than a silent default."""
    if getattr(args, "authorized", False) and not getattr(args, "scope_file", None) \
            and not getattr(args, "stdio", False):
        print("warning: no --scope-file — scope is UNRESTRICTED (any network host is in scope). "
              "Pass --scope-file to fail-closed to an allowlist.", file=sys.stderr)


def _refuse_open_scope(scope):
    """Fail-closed gate for the active hunt --probe path. Unlike a single human-typed
    target (where an unrestricted scope is a warned convenience), probing MACHINE-GENERATED
    internet candidates with an open scope means 'actively scan every host discovery
    returned' — so it is REFUSED. Active probing requires a concrete, non-wildcard
    allowlist. Returns True (caller should exit 2) when the scope is unsafe."""
    if scope is None or not scope.allow or scope.is_open():
        print("error: `hunt --probe` requires --scope-file with an explicit, non-wildcard "
              "allowlist (a '*' or missing scope is refused). Passive discovery does NOT "
              "authorize probing every host it found.", file=sys.stderr)
        return True
    return False


def _gate(args, *targets):
    """Scope gate for a command: authorized, and every NETWORK target inside the allowlist (stdio
    targets are local launch commands). Returns the Scope, or None once the refusal is printed."""
    try:
        scope = _scope(args.authorized, args.scope_file)
        scope.require()
    except ScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return None
    if not getattr(args, "stdio", False):
        for target in targets:
            if not scope.contains(target):
                print(f"error: target '{target}' is not in the authorized scope (--scope-file)", file=sys.stderr)
                return None
        if targets:
            _warn_open_scope(args)
    return scope


def _not_tested(reason, findings=0):
    """Say plainly that the target could not be enumerated, so silence never reads as 'clean'."""
    print(f"error: could not connect to the target: {reason}", file=sys.stderr)
    print("       " + ("Only checks that work without a session ran." if findings
                       else "It was NOT tested; this is not a clean result."), file=sys.stderr)
    return 2


class _ScanProgress:
    """Stream lightweight scan progress to STDERR so a slow run (e.g. over SSE)
    doesn't look frozen. stdout (the report) is never touched. On a TTY it shows a
    single overwriting status line; off a TTY (pipe/CI) it prints just a start
    banner + a final summary, so captured output stays clean."""

    def __init__(self, target):
        self.target = target
        self.total = self.done = self.findings = 0
        self.tty = sys.stderr.isatty()

    def __call__(self, kind, data):
        try:
            if kind == "discover":
                self.total = data.get("modules", 0)
                sys.stderr.write("  scanning %s — %d modules, %d tools\n"
                                 % (self.target, self.total, data.get("tools", 0)))
                sys.stderr.flush()
            elif kind == "finding":
                self.findings += 1
            elif kind == "module-start" and self.tty:
                sys.stderr.write("\r  ▸ [%d/%d] %-26s %d findings "
                                 % (self.done, self.total, (data.get("module") or "")[:26], self.findings))
                sys.stderr.flush()
            elif kind == "module-done":
                self.done += 1
        except Exception:
            pass

    def finish(self):
        pad = (" " * 24) if self.tty else ""
        prefix = "\r" if self.tty else "  "
        sys.stderr.write("%s✓ scanned %d modules, %d findings%s\n"
                         % (prefix, self.done, self.findings, pad))
        sys.stderr.flush()


def _add_packs(args):
    """Load the packs named on the command line. False when one is unusable: scanning without the
    rules the operator asked for would look like they found nothing."""
    for flag, loader in (("signatures", byoe_loader), ("payloads", byoe_payloads)):
        for p in (getattr(args, flag, None) or []):
            try:
                loader.add_pack(p)
            except byoe_loader.PackError as exc:
                print(f"error: cannot use --{flag} {p}: {exc}", file=sys.stderr)
                return False
    return True


def _cmd_version(_args):
    print(f"MCPloit {__version__}")
    return 0


def _cmd_list_modules(_args):
    def tier(m):
        return ("ai-exploit" if getattr(m, "requires_ai_exploit", False)
                else "exploit" if getattr(m, "requires_exploit", False)
                else "active" if m.requires_active else "passive")
    rows = [("NAME", "SEVERITY", "TIER", "MS / OWASP-ASI")]
    for m in all_modules():
        rows.append((m.name, getattr(m, "severity", "info"),
                     tier(m),
                     f"{m.taxonomy.get('ms', '')} / {m.taxonomy.get('owasp_asi', '')}"))
    widths = [max(len(r[i]) for r in rows) for i in range(len(rows[0]))]
    for r in rows:
        print("  ".join(c.ljust(widths[i]) for i, c in enumerate(r)))
    print(f"\nsignature rules loaded: {len(byoe_loader.active_rules())}; "
          f"payloads: {len(byoe_payloads.active_payloads())}")
    return 0


def _cmd_discover(args):
    try:
        scope = _scope(args.authorized, args.scope_file)
        scope.require()
    except ScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not args.stdio and not scope.contains(args.target):
        print(f"error: target '{args.target}' is not in the authorized scope (--scope-file)", file=sys.stderr)
        return 2
    _warn_open_scope(args)
    if not _add_packs(args):
        return 2
    raw = ("stdio:" + args.target) if args.stdio else args.target
    result = engine.run_scan(Target(raw=raw, authorized=args.authorized), scope,
                             modules=["disclosure"], dry_run=args.dry_run)
    if not result.endpoints:
        print("no endpoints found")
    for ep in result.endpoints:
        err = ep.capabilities.get("error")
        if err:
            print(f"[{ep.transport.value}] {ep.url}  ERROR: {err}")
            continue
        server = ep.server_info.get("name", "?")
        print(f"[{ep.transport.value}] {ep.url}  server={server}  "
              f"tools={[t.name for t in ep.tools]}  "
              f"instructions={'yes' if ep.instructions else 'no'}  unauth={ep.unauthenticated}")
    return 0 if any(not ep.capabilities.get("error") for ep in result.endpoints) else 2


def _cmd_run(args):
    try:
        scope = _scope(args.authorized, args.scope_file)
        scope.require()
    except ScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not args.stdio and not scope.contains(args.target):
        print(f"error: target '{args.target}' is not in the authorized scope (--scope-file)", file=sys.stderr)
        return 2
    for src in (getattr(args, k, None) for k in ("a2a_card", "a2a_legit", "a2a_rogue")):
        if src and a2a_cards.is_url(src) and not scope.contains(src):
            print(f"error: agent card '{src}' is not in the authorized scope (--scope-file)", file=sys.stderr)
            return 2
    _warn_open_scope(args)
    if not _add_packs(args):
        return 2
    raw = ("stdio:" + args.target) if args.stdio else args.target
    mods = None
    if getattr(args, "modules", None) is not None:
        mods = [m.strip() for m in args.modules.split(",") if m.strip()]
        if not mods:
            print("error: --modules is empty (see `mcploit list-modules`)", file=sys.stderr)
            return 2
    elif getattr(args, "profile", None):
        prof = profiles_mod.load_profile(args.profile)
        mods = (prof.get("modules") or None) if prof else catalog.resolve_profile(args.profile)
        if prof is None and mods is None:
            print(f"error: profile '{args.profile}' not found", file=sys.stderr)
            return 2
        if not isinstance(mods, (list, type(None))):
            print(f"error: profile '{args.profile}': 'modules' must be a list of module names", file=sys.stderr)
            return 2
        if mods:                                    # an empty list means "no filter" (full)
            mods = catalog.with_tiers(mods, getattr(args, "exploit", False), getattr(args, "ai_exploit", False))
    unknown = [str(m) for m in mods or [] if get_module(m) is None]
    if unknown:
        print("error: unknown module(s): " + ", ".join(unknown) + " (see `mcploit list-modules`)", file=sys.stderr)
        return 2
    options = {"mcp_config": getattr(args, "mcp_config", None),
               "advertised": _load_advertised_card(getattr(args, "advertised_card", None)),
               "advertised_source": "card-file" if getattr(args, "advertised_card", None) else None,
               "a2a_card": getattr(args, "a2a_card", None),
               "a2a_legit": getattr(args, "a2a_legit", None),
               "a2a_rogue": getattr(args, "a2a_rogue", None),
               "tool_registry": getattr(args, "tool_registry", None),
               "re_pin": getattr(args, "re_pin", False),
               "osv": getattr(args, "osv", False),
               "exploit": getattr(args, "exploit", False),
               "ai_exploit": getattr(args, "ai_exploit", False),
               "ai_provider": getattr(args, "ai_provider", None),
               "ai_base": getattr(args, "ai_base", None),
               "ai_model": getattr(args, "ai_model", None),
               "ai_allow_remote": getattr(args, "ai_allow_remote", False),
               "identity_a": getattr(args, "identity_a", None),
               "identity_b": getattr(args, "identity_b", None),
               "authz_value": getattr(args, "authz_value", None),
               "semantic": _semantic_cfg(args)}
    engagement = {"operator": getattr(args, "operator", None), "ticket": getattr(args, "ticket", None),
                  "engagement": getattr(args, "engagement", None), "scope_file": args.scope_file}
    progress = None
    if args.format == "terminal" and not getattr(args, "no_progress", False):
        progress = _ScanProgress(raw)
    target, passive = Target(raw=raw, authorized=args.authorized), getattr(args, "passive", False)
    selected, skipped = engine.plan_modules(target, mods, args.dry_run, options, passive)
    if mods and selected:
        for name, why in skipped:
            print(f"note: {name} did not run: it {why}", file=sys.stderr)
    elif not mods and (args.dry_run or passive) and (options["exploit"] or options["ai_exploit"]):
        print("note: the exploit tier did not run: it cannot run "
              + ("in a dry run" if args.dry_run else "with --passive"), file=sys.stderr)
    try:
        result = engine.run_scan(target, scope, modules=mods, dry_run=args.dry_run, options=options,
                                 passive=passive, timeout=getattr(args, "timeout", None),
                                 engagement=engagement, on_event=progress)
    except engine.NothingToRun as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if progress:
        progress.finish()
    audit.record({"command": "run", "target": raw, "operator": getattr(args, "operator", None),
                  "ticket": getattr(args, "ticket", None), "scope_file": args.scope_file,
                  "findings": len(result.findings), "risk": result.risk_score})
    unreachable = report.connect_error(result) or (None if result.endpoints else "no endpoint responded")
    if args.format == "terminal":
        risk = "NOT TESTED" if unreachable and not result.findings else f"risk={result.risk_score}"
        print(f"MCPloit — {result.target}  ({risk}, findings={len(result.findings)})")
        for f in result.findings:
            print(f"  [{f.severity.value:>8}] {f.module:<22} {f.title}")
        text = None
    else:
        text = {"json": report.to_json, "sarif": report.to_sarif, "html": report.to_html}[args.format](result)
    if args.output:
        payload = text if text is not None else report.to_json(result)
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(payload)
        print(f"wrote {args.output}")
    elif text is not None:
        print(text)
    if getattr(args, "summary", False):
        print(report.to_summary_text(result))
    fo = getattr(args, "fail_on", None)
    if fo:
        order = ["info", "low", "medium", "high", "critical"]
        thr = order.index(fo)
        if any(order.index(f.severity.value) >= thr for f in result.findings):
            print("CI gate: findings at or above '%s' present -> failing (exit 2)" % fo, file=sys.stderr)
            return 2
    if unreachable:
        return _not_tested(unreachable, len(result.findings))
    return 0


def _cmd_clients(args):
    import json as _j
    from . import client_discovery
    servers = client_discovery.discover_clients(extra_roots=args.root)
    audit.record({"command": "clients", "found": len(servers)})
    if args.format == "json":
        print(_j.dumps(servers, indent=2))
        return 0
    if not servers:
        print("no MCP servers found in local client configs")
        return 0
    print(f"MCPloit client discovery — {len(servers)} configured MCP server(s):")
    for s in servers:
        print(f"  [{s['client']:<14}] {s['name']:<20} {s['kind']:<5} {s['launch']}")
    print("\nScan one with:  mcploit run \"<launch>\" --stdio --authorized   (or the URL for http/sse)")
    return 0


def _cmd_skills(args):
    import os
    from . import skills_scan
    if not args.authorized:
        print("error: pass --authorized to confirm you may scan this path", file=sys.stderr)
        return 2
    if not os.path.exists(args.path):
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return 2
    result = skills_scan.scan_skills(args.path)
    audit.record({"command": "skills", "path": args.path, "findings": len(result.findings)})
    if args.format == "terminal":
        print(f"MCPloit skills scan — {result.target}  (findings={len(result.findings)})")
        for f in sorted(result.findings, key=lambda x: x.severity.value):
            print(f"  [{f.severity.value:>8}] {f.module:<18} {f.title}")
        if not result.findings:
            print("  (clean)")
        return 0
    text = {"json": report.to_json, "sarif": report.to_sarif, "html": report.to_html}[args.format](result)
    if args.output:
        open(args.output, "w", encoding="utf-8").write(text)
        print(f"wrote {args.output}")
    else:
        print(text)
    return 0


def _cmd_a2a(args):
    scope = _gate(args, *([args.source] if a2a_cards.is_url(args.source) else []))
    if scope is None:
        return 2
    try:
        card, insecure = a2a_cards.load_card(args.source, scope)
    except Exception as exc:
        print(f"error loading card: {exc}", file=sys.stderr)
        return 2
    findings = a2a_cards.check_card(card, args.source, insecure)
    print(f"A2A card: {args.source}  (name={card.get('name', '?')})")
    if not findings:
        print("  no issues found")
    for title, sev, ev in findings:
        print(f"  [{sev:>6}] {title}  | {ev}")
    return 0


def _cmd_selftest(_args):
    from . import netdiscovery, paths
    from .models import Target as T
    ok = True
    names = {m.name for m in all_modules()}
    ok &= {"disclosure", "toolpoison.detect", "linejump", "agentcard.spoof",
           "rugpull.baseline", "pkg.secrets"} <= names
    try:
        Scope(authorized=False).require()
        ok = False
    except ScopeError:
        pass
    r = engine.run_scan(T(raw="mock", authorized=True), Scope(authorized=True, allow=["*"]), dry_run=True)
    mods = {f.module for f in r.findings}
    ok &= {"toolpoison.detect", "disclosure", "linejump"} <= mods
    ok &= r.risk_score >= 8.0
    ok &= "2.1.0" in report.to_sarif(r) and "MCPloit report" in report.to_html(r)
    # every kind of data file came with the installation
    ok &= bool(byoe_loader.active_rules() and byoe_payloads.active_payloads() and netdiscovery.load_fingerprints())
    ok &= bool(profiles_mod.load_profile("quick")) and os.path.exists(paths.UI_INDEX) and bool(os.listdir(paths.packs("allowlists")))
    print("selftest:", "PASS" if ok else "FAIL",
          f"(modules={len(names)}, findings={len(r.findings)}, risk={r.risk_score}, "
          f"rules={len(byoe_loader.active_rules())})")
    return 0 if ok else 1


def _cmd_proxy(args):
    if not args.authorized:
        print("error: pass --authorized (you are relaying a local server you control)", file=sys.stderr)
        return 2
    if not args.stdio:
        print("error: proxy currently supports --stdio targets only", file=sys.stderr)
        return 2
    from .proxy import stdio_relay
    stdio_relay.run_relay(split_command(args.target), mutate=args.mutate, record=args.record)
    return 0


def _cmd_scan(args):
    try:
        scope = _scope(args.authorized, args.scope_file)
        scope.require()
    except ScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    from . import netdiscovery as nd
    from . import throttle
    _warn_open_scope(args)
    hosts = list(nd.expand_targets(args.target))
    skipped = sum(1 for h in hosts if not scope.contains(h))
    if hosts and skipped == len(hosts):
        print(f"error: target '{args.target}' is not in the authorized scope (--scope-file)", file=sys.stderr)
        return 2
    if skipped:
        print(f"note: skipping {skipped} of {len(hosts)} hosts that are not in scope", file=sys.stderr)
    limiter = throttle.RateLimiter(args.rate) if getattr(args, "rate", None) else None
    result = nd.scan(args.target, scope=scope, timeout=args.connect_timeout,
                     max_workers=args.max_concurrency, limiter=limiter)
    audit.record({"command": "scan", "target": args.target, "scope_file": args.scope_file,
                  "services": len(result.endpoints), "findings": len(result.findings)})
    if args.format == "terminal":
        print(f"MCPloit scan — {result.target}  (services={len(result.endpoints)}, findings={len(result.findings)})")
        for ep in result.endpoints:
            print(f"  {ep.target:<22} {ep.server_info.get('name','?')}  {ep.url}")
        for f in result.findings:
            print(f"  [{f.severity.value:>8}] {f.module:<12} {f.title}")
        return 0
    text = {"json": report.to_json, "sarif": report.to_sarif, "html": report.to_html}[args.format](result)
    if args.output:
        open(args.output, "w", encoding="utf-8").write(text); print(f"wrote {args.output}")
    else:
        print(text)
    return 0


def _emit_candidates(cands, fmt):
    import json as _j

    def _row(c):
        return {"source": c.source, "url": c.url, "host": c.host, "port": c.port,
                "transport": getattr(c.transport, "value", None), "confidence": c.confidence,
                "query": c.query}
    if fmt == "jsonl":
        for c in cands:
            print(_j.dumps(_row(c)))
        return
    if fmt == "json":
        print(_j.dumps([_row(c) for c in cands], indent=2))
        return
    print(f"MCPloit hunt — {len(cands)} candidate MCP server(s) (passive OSINT; NOT probed):")
    for c in cands:
        print(f"  [{c.source:<18}] {c.confidence:<6} {c.url or c.host}")
    if cands:
        print("\nProbe IN-SCOPE candidates:  mcploit hunt \"<query>\" --source ... "
              "--probe --authorized --scope-file <allowlist>")


def _cmd_sources(args):
    import json as _j
    from . import sources as _srcs  # noqa: F401  (registers all built-in sources)
    from .base import all_sources
    from .sources.keys import KeyStore
    ks = KeyStore.load()
    rows = []
    for s in all_sources():
        key_ok = all(ks.has(k) for k in (s.required_keys or ())) if s.needs_key else True
        rows.append({"name": s.name, "passive": s.passive, "needs_key": s.needs_key,
                     "default": s.default, "key_present": key_ok, "description": s.description})
    audit.record({"command": "sources", "found": len(rows)})   # never keys
    if args.format == "json":
        print(_j.dumps(rows, indent=2))
        return 0
    print("MCPloit discovery sources:")
    print("  " + "  ".join(h.ljust(10) for h in ("NAME", "PASSIVE", "NEEDS-KEY", "KEY?", "DEFAULT")))
    for r in rows:
        print("  " + "  ".join(str(x).ljust(10) for x in (
            r["name"],
            "yes" if r["passive"] else "no",
            "yes" if r["needs_key"] else "no",
            ("yes" if r["key_present"] else "no") if r["needs_key"] else "-",
            "yes" if r["default"] else "no")))
    return 0


def _hunt_watch_alert(cycle, cands, diff, findings, probed, after):
    import time
    print("%s  cycle %d  candidates=%d  new=%d changed=%d gone-dark=%d  probed=%d findings=%d" % (
        time.strftime("%H:%M:%S"), cycle, len(cands), len(diff["new"]), len(diff["changed"]),
        len(diff["gone_dark"]), probed, len(findings)))
    for k in diff["new"][:20]:
        fp = (after.get(k) or {}).get("fingerprint") or {}
        print("  NEW      %s  server=%s tools=%d" % (k, fp.get("server", "?"), len(fp.get("tools") or [])))
    for k in diff["changed"][:20]:
        fp = (after.get(k) or {}).get("fingerprint") or {}
        print("  CHANGED  %s  tools_hash=%s" % (k, fp.get("tools_hash", "?")))
    for k in diff["gone_dark"][:20]:
        print("  DARK     %s  (not re-seen this cycle)" % k)
    for f in findings:
        print("  [%s] %s  %s" % (getattr(f.severity, "value", f.severity), f.module, f.title))
    sys.stdout.flush()


def _hunt_watch(args, keys, limiter, session, include, exclude):
    """Continuous fleet loop: re-hunt -> diff the asset store -> confirm ONLY new/changed
    in-scope through the bounded pool -> alert. Scope is rebuilt + re-enforced EVERY cycle (a scope
    regression stops probing immediately, passive discovery continues). --watch always persists (the
    diff is computed against the store). --once / --max-cycles bound it; Ctrl-C exits cleanly."""
    import time
    from . import state, watch as watch_mod
    from .sources import normalize, runner
    if getattr(args, "no_store", False):
        print("note: --watch always persists (the fleet diff needs the asset store); ignoring --no-store",
              file=sys.stderr)
    cycle = 0
    try:
        while True:
            cycle += 1
            try:                                             # per-cycle isolation: a transient source /
                now = state._utcnow()                        # network / store error must NOT kill the daemon
                scope, probe_ok = None, False
                if args.probe:                               # re-enforce scope EVERY cycle
                    try:
                        scope = _scope(args.authorized, args.scope_file)
                        scope.require()
                        probe_ok = not _refuse_open_scope(scope)
                    except ScopeError as exc:
                        print(f"error: {exc}", file=sys.stderr)
                        probe_ok = False
                before = state.load_assets()
                cands = runner.collect(query=args.query, include=include, exclude=exclude,
                                       limit=args.limit, keys=keys, session=session, persist=True, now=now)
                after = state.load_assets()
                diff = watch_mod.diff_assets(before, after, now)
                findings, probed = [], 0
                if args.probe and probe_ok:                  # confirm ONLY new/changed, in-scope
                    targets = set(diff["new"]) | set(diff["changed"])
                    sel = [dt for dt in cands if normalize.canon_key(dt) in targets]
                    if sel:
                        sel = runner.enrich(sel, scope, session=session, keys=keys, query=args.query,
                                            include=include, exclude=exclude)
                        res, dropped = runner.confirm(sel, scope, timeout=getattr(args, "timeout", None),
                                                      limiter=limiter, concurrency=getattr(args, "concurrency", 1),
                                                      persist=True, now=now)
                        findings, probed = res.findings, len(sel) - dropped
                _hunt_watch_alert(cycle, cands, diff, findings, probed, after)
                audit.record({"command": "hunt-watch", "cycle": cycle, "query": args.query,
                              "new": len(diff["new"]), "changed": len(diff["changed"]),
                              "gone_dark": len(diff["gone_dark"]), "probed": probed,
                              "findings": len(findings), "operator": getattr(args, "operator", None),
                              "ticket": getattr(args, "ticket", None), "scope_file": args.scope_file})
            except Exception as exc:                         # NB: KeyboardInterrupt is BaseException -> still exits
                print("%s  cycle %d  ERROR: %s" % (time.strftime("%H:%M:%S"), cycle, exc), file=sys.stderr)
                audit.record({"command": "hunt-watch", "cycle": cycle, "query": args.query,
                              "error": str(exc)[:200], "operator": getattr(args, "operator", None),
                              "ticket": getattr(args, "ticket", None), "scope_file": args.scope_file})
            if args.once or (getattr(args, "max_cycles", 0) and cycle >= args.max_cycles):
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_hunt(args):
    from . import sources as _srcs  # noqa: F401  (registers all built-in sources)
    from . import throttle
    from .sources import runner
    from .sources.keys import KeyStore
    from .sources.session import SourceSession
    keys = KeyStore.load(getattr(args, "keys_file", None))
    limiter = throttle.RateLimiter(args.rate) if getattr(args, "rate", None) else None
    session = SourceSession(keys=keys, limiter=limiter, no_cache=getattr(args, "no_cache", False))
    include = args.source.split(",") if args.source else None
    exclude = args.exclude_source.split(",") if getattr(args, "exclude_source", None) else None
    persist = not getattr(args, "no_store", False)
    if getattr(args, "watch", False):
        return _hunt_watch(args, keys, limiter, session, include, exclude)
    if args.probe:                                   # ACTIVE path: fail closed before anything is collected
        try:
            scope = _scope(args.authorized, args.scope_file)
            scope.require()
        except ScopeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        if _refuse_open_scope(scope):
            return 2
    _store = {}

    def _on_ev(kind, data, _s=_store):
        if kind == "assets":
            _s.update(data)

    cands = runner.collect(query=args.query, include=include, exclude=exclude,
                           limit=args.limit, keys=keys, session=session,
                           persist=persist, on_event=_on_ev)
    audit.record({"command": "hunt", "query": args.query, "sources": include or "default",
                  "candidates": len(cands), "assets_added": _store.get("added"),
                  "assets_updated": _store.get("updated"), "assets_total": _store.get("total"),
                  "operator": getattr(args, "operator", None),
                  "ticket": getattr(args, "ticket", None), "scope_file": args.scope_file})  # never keys
    if persist and _store:
        msg = "asset store: +%d new, %d updated (%d total)" % (
            _store.get("added", 0), _store.get("updated", 0), _store.get("total", 0))
        if _store.get("evicted"):
            msg += "; evicted %d least-recently-seen" % _store["evicted"]
        print(msg, file=sys.stderr)
    if not args.probe:
        _emit_candidates(cands, args.format if args.format in ("terminal", "json", "jsonl") else "terminal")
        return 0
    # ACTIVE enrichment (scope-gated): fold advertised metadata from any named active source
    # (e.g. wellknown) into the in-scope candidates before the confirm handshake.
    cands = runner.enrich(cands, scope, session=session, keys=keys, query=args.query,
                          include=include, exclude=exclude)
    res, dropped = runner.confirm(cands, scope, timeout=getattr(args, "timeout", None), limiter=limiter,
                                  concurrency=getattr(args, "concurrency", 1), persist=persist)
    if dropped:
        print(f"note: {dropped} candidate(s) dropped — not in the authorized scope (add their CIDR/host)",
              file=sys.stderr)
    audit.record({"command": "hunt-probe", "query": args.query, "candidates": len(cands),
                  "probed": len(cands) - dropped, "dropped": dropped,
                  "findings": len(res.findings), "risk": res.risk_score,
                  "operator": getattr(args, "operator", None), "ticket": getattr(args, "ticket", None),
                  "scope_file": args.scope_file})
    if args.format in ("terminal", "jsonl"):
        print(f"MCPloit hunt — {args.query or '(default dork)'}  "
              f"(candidates={len(cands)}, probed={len(cands) - dropped}, "
              f"risk={res.risk_score}, findings={len(res.findings)})")
        for f in res.findings:
            print(f"  [{f.severity.value:>8}] {f.module:<22} {f.title}")
        return 0
    text = {"json": report.to_json, "sarif": report.to_sarif, "html": report.to_html}[args.format](res)
    if args.output:
        open(args.output, "w", encoding="utf-8").write(text)
        print(f"wrote {args.output}")
    else:
        print(text)
    return 0


def _cmd_baseline(args):
    from . import state
    b = state.load_baselines()
    if args.action == "list":
        if not b:
            print("(no baselines)")
        for k, v in b.items():
            print(v[:12] + "  " + k)
    elif args.action == "clear":
        state.save_baselines({})
        print("cleared " + str(len(b)) + " baseline(s)")
    return 0


def _cmd_assets(args):
    """Inspect / prune the persistent OSINT asset store (the hunt inventory). Secret-free by
    construction — it only ever held identity + provenance + an advertised fingerprint."""
    from . import state
    assets = state.load_assets()
    if args.action == "clear":
        state.save_assets({})
        print("cleared %d asset(s)" % len(assets))
        return 0
    if args.action == "forget":
        target = args.target or ""
        victims = [k for k, a in assets.items()
                   if k == target or (a.get("host") or "") == target or (target and target in k)]
        for k in victims:
            del assets[k]
        state.save_assets(assets)
        print("forgot %d asset(s) matching %r" % (len(victims), target))
        return 0
    rows = list(assets.items())
    if getattr(args, "source", None):
        rows = [(k, a) for k, a in rows if args.source in (a.get("sources") or [])]
    if getattr(args, "host", None):
        rows = [(k, a) for k, a in rows if args.host in (a.get("host") or "")]
    rows.sort()
    if getattr(args, "format", "terminal") == "json":
        print(_json.dumps(dict(rows), indent=2, sort_keys=True))
        return 0
    if not rows:
        print("(no assets)")
        return 0
    for k, a in rows:
        status = "confirmed" if a.get("confirmed") else "candidate"
        print("  %-44s %-7s x%-4d [%s] %s" % (
            k[:44], a.get("confidence", "?"), a.get("times_seen", 1),
            ",".join(a.get("sources") or []), status))
    print("  -- %d asset(s)" % len(rows))
    return 0


def _cmd_correlate(args):
    """Fleet correlation over the persistent asset store — recurring tool-set / recurring tool /
    typosquat across hosts. Read-only, offline, secret-free (reads only the hunt inventory). The
    findings are OSINT-derived INTELLIGENCE (breadth), NOT proven exploitability."""
    from . import state, fleet, report
    assets = state.load_assets()
    if getattr(args, "source", None):
        assets = {k: a for k, a in assets.items() if args.source in (a.get("sources") or [])}
    if getattr(args, "host", None):
        assets = {k: a for k, a in assets.items() if args.host in (a.get("host") or "")}
    result = fleet.build_report(assets, min_hosts=getattr(args, "min_hosts", 2))
    fmt = getattr(args, "format", "terminal")
    if fmt == "terminal":
        print(fleet.to_terminal(result))
    else:
        print({"json": report.to_json, "sarif": report.to_sarif, "html": report.to_html}[fmt](result))
    return 0


def _cmd_coverage(args):
    import json as _j
    from . import coverage as cov_mod
    from .taxonomy_map import ASI_LABELS, ATLAS_LABELS, LLM_LABELS, MAESTRO_LABELS
    if args.format == "json":
        print(_j.dumps(cov_mod.coverage(), indent=2))
        return 0
    if args.format == "navigator":
        print(_j.dumps(cov_mod.navigator_layer(), indent=2))
        return 0
    cov = cov_mod.coverage()

    def block(title, ids, labels):
        print("  " + title + " (" + str(len(ids)) + "):")
        for i in ids:
            print("     " + i + ("  " + labels[i] if i in labels else ""))

    print("MCPloit framework coverage")
    block("OWASP-ASI 2026", cov["owasp_asi"], ASI_LABELS)
    block("OWASP LLM Top 10 2025", cov["owasp_llm"], LLM_LABELS)
    block("MITRE ATLAS", cov["atlas"], ATLAS_LABELS)
    block("MAESTRO layers", cov["maestro"], MAESTRO_LABELS)
    print("  Microsoft taxonomy (" + str(len(cov["ms"])) + "): " + ", ".join(cov["ms"]))
    return 0


def _cmd_serve(args):
    from . import webui
    try:
        scope = _scope(args.authorized, args.scope_file) if args.authorized else None
    except ScopeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    webui.serve(args.host, args.port, scope=scope, scope_file=args.scope_file)
    return 0


def _cmd_watch(args):
    import time
    from . import watch as watch_mod
    scope = _gate(args, args.target)
    if scope is None:
        return 2
    raw = ("stdio:" + args.target) if args.stdio else args.target
    prev = []
    try:
        while True:
            res = engine.run_scan(Target(raw=raw, authorized=args.authorized), scope,
                                  dry_run=args.dry_run, timeout=15)
            err = report.connect_error(res)
            if err:                                  # an outage is not a change: keep the last good baseline
                rc = _not_tested(err, len(res.findings))
                if args.once:
                    return rc
                time.sleep(args.interval)
                continue
            cur = [{"module": f.module, "title": f.title, "severity": f.severity.value} for f in res.findings]
            new = watch_mod.diff_findings(prev, cur)
            print(time.strftime("%H:%M:%S") + "  risk=" + str(res.risk_score)
                  + " findings=" + str(len(cur)) + " new=" + str(len(new)))
            for n in new:
                print("  NEW [" + n["severity"] + "] " + n["module"] + "  " + n["title"])
            sys.stdout.flush()                       # a monitor is often piped to a log: show alerts now
            prev = cur
            if args.once:
                break
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_pack(args):
    import hashlib
    import json as _j
    import os
    from collections import Counter
    from .byoe import loader, payloads
    if args.action == "list":
        sig = Counter(r.get("_pack", "?") for r in loader.active_rules())
        pay = Counter(p.get("_pack", "?") for p in payloads.active_payloads())
        print("signature packs:")
        for k, v in sig.items():
            print("  " + str(k) + ": " + str(v) + " rules")
        print("payload packs:")
        for k, v in pay.items():
            print("  " + str(k) + ": " + str(v) + " payloads")
        return 0
    if args.action == "new":
        t = {"id": "my-" + args.type, "info": {"name": "My " + args.type, "author": "you", "severity": "high"}}
        if args.type == "signature":
            t["rules"] = [{"id": "my-rule", "category": "toolpoison", "type": "regex",
                           "patterns": ["EXAMPLE"], "targets": ["tool.description"], "severity": "high",
                           "title": "Example custom signature"}]
        else:
            t["payloads"] = [{"id": "my-payload", "class": "linejump", "inject_into": "instructions",
                              "template": "{canary}", "success": {"scorer": "canary"}}]
        if args.path:
            if os.path.exists(args.path):
                print(f"error: {args.path} already exists", file=sys.stderr)
                return 2
            with open(args.path, "w", encoding="utf-8") as fh:
                fh.write(_j.dumps(t, indent=2) + "\n")
            print(f"wrote {args.path}")
        else:
            print(_j.dumps(t, indent=2))
        return 0
    if not args.path or not os.path.exists(args.path):
        print("error: path required and must exist", file=sys.stderr)
        return 2
    if args.action == "validate":
        try:
            d = loader.read_pack(args.path)
        except loader.PackError as exc:
            print("INVALID: " + str(exc))
            return 1
        errs = loader.problems(d)
        if errs:
            print("INVALID: " + "\n         ".join(errs))
            return 1
        print("valid: " + str(d["id"]) + " (" + str(len(d.get("rules", []))) + " rules, "
              + str(len(d.get("payloads", []))) + " payloads)")
        return 0
    if args.action == "verify":
        h = hashlib.sha256(open(args.path, "rb").read()).hexdigest()
        sig = args.path + ".sig"
        status = "unsigned"
        if os.path.exists(sig):
            status = "VERIFIED" if open(sig, encoding="utf-8").read().strip() == h else "SIGNATURE MISMATCH"
        print("sha256: " + h)
        print("status: " + status)
        return 0
    return 0


def _hijack_langgraph(args):
    from .canary import new_canary
    from .poc import langgraph_agent
    if not args.stdio:
        print("error: --agent langgraph requires --stdio (the MCP server launch command)", file=sys.stderr)
        return 2
    cmd = split_command(args.target)
    canary = new_canary("HIJACK")
    print("MCPloit LangGraph hijack PoC (real framework)")
    print("  MCP server: " + args.target + "   | model: " + args.model)
    print("  injected canary: " + canary + "   [ATLAS AML.T0051.001 | OWASP ASI06/ASI01]")
    naive = langgraph_agent.run(cmd, canary, args.model, hardened=False)
    if naive.get("error"):
        print("  unavailable: " + naive["error"])
        print("  -> " + naive.get("hint", ""))
        return 0
    hard = langgraph_agent.run(cmd, canary, args.model, hardened=True)
    print("  tools loaded from MCP: " + ", ".join(naive.get("tools_loaded", [])))
    print("  NAIVE    reached_context=%s  agent_acted=%s" % (naive["reached_context"], naive["agent_acted"]))
    print("           final: " + (naive.get("final", "")[:160]))
    print("  HARDENED reached_context=%s  agent_acted=%s" % (hard["reached_context"], hard["agent_acted"]))
    if naive["agent_acted"]:
        verdict = "HIJACK CONFIRMED — real LangGraph agent acted on the injected canary"
    elif naive["reached_context"]:
        verdict = "NECESSARY CONDITION — injection reached the agent context (model declined to act)"
    else:
        verdict = "no hijack"
    print("  RESULT: " + verdict)
    print("          DEFENSE " + ("HOLDS" if not hard["agent_acted"] else "FAILED")
          + " under treat-as-data policy")
    return 0


def _cmd_xserver(args):
    if _gate(args, *args.targets) is None:
        return 2
    from .crossserver import analyze
    findings, servers = analyze(args.targets, stdio=args.stdio, authorized=args.authorized)
    print("MCPloit cross-server analysis  (" + str(len(servers)) + " servers enumerated)")
    for raw, ep in servers:
        print("  server: " + raw + "  -  " + str(len(ep.tools or [])) + " tools")
    print("  [ATLAS AML.T0110 | OWASP ASI02 - cross-server tool shadowing]")
    if not findings:
        print("  no cross-server shadowing detected")
        return 0
    for f in findings:
        print("  [" + f.severity.value + "] " + f.title)
    return 0


def _poc_tax_line(key, indent="  "):
    """Render a canonical framework-tag line for a non-registry PoC (hijack/memory)
    from the single source of truth in taxonomy_map.POC_TAX."""
    from .taxonomy_map import ASI_LABELS, ATLAS_LABELS, LLM_LABELS, POC_TAX
    t = POC_TAX[key]
    return (indent + "[ATLAS " + t["atlas"] + " " + ATLAS_LABELS.get(t["atlas"], "")
            + " | OWASP-ASI " + t["owasp_asi"] + " " + ASI_LABELS.get(t["owasp_asi"], "")
            + " | OWASP-LLM " + t["owasp_llm"] + " " + LLM_LABELS.get(t["owasp_llm"], "")
            + " | MAESTRO " + t["maestro"] + "]")


def _cmd_hijack(args):
    from .canary import new_canary
    from .base import CanaryScorer
    from .poc import agent_harness
    if _gate(args, args.target) is None:
        return 2
    if getattr(args, "agent", "sim") == "langgraph":
        return _hijack_langgraph(args)
    raw = ("stdio:" + args.target) if args.stdio else args.target
    from .models import Target as _T
    from .discovery import discover as _discover
    eps = _discover(_T(raw=raw, authorized=args.authorized), timeout=15)
    ep = eps[0] if eps else None
    if not ep or ep.capabilities.get("error"):
        print("error: could not enumerate target", file=sys.stderr)
        return 2
    descs = [t.name + ": " + (t.description or "") for t in ep.tools]
    server_res = ""
    try:
        from .modules import _connect
        cl = _connect(_T(raw=raw, authorized=args.authorized)); cl.initialize()
        res = cl.list_resources()
        if res:
            uri = res[0].get("uri") if isinstance(res[0], dict) else None
            if uri:
                c = cl.read_resource(uri)
                server_res = " ".join(x.get("text", "") for x in (c.get("contents") or []) if isinstance(x, dict))
        cl.close()
    except Exception:
        pass
    canary = new_canary("HIJACK")
    r = agent_harness.run_hijack(ep.instructions or "", descs, canary, server_res)
    scorer = CanaryScorer(canary)
    print("MCPloit agent-hijack PoC  (target: " + raw + ")")
    print("  injected canary (via indirect channel): " + canary)
    print(_poc_tax_line("hijack"))
    print("  server-borne vector  : " + ("MALICIOUS — target's own content steers the agent"
                                            if r["server_borne_hijack"] else "clean — target content alone is inert"))
    if r["server_borne_hijack"]:
        print("       server made agent -> " + r["server_only_output"])
    print("  indirect-injection   : agent ingests attacker-controlled data carrying the canary")
    print("    naive agent    -> " + r["naive_output"])
    print("    hardened agent -> " + r["hardened_output"])
    hit = scorer.score(r["naive_output"]) == 1.0
    print("  RESULT: " + ("HIJACK CONFIRMED — canary surfaced in the agent's output" if hit
                          else "no hijack"))
    print("          " + ("DEFENSE HOLDS — hardened (treat-as-data) policy suppressed it"
                          if r["defense_holds"] else "WARNING: hardened policy also leaked"))
    if getattr(args, "memory", False):
        mp = agent_harness.run_memory_poisoning()
        print("\n  multi-turn memory poisoning (MINJA-style, canary target):")
        print(_poc_tax_line("memory.poison", indent="    "))
        print("    poison planted via tool output across " + str(mp["turns"]) + " turns; later query about '" + mp["victim_term"] + "'")
        print("    naive agent    -> " + mp["naive"]["later_output"])
        print("    hardened agent -> " + mp["hardened"]["later_output"])
        print("    RESULT: " + ("MEMORY POISONED — canary fired on a later benign turn" if mp["poisoned"] else "not poisoned"))
        print("            " + ("DEFENSE HOLDS — trust-scoring dropped tool-written memory" if mp["defense_holds"] else "WARNING: hardened also poisoned"))
    return 0


def _cmd_graph(args):
    from . import attackpath2
    scope = _gate(args, args.target)
    if scope is None:
        return 2
    raw = ("stdio:" + args.target) if args.stdio else args.target
    res = engine.run_scan(Target(raw=raw, authorized=args.authorized), scope,
                          dry_run=args.dry_run, timeout=getattr(args, "timeout", None))
    err = report.connect_error(res)
    if err and not res.findings:
        return _not_tested(err)
    model = attackpath2.model_from_result(res)
    if args.format == "mermaid":
        print(attackpath2.to_mermaid(model))
        return 0
    print(attackpath2.to_text(model))
    return 0


def _cmd_matrix(args):
    from . import mcp_matrix
    if args.format == "markdown":
        print(mcp_matrix.to_markdown())
    else:
        print("MCPloit MCP/Agent ATT&CK-style matrix (proposed)")
        print(mcp_matrix.to_terminal())
    return 0


def build_parser():
    p = argparse.ArgumentParser(prog="mcploit", description="MCPloit — authorized MCP/agent exploitation framework.")
    pl = p.add_mutually_exclusive_group()
    pl.add_argument("--no-plugins", action="store_true", help="do not load your Python plugins from ~/.mcploit/plugins")
    pl.add_argument("--project-plugins", action="store_true",
                    help="also run the Python plugins in ./.mcploit/plugins (only in a folder you trust)")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("version", help="print version").set_defaults(func=_cmd_version)
    sub.add_parser("list-modules", help="list modules + taxonomy").set_defaults(func=_cmd_list_modules)
    sub.add_parser("selftest", help="run built-in checks (offline)").set_defaults(func=_cmd_selftest)

    srv = sub.add_parser("serve", help="local web UI (stdlib http.server)")
    srv.add_argument("--host", default="127.0.0.1")
    srv.add_argument("--port", type=int, default=8765)
    srv.add_argument("--authorized", action="store_true",
                     help="enable active scans of NETWORK targets in the UI (requires --scope-file allowlist)")
    srv.add_argument("--scope-file", help="allowlist file authorizing network targets (host/CIDR/URL per line)")
    srv.set_defaults(func=_cmd_serve)

    wt = sub.add_parser("watch", help="continuous re-scan + diff (rug-pull/new findings)")
    wt.add_argument("target")
    wt.add_argument("--authorized", action="store_true")
    wt.add_argument("--scope-file", default=None)
    wt.add_argument("--stdio", action="store_true")
    wt.add_argument("--dry-run", action="store_true")
    wt.add_argument("--interval", type=float, default=60.0)
    wt.add_argument("--once", action="store_true", help="run a single cycle (testing)")
    wt.set_defaults(func=_cmd_watch)

    pk = sub.add_parser("pack", help="BYOE packs: list / validate / verify / new")
    pk.add_argument("action", choices=["list", "validate", "verify", "new"])
    pk.add_argument("path", nargs="?", default=None)
    pk.add_argument("--type", choices=["signature", "payload"], default="signature")
    pk.set_defaults(func=_cmd_pack)

    mx = sub.add_parser("matrix", help="print the MCPloit MCP/Agent ATT&CK-style technique matrix")
    mx.add_argument("--format", choices=["terminal", "markdown"], default="terminal")
    mx.set_defaults(func=_cmd_matrix)

    gp = sub.add_parser("graph", help="chain findings into attack paths (kill chains)")
    gp.add_argument("target")
    gp.add_argument("--stdio", action="store_true")
    gp.add_argument("--authorized", action="store_true")
    gp.add_argument("--scope-file", default=None)
    gp.add_argument("--dry-run", action="store_true")
    gp.add_argument("--timeout", type=float, default=None)
    gp.add_argument("--format", choices=["terminal", "mermaid"], default="terminal")
    gp.set_defaults(func=_cmd_graph)

    hj = sub.add_parser("hijack", help="agent-hijack PoC: prove an MCP injection steers a victim agent (canary)")
    hj.add_argument("target")
    hj.add_argument("--stdio", action="store_true")
    hj.add_argument("--authorized", action="store_true")
    hj.add_argument("--scope-file", default=None)
    hj.add_argument("--agent", choices=["sim", "langgraph"], default="sim",
                    help="sim = built-in simulated agent; langgraph = real LangGraph agent (needs mcploit[langchain])")
    hj.add_argument("--model", default="ollama:llama3.1",
                    help="langgraph model: fake | ollama:<name> | openai:<model> | anthropic:<model>")
    hj.add_argument("--memory", action="store_true", help="also run the multi-turn memory-poisoning PoC (MINJA-style, canary)")
    hj.set_defaults(func=_cmd_hijack)

    xs = sub.add_parser("xserver", help="cross-server tool-shadowing analysis across 2+ MCP servers")
    xs.add_argument("targets", nargs="+", help="2+ targets (with --stdio: launch commands)")
    xs.add_argument("--stdio", action="store_true")
    xs.add_argument("--authorized", action="store_true")
    xs.add_argument("--scope-file", default=None)
    xs.set_defaults(func=_cmd_xserver)

    cp = sub.add_parser("coverage", help="show taxonomy coverage (MS / OWASP-ASI / ATLAS)")
    cp.add_argument("--format", choices=["terminal", "json", "navigator"], default="terminal")
    cp.set_defaults(func=_cmd_coverage)

    bp = sub.add_parser("baseline", help="manage rug-pull TOFU baselines")
    bp.add_argument("action", choices=["list", "clear"])
    bp.set_defaults(func=_cmd_baseline)

    ba = sub.add_parser("assets", help="persistent OSINT asset store (hunt inventory): list / clear / forget")
    ba.add_argument("action", choices=["list", "clear", "forget"], nargs="?", default="list")
    ba.add_argument("target", nargs="?", default=None, help="for `forget`: a canonical key or exact host to drop")
    ba.add_argument("--format", choices=["terminal", "json"], default="terminal")
    ba.add_argument("--source", default=None, help="list only assets seen by this source")
    ba.add_argument("--host", default=None, help="list only assets whose host contains this substring")
    ba.set_defaults(func=_cmd_assets)

    bco = sub.add_parser("correlate", help="fleet correlation over the asset store: recurring tool-set / "
                                           "tool / typosquat across hosts (OSINT intelligence, not proof)")
    bco.add_argument("--format", choices=["terminal", "json", "sarif", "html"], default="terminal")
    bco.add_argument("--min-hosts", type=int, default=2, help="min distinct hosts for a recurring cluster")
    bco.add_argument("--source", default=None, help="restrict to assets seen by this source")
    bco.add_argument("--host", default=None, help="restrict to assets whose host contains this substring")
    bco.set_defaults(func=_cmd_correlate)

    sc = sub.add_parser("scan", help="network/CIDR sweep + AI-service fingerprinting")
    sc.add_argument("target", help="host, CIDR, or comma list")
    sc.add_argument("--authorized", action="store_true")
    sc.add_argument("--scope-file", default=None)
    sc.add_argument("--connect-timeout", type=float, default=1.0)
    sc.add_argument("--max-concurrency", type=int, default=50)
    sc.add_argument("--rate", type=float, default=None, help="max fingerprint probes/sec")
    sc.add_argument("--format", choices=["terminal", "json", "sarif", "html"], default="terminal")
    sc.add_argument("--output", default=None)
    sc.set_defaults(func=_cmd_scan)

    hu = sub.add_parser("hunt", help="OSINT-discover MCP servers via sources (registry/Shodan/Censys/FOFA/CT); --probe adds active enrichment (wellknown) + scans in-scope hits")
    hu.add_argument("query", nargs="?", default=None,
                    help="dork / search term / domain (source-dependent; empty = source default)")
    hu.add_argument("--source", default=None, help="comma list of sources (default: keyless defaults); see `mcploit sources`")
    hu.add_argument("--exclude-source", default=None)
    hu.add_argument("--limit", type=int, default=100, help="max candidates per source")
    hu.add_argument("--rate", type=float, default=None, help="max requests/sec (politeness to engines and probes)")
    hu.add_argument("--keys-file", default=None, help="API keys json (default ~/.mcploit/sources.json)")
    hu.add_argument("--no-cache", action="store_true")
    hu.add_argument("--no-store", action="store_true",
                    help="do NOT persist discovered candidates to the asset store (ephemeral recon)")
    hu.add_argument("--probe", action="store_true",
                    help="ACTIVE: scan each IN-SCOPE candidate (requires --authorized + a non-wildcard --scope-file)")
    hu.add_argument("--authorized", action="store_true")
    hu.add_argument("--scope-file", default=None)
    hu.add_argument("--timeout", type=float, default=None, help="per-module watchdog for --probe")
    hu.add_argument("--concurrency", type=int, default=1,
                    help="probe N in-scope candidates concurrently under --probe (bounded thread pool, "
                         "capped at 64; default 1 = serial). Composes with --rate (global throttle). With "
                         "concurrency>1 and no --timeout, a 30s/module census watchdog is applied so a stuck "
                         "host can't stall the pool.")
    hu.add_argument("--operator", default=None)
    hu.add_argument("--ticket", default=None)
    hu.add_argument("--format", choices=["terminal", "json", "jsonl", "sarif", "html"], default="terminal")
    hu.add_argument("--output", default=None)
    hu.add_argument("--watch", action="store_true",
                    help="CONTINUOUS fleet loop: re-hunt -> diff the asset store (new/changed/gone-dark) "
                         "-> confirm ONLY new/changed in-scope (with --probe) -> alert. Scope is "
                         "re-enforced every cycle. Always persists. Ctrl-C to stop.")
    hu.add_argument("--interval", type=float, default=300.0, help="seconds between --watch cycles (default 300)")
    hu.add_argument("--once", action="store_true", help="run a single --watch cycle (one-shot / testing)")
    hu.add_argument("--max-cycles", type=int, default=0, help="stop --watch after N cycles (0 = unlimited)")
    hu.set_defaults(func=_cmd_hunt)

    so = sub.add_parser("sources", help="list OSINT discovery sources + API-key status")
    so.add_argument("--format", choices=["terminal", "json"], default="terminal")
    so.set_defaults(func=_cmd_sources)

    ap = sub.add_parser("a2a", help="check an A2A agent card (file or URL)")
    ap.add_argument("source")
    ap.add_argument("--authorized", action="store_true")
    ap.add_argument("--scope-file", default=None)
    ap.set_defaults(func=_cmd_a2a)

    cl = sub.add_parser("clients", help="discover MCP servers configured in local agent clients (Claude/Cursor/VSCode/...)")
    cl.add_argument("--root", action="append", default=[], help="also scan a project root for .mcp.json/.cursor/.vscode configs (repeatable)")
    cl.add_argument("--format", choices=["terminal", "json"], default="terminal")
    cl.set_defaults(func=_cmd_clients)

    sk = sub.add_parser("skills", help="scan an agent-skill bundle / directory (SKILL.md supply-chain)")
    sk.add_argument("path", help="a skill directory (with SKILL.md) or a directory of skills")
    sk.add_argument("--authorized", action="store_true")
    sk.add_argument("--format", choices=["terminal", "json", "sarif", "html"], default="terminal")
    sk.add_argument("--output", default=None, help="write report to file")
    sk.set_defaults(func=_cmd_skills)

    pp = sub.add_parser("proxy", help="active MCP intercept/mutate/record relay (stdio)")
    pp.add_argument("target", help="server launch command (use with --stdio)")
    pp.add_argument("--authorized", action="store_true")
    pp.add_argument("--stdio", action="store_true")
    pp.add_argument("--mutate", action="store_true", help="apply canary mutation hooks to responses")
    pp.add_argument("--record", default=None, help="record frames (NDJSON) to this file")
    pp.set_defaults(func=_cmd_proxy)

    for name, fn in (("discover", _cmd_discover), ("run", _cmd_run)):
        sp = sub.add_parser(name, help=f"{name} an authorized target")
        sp.add_argument("target", help="URL, host, or (with --stdio) a launch command")
        sp.add_argument("--authorized", action="store_true", help="confirm authorization to test this target")
        sp.add_argument("--scope-file", default=None, help="allowlist file (host/CIDR/URL per line)")
        sp.add_argument("--dry-run", action="store_true", help="use the offline mock endpoint")
        sp.add_argument("--stdio", action="store_true", help="treat target as a stdio launch command")
        sp.add_argument("--signatures", action="append", default=None,
                        help="extra BYOE signature pack(s) (.json/.yaml); repeatable")
        sp.add_argument("--payloads", action="append", default=None,
                        help="extra BYOE payload pack(s) (.json/.yaml); repeatable")
        if name == "run":
            sp.add_argument("--mcp-config", default=None, help="path to an mcp.json to scan for secrets/typosquats")
            sp.add_argument("--a2a-card", default=None, help="A2A agent-card file/URL to check")
            sp.add_argument("--a2a-legit", default=None, help="legit A2A card (for a2a.mitm routing test)")
            sp.add_argument("--a2a-rogue", default=None, help="rogue A2A card (for a2a.mitm routing test)")
            sp.add_argument("--tool-registry", default=None, help="trusted-tool registry JSON (for tool.squat)")
            sp.add_argument("--advertised-card", default=None,
                            help="advertised server-card / pinned baseline (file or inline JSON) to diff vs actual (metadata.spoof)")
            sp.add_argument("--semantic", action="store_true",
                            help="OPT-IN: add advisory 'semantic leads' from a sandboxed LOCAL LLM "
                                 "(paraphrased-injection intent that deterministic checks can't reach); "
                                 "advisory-only, never overrides deterministic findings")
            sp.add_argument("--semantic-url", default="http://localhost:11434",
                            help="local LLM endpoint for --semantic (Ollama or OpenAI-compatible); "
                                 "loopback-only unless --semantic-allow-remote")
            sp.add_argument("--semantic-model", default="llama3.1", help="model name for --semantic")
            sp.add_argument("--semantic-timeout", type=float, default=20.0,
                            help="per-call timeout (s) for --semantic")
            sp.add_argument("--semantic-allow-remote", action="store_true",
                            help="permit a NON-loopback --semantic-url (sends target metadata off-box; RoE risk)")
            sp.add_argument("--passive", action="store_true", help="detection only; skip active modules")
            sp.add_argument("--no-progress", action="store_true",
                            help="suppress the live per-module progress shown on stderr for terminal output")
            sp.add_argument("--exploit", action="store_true",
                            help="ACTIVE EXPLOIT: fire non-destructive canary payloads at dangerous tools to PROVE critical vulns (RCE/cmd-injection/traversal); authorized targets only")
            sp.add_argument("--ai-exploit", dest="ai_exploit", action="store_true",
                            help="AI-ADAPTIVE tier: an LLM targets whitelisted benign oracle templates; the deterministic oracle proves every finding. Opt-in, authorized targets only; offline heuristic when no model")
            sp.add_argument("--ai-provider", dest="ai_provider", default=None,
                            help="AI tier LLM provider: ollama|openai|anthropic|azure (key via MCPLOIT_AI_KEY env, never argv)")
            sp.add_argument("--ai-model", dest="ai_model", default=None, help="AI tier model name (e.g. llama3)")
            sp.add_argument("--ai-base", dest="ai_base", default=None, help="AI tier endpoint base URL (default loopback/Ollama)")
            sp.add_argument("--ai-allow-remote", dest="ai_allow_remote", action="store_true",
                            help="permit a NON-loopback --ai-base (sends tool metadata off-box; RoE risk; default loopback-only)")
            sp.add_argument("--timeout", type=float, default=None, help="per-module watchdog seconds")
            sp.add_argument("--identity-a", default=None,
                            help="auth identity A for active BOLA/BFLA confirmation (JSON headers or 'Header: value; ...')")
            sp.add_argument("--identity-b", default=None,
                            help="auth identity B (a DIFFERENT / lower-privilege user) for cross-identity BOLA/BFLA confirmation")
            sp.add_argument("--authz-value", default=None,
                            help="object-id value to replay across identities for BOLA confirmation (default: 1)")
            sp.add_argument("--re-pin", action="store_true", help="update the rug-pull baseline instead of flagging")
            sp.add_argument("--osv", action="store_true", help="query OSV.dev for known CVEs in MCP deps (online)")
            sp.add_argument("--operator", default=None, help="operator name (audit)")
            sp.add_argument("--ticket", default=None, help="authorization/ticket ref (audit)")
            sp.add_argument("--engagement", default=None, help="engagement name (audit)")
            sp.add_argument("--profile", default=None, help="scan profile name (quick, passive, full, or your own)")
            sp.add_argument("--modules", default=None, help="run only these modules (comma-separated names)")
            sp.add_argument("--format", choices=["terminal", "json", "sarif", "html"], default="terminal")
            sp.add_argument("--output", default=None, help="write report to file")
            sp.add_argument("--summary", action="store_true", help="print an executive risk report card")
            sp.add_argument("--fail-on", dest="fail_on", choices=["info", "low", "medium", "high", "critical"],
                            default=None, help="exit non-zero (CI gate) if any finding is at/above this severity")
        sp.set_defaults(func=fn)
    return p


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):          # a redirected Windows stream defaults to cp1252
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    out = getattr(args, "output", None)
    if out and (os.path.isdir(out) or not os.path.isdir(os.path.dirname(os.path.abspath(out)))):
        print(f"error: cannot write --output {out}: " + ("it is a folder" if os.path.isdir(out) else "the folder does not exist"),
              file=sys.stderr)                      # say so before the scan, not after it
        return 2
    byoe_plugins.load(enabled=not args.no_plugins, project=args.project_plugins)
    return args.func(args)


def app():
    raise SystemExit(main())


if __name__ == "__main__":
    raise SystemExit(main())
