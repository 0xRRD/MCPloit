"""Safety-invariant tests for the OSINT discovery subsystem (offline — no network).

These lock the load-bearing controls the design depends on:
  - internal-address / SSRF reject
  - cross-source dedupe (N sources -> ONE candidate -> ONE future handshake)
  - keyless registry parsing + keyed source key-gating
  - API keys NEVER leak into a candidate / its serialization
  - confirm() fail-closed scope filter: an out-of-scope candidate is NEVER handshaken
  - scope.is_open() + discovery.discover point-of-contact containment
"""
from dataclasses import asdict
import json

import pytest

from mcploit.base import SourceContext
from mcploit.models import DiscoveredTarget, Target, Transport
from mcploit.scope import Scope
from mcploit.sources import normalize, runner
from mcploit.sources.keys import KeyStore
from mcploit.sources.registry import RegistrySource
from mcploit.sources.search import ShodanSource
from mcploit.sources.wellknown import WellKnownSource
from mcploit import discovery


class FakeRawSession:
    """Serves canned fetch_raw responses keyed by URL substring (first match wins).

    Value shape: {"status": int, "headers": {...}, "text": str|None}. A missing URL
    returns 404. Records every URL fetched so a test can assert an out-of-scope host was
    NEVER dialed."""

    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def fetch_raw(self, url, headers=None, method="GET", follow_redirects=False, data=None):
        self.calls.append((method, url))
        best = None
        for key, resp in self.responses.items():   # most-specific (longest) substring wins
            if key in url and (best is None or len(key) > len(best[0])):
                best = (key, resp)
        if best is not None:
            r = dict(best[1])
            r.setdefault("headers", {})
            r.setdefault("text", None)
            r.setdefault("url", url)
            return r
        return {"status": 404, "headers": {}, "text": None, "url": url}

    def urls(self):
        return [u for _m, u in self.calls]


_PRM_URL = "/.well-known/oauth-protected-resource"
_MCP_JSONRPC = json.dumps({"jsonrpc": "2.0", "id": 1,
                           "result": {"protocolVersion": "2025-06-18",
                                      "serverInfo": {"name": "acme", "version": "1"},
                                      "capabilities": {}}})


def _card(**kw):
    base = {"name": "acme-mcp", "version": "1.2.0", "transports": ["streamable-http"],
            "tools": [{"name": "read_file", "annotations": {"readOnly": True}}]}
    base.update(kw)
    return json.dumps(base)


@pytest.fixture(autouse=True)
def _no_real_dns(monkeypatch):
    """Unit tests must not hit the real resolver: treat every host as publicly-resolving by
    default. Tests that exercise the DNS-vet SSRF fix override this explicitly."""
    monkeypatch.setattr(normalize, "resolves_to_internal", lambda host, **kw: False)


class FakeSession:
    def __init__(self, by_source=None):
        self.by_source = by_source or {}
        self.calls = []

    def get_json(self, url, headers=None, source=None, cache_key=None):
        self.calls.append((source, url))
        return self.by_source.get(source)

    def post_json(self, url, data, headers=None, source=None):
        self.calls.append((source, url))
        return self.by_source.get(source)


# ---- internal-address / SSRF reject -------------------------------------------------
def test_ssrf_reject_internal_and_metadata_hosts():
    for h in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254",
              "metadata.google.internal", "localhost", "::1", ""):
        assert normalize.is_internal_host(h) is True, h
    for h in ("8.8.8.8", "93.184.216.34", "mcp.example.com"):
        assert normalize.is_internal_host(h) is False, h


# ---- dedupe: passive<->passive collision must NOT drift (enrichment is gated) --------
def test_dedupe_passive_collision_keeps_first_confidence_no_drift():
    # Two PASSIVE candidates for the same host, different confidences, neither an enricher.
    # The surviving candidate must keep the FIRST-seen confidence (byte-identical to the
    # pre-enrichment behavior) — only an enriched=True candidate may upgrade it.
    a = normalize.to_target(url="https://h.example.com/mcp", source="registry", confidence="low")
    b = normalize.to_target(url="https://h.example.com/mcp", source="shodan", confidence="high")
    out = normalize.dedupe([a, b])
    assert len(out) == 1 and out[0].confidence == "low"        # NOT upgraded to high
    assert set(out[0].sources) == {"registry", "shodan"}       # provenance still merges
    # but an ENRICHER (wellknown-style) IS allowed to upgrade + fold in metadata
    e = normalize.to_target(url="https://h.example.com/mcp", source="wellknown",
                            confidence="high", raw_hit={"mcp_confirmed": True}, enriched=True)
    out2 = normalize.dedupe([a, e])
    assert out2[0].confidence == "high" and out2[0].raw_hit.get("mcp_confirmed") is True


# ---- cross-source dedupe ------------------------------------------------------------
def test_dedupe_collapses_and_merges_provenance():
    a = normalize.to_target(url="https://h.example.com/mcp", source="shodan")
    b = normalize.to_target(url="https://h.example.com/mcp", source="censys")
    c = normalize.to_target(url="https://other.example.com/mcp", source="registry")
    out = normalize.dedupe([a, b, c])
    assert len(out) == 2
    merged = [t for t in out if t.host == "h.example.com"][0]
    assert set(merged.sources) == {"shodan", "censys"}


# ---- registry (keyless) parsing -----------------------------------------------------
def test_registry_source_parses_remotes_only():
    resp = {"servers": [{"server": {"name": "acme", "remotes": [
        {"url": "https://mcp.acme.com/mcp", "type": "streamable-http"}]}}], "metadata": {}}
    ctx = SourceContext(session=FakeSession({"registry": resp}), limit=100)
    got = RegistrySource().collect(ctx)
    assert len(got) == 1 and got[0].url == "https://mcp.acme.com/mcp"
    assert got[0].source == "registry" and got[0].raw_hit.get("name") == "acme"


# ---- keyed source: key-gating + NO secret leak --------------------------------------
def test_shodan_needs_key_and_never_leaks_it():
    # no key -> no candidates, no request made
    ctx0 = SourceContext(session=FakeSession(), keys=KeyStore({}), limit=10)
    assert ShodanSource().collect(ctx0) == []

    secret = "SECRET-SHODAN-KEY-123"
    resp = {"matches": [{"ip_str": "93.184.216.34", "port": 8080, "org": "Acme"}]}
    ctx = SourceContext(session=FakeSession({"shodan": resp}),
                        keys=KeyStore({"shodan": [secret]}), limit=10)
    got = ShodanSource().collect(ctx)
    assert len(got) == 1 and got[0].host == "93.184.216.34"
    # the key must never appear in the candidate or its serialization
    assert secret not in json.dumps(asdict(got[0]))


# ---- runner: external source internal hosts dropped ---------------------------------
def test_runner_collect_drops_internal_from_external_source():
    resp = {"servers": [{"server": {"name": "x", "remotes": [
        {"url": "http://127.0.0.1:9000/mcp"},          # internal -> must be dropped
        {"url": "https://good.example.com/mcp"}]}}], "metadata": {}}
    cands = runner.collect(include=["registry"], keys=KeyStore({}),
                           session=FakeSession({"registry": resp}))
    hosts = {c.host for c in cands}
    assert "good.example.com" in hosts
    assert "127.0.0.1" not in hosts


# ---- confirm(): fail-closed scope filter (the core safety guarantee) ----------------
def test_confirm_never_handshakes_out_of_scope(monkeypatch):
    calls = []

    def fake_run_scan(target, scope, **kw):
        calls.append(target.raw)
        from mcploit.models import ScanResult
        return ScanResult(target=target.raw)

    import mcploit.engine as engine
    monkeypatch.setattr(engine, "run_scan", fake_run_scan)

    cands = [
        DiscoveredTarget(raw="https://in.example.com/mcp", host="in.example.com",
                         url="https://in.example.com/mcp", transport=Transport.HTTP, source="shodan"),
        DiscoveredTarget(raw="https://out.evil.com/mcp", host="out.evil.com",
                         url="https://out.evil.com/mcp", transport=Transport.HTTP, source="shodan"),
    ]
    scope = Scope(authorized=True, allow=["example.com"])
    res, dropped = runner.confirm(cands, scope)
    assert calls == ["https://in.example.com/mcp"]   # ONLY the in-scope host was handshaked
    assert dropped == 1
    assert res.risk_factors.get("osint_dropped_out_of_scope") == 1


# ---- confirm() bounded-concurrency pool ------------------------------------
def _cand(sub):
    return DiscoveredTarget(raw="https://%s/mcp" % sub, host=sub.split("/")[0],
                            url="https://%s/mcp" % sub, transport=Transport.HTTP, source="s")


def test_confirm_pool_never_probes_out_of_scope(monkeypatch):
    import threading
    from mcploit.models import ScanResult
    calls, lock = [], threading.Lock()

    def fake_run_scan(target, scope, **kw):
        with lock:
            calls.append(target.raw)
        return ScanResult(target=target.raw)

    import mcploit.engine as engine
    monkeypatch.setattr(engine, "run_scan", fake_run_scan)
    cands = [_cand("in1.example.com"), _cand("out1.evil.com"),
             _cand("in2.example.com"), _cand("out2.evil.com")]
    res, dropped = runner.confirm(cands, Scope(authorized=True, allow=["example.com"]), concurrency=4)
    assert set(calls) == {"https://in1.example.com/mcp", "https://in2.example.com/mcp"}
    assert not any("evil.com" in c for c in calls)     # NO out-of-scope host handshaked under a pool
    assert dropped == 2
    assert res.risk_factors.get("osint_probed") == 2
    assert res.risk_factors.get("osint_dropped_out_of_scope") == 2


def test_confirm_pool_merge_is_deterministic(monkeypatch):
    from mcploit.models import Finding, ScanResult

    def fake_run_scan(target, scope, **kw):
        r = ScanResult(target=target.raw)
        r.findings = [Finding(id="x", module="m", title="finding for " + target.raw)]
        return r

    import mcploit.engine as engine
    monkeypatch.setattr(engine, "run_scan", fake_run_scan)
    cands = [_cand("h%d.example.com" % i) for i in range(6)]
    scope = Scope(authorized=True, allow=["example.com"])
    serial, _ = runner.confirm(cands, scope, concurrency=1)
    pooled, _ = runner.confirm(cands, scope, concurrency=4)
    # identical content AND order (ex.map preserves input order regardless of completion order)
    assert [f.title for f in serial.findings] == [f.title for f in pooled.findings]
    assert len(pooled.findings) == 6


def test_ratelimiter_respected_under_concurrency(monkeypatch):
    import time
    from mcploit.models import ScanResult
    from mcploit.throttle import RateLimiter

    def fake_run_scan(target, scope, **kw):
        return ScanResult(target=target.raw)

    import mcploit.engine as engine
    monkeypatch.setattr(engine, "run_scan", fake_run_scan)
    cands = [_cand("h%d.example.com" % i) for i in range(6)]
    scope = Scope(authorized=True, allow=["example.com"])
    limiter = RateLimiter(rate=10, burst=1)            # ~0.1s between tokens after the first
    t0 = time.monotonic()
    res, _ = runner.confirm(cands, scope, concurrency=6, limiter=limiter)
    elapsed = time.monotonic() - t0
    # 6 acquires at 10/s (burst 1): first free, 5 × ~0.1s -> ~0.5s. If the limiter were bypassed
    # (per-worker, unsynchronized) this would be ~0s.
    assert elapsed >= 0.3, "rate limit bypassed under concurrency (%.2fs)" % elapsed
    assert res.risk_factors.get("osint_probed") == 6


def test_confirm_pool_isolates_a_failing_candidate(monkeypatch):
    # one host's run_scan raises; the pool must isolate it, still return the others, and count the error.
    from mcploit.models import Finding, ScanResult

    def fake_run_scan(target, scope, **kw):
        if "boom" in target.raw:
            raise RuntimeError("simulated dead host")
        r = ScanResult(target=target.raw)
        r.findings = [Finding(id="x", module="m", title="ok " + target.raw)]
        return r

    import mcploit.engine as engine
    monkeypatch.setattr(engine, "run_scan", fake_run_scan)
    cands = [_cand("a.example.com"), _cand("boom.example.com"), _cand("b.example.com")]
    res, dropped = runner.confirm(cands, Scope(authorized=True, allow=["example.com"]), concurrency=3)
    titles = {f.title for f in res.findings}
    assert titles == {"ok https://a.example.com/mcp", "ok https://b.example.com/mcp"}   # survivors merged
    assert res.risk_factors.get("osint_probed") == 3
    assert res.risk_factors.get("osint_probe_errors") == 1                              # the dead host counted


def test_confirm_dropped_counts_every_out_of_scope_and_dedups_in_scope(monkeypatch):
    from mcploit.models import ScanResult
    calls = []

    def fake_run_scan(target, scope, **kw):
        calls.append(target.raw)
        return ScanResult(target=target.raw)

    import mcploit.engine as engine
    monkeypatch.setattr(engine, "run_scan", fake_run_scan)
    cands = [_cand("out.evil.com"), _cand("out.evil.com"),          # same OOS twice -> dropped == 2
             _cand("in.example.com"), _cand("in.example.com")]      # same in-scope twice -> probed once
    res, dropped = runner.confirm(cands, Scope(authorized=True, allow=["example.com"]), concurrency=4)
    assert dropped == 2
    assert calls == ["https://in.example.com/mcp"]                  # deduped in-scope -> one handshake
    assert res.risk_factors.get("osint_probed") == 1


@pytest.mark.parametrize("c", [0, -3, 1])
def test_confirm_nonpositive_concurrency_is_serial(monkeypatch, c):
    from mcploit.models import ScanResult
    used = {}

    def fake_pool(*a, **kw):                          # if the pool is ever entered, record it
        used["pool"] = True
        raise AssertionError("pool must not be used for concurrency<=1")

    import concurrent.futures
    monkeypatch.setattr(concurrent.futures, "ThreadPoolExecutor", fake_pool)
    import mcploit.engine as engine
    monkeypatch.setattr(engine, "run_scan", lambda target, scope, **kw: ScanResult(target=target.raw))
    cands = [_cand("a.example.com"), _cand("b.example.com")]
    res, _ = runner.confirm(cands, Scope(authorized=True, allow=["example.com"]), concurrency=c)
    assert "pool" not in used                          # serial path, no thread pool
    assert res.risk_factors.get("osint_probed") == 2


def test_confirm_clamps_huge_concurrency(monkeypatch):
    # a giant --concurrency must be clamped to _MAX_CONCURRENCY, never fork thousands of threads.
    from mcploit.models import ScanResult
    import concurrent.futures
    seen = {}
    real = concurrent.futures.ThreadPoolExecutor

    def spy(max_workers=None, **kw):
        seen["max_workers"] = max_workers
        return real(max_workers=max_workers, **kw)

    monkeypatch.setattr(runner, "_MAX_CONCURRENCY", 8)
    monkeypatch.setattr(concurrent.futures, "ThreadPoolExecutor", spy)
    import mcploit.engine as engine
    monkeypatch.setattr(engine, "run_scan", lambda target, scope, **kw: ScanResult(target=target.raw))
    cands = [_cand("h%d.example.com" % i) for i in range(20)]
    runner.confirm(cands, Scope(authorized=True, allow=["example.com"]), concurrency=100000)
    assert seen["max_workers"] == 8                    # min(100000, 20 targets, cap 8) == 8


def test_confirm_pool_advertised_is_per_candidate_no_bleed(monkeypatch):
    # under the POOL, each candidate's advertised card must reach only its own run_scan (no cross-bleed).
    from mcploit.models import ScanResult
    seen = {}

    def fake_run_scan(target, scope, **kw):
        seen[target.raw] = (kw.get("options") or {}).get("advertised")
        return ScanResult(target=target.raw)

    import mcploit.engine as engine
    monkeypatch.setattr(engine, "run_scan", fake_run_scan)
    a = _cand("a.example.com"); a.raw_hit = {"server_card": {"name": "A"}}
    b = _cand("b.example.com"); b.raw_hit = {"server_card": {"name": "B"}}
    runner.confirm([a, b], Scope(authorized=True, allow=["example.com"]), concurrency=2)
    assert seen["https://a.example.com/mcp"] == {"server_card": {"name": "A"}}
    assert seen["https://b.example.com/mcp"] == {"server_card": {"name": "B"}}   # not A's card


# ---- scope.is_open() ----------------------------------------------------------------
def test_scope_is_open():
    assert Scope(authorized=True, allow=["*"]).is_open() is True
    assert Scope(authorized=True, allow=["example.com"]).is_open() is False
    assert Scope(authorized=True, allow=[]).is_open() is False   # empty = fail-closed, not open


# ---- discovery.discover point-of-contact containment --------------------------------
def test_discover_refuses_out_of_scope_without_touching_network():
    scope = Scope(authorized=True, allow=["good.com"])
    eps = discovery.discover(Target(raw="http://evil.com/mcp", authorized=True), scope, timeout=1.0)
    assert len(eps) == 1
    assert "OutOfScope" in (eps[0].capabilities.get("error") or "")
    # an in-scope wildcard still proceeds (would attempt connection); we only assert the
    # out-of-scope short-circuit here to keep the test offline.


# ---- CLI: hunt --probe fail-closes on an open/missing scope (G2 fix) ----------------
def test_cli_hunt_probe_refuses_open_scope(monkeypatch, capsys):
    from mcploit import cli
    from mcploit.sources import runner as _runner
    monkeypatch.setattr(_runner, "collect", lambda **kw: [])   # no network
    rc = cli.main(["hunt", "somedork", "--probe", "--authorized"])   # no --scope-file
    assert rc == 2
    assert "requires --scope-file" in capsys.readouterr().err


def test_cli_hunt_passive_needs_no_scope(monkeypatch, capsys):
    from mcploit import cli
    from mcploit.sources import runner as _runner
    cand = DiscoveredTarget(raw="https://mcp.example.com/mcp", host="mcp.example.com",
                            url="https://mcp.example.com/mcp", source="registry")
    monkeypatch.setattr(_runner, "collect", lambda **kw: [cand])
    rc = cli.main(["hunt", "term"])          # passive: no --authorized, no scope needed
    assert rc == 0
    assert "mcp.example.com" in capsys.readouterr().out


# ==== wellknown active-metadata source ==============================================
_SCOPE = Scope(authorized=True, allow=["example.com"])
_HOST = "srv.example.com"                       # deliberately no 'mcp' substring
_EP = "https://srv.example.com/mcp"             # origin + default /mcp path


def _wk_collect(session, query=_HOST, scope=_SCOPE, targets=None):
    opts = {"targets": targets} if targets is not None else {}
    ctx = SourceContext(query=query, session=session, scope=scope, options=opts)
    return WellKnownSource().collect(ctx)


def _initimate(text=_MCP_JSONRPC):
    return {"/mcp": {"status": 200, "text": text, "headers": {"content-type": "application/json"}}}


# ---- confidence: MCP-specific corroborator REQUIRED for high ------------------------
def test_wellknown_high_via_server_card():
    sess = FakeRawSession({"/.well-known/mcp.json": {"status": 200, "text": _card()}})
    out = _wk_collect(sess)
    assert len(out) == 1 and out[0].confidence == "high"
    assert out[0].raw_hit["mcp_confirmed"] is True
    assert [t["name"] for t in out[0].raw_hit["server_card"]["tools"]] == ["read_file"]


def test_wellknown_high_via_mcp_initialize_handshake():
    # No card, no PRM — a real MCP JSON-RPC reply to the no-cred initialize confirms it.
    out = _wk_collect(FakeRawSession(_initimate()))
    assert len(out) == 1 and out[0].confidence == "high"
    assert out[0].raw_hit["mcp_confirmed"] is True and out[0].raw_hit["mcp_shaped"] is True


def test_wellknown_high_via_prm_resource_equals_endpoint():
    sess = FakeRawSession({_PRM_URL: {"status": 200, "text": json.dumps(
        {"resource": _EP, "authorization_servers": ["https://as.example.com"]})}})
    out = _wk_collect(sess)
    assert out[0].confidence == "high" and out[0].raw_hit["mcp_confirmed"] is True


def test_wellknown_generic_oauth_prm_only_is_low_unconfirmed():
    # Generic RFC 9728 resource server (resource != endpoint, no card, no MCP reply) is NOT MCP.
    sess = FakeRawSession({_PRM_URL: {"status": 200, "text": json.dumps(
        {"resource": "https://api.example.com", "authorization_servers": ["https://as.example.com"]})}})
    out = _wk_collect(sess)
    assert len(out) == 1 and out[0].confidence == "low"
    assert out[0].raw_hit["mcp_confirmed"] is False


def test_wellknown_401_resource_metadata_dereferenced_but_generic_stays_low():
    # A 401 points at the authoritative PRM URL; we fetch it, record the AS, but a generic
    # OAuth resource (resource != endpoint) is NOT confirmed as MCP.
    sess = FakeRawSession({
        "/mcp": {"status": 401, "headers": {
            "www-authenticate": 'Bearer resource_metadata="https://srv.example.com/.well-known/oauth-protected-resource"'}},
        _PRM_URL: {"status": 200, "text": json.dumps(
            {"resource": "https://api.example.com", "authorization_servers": ["https://as.example.com"]})},
        "/.well-known/oauth-authorization-server": {"status": 200, "text": json.dumps(
            {"issuer": "https://as.example.com", "token_endpoint": "https://as.example.com/token"})},
    })
    out = _wk_collect(sess)
    assert len(out) == 1 and out[0].confidence == "low"
    as_rec = out[0].raw_hit["authorization_servers"][0]
    assert as_rec["fetched"] is True and as_rec["metadata"]["issuer"] == "https://as.example.com"


def test_wellknown_out_of_scope_as_is_recorded_not_fetched():
    sess = FakeRawSession({_PRM_URL: {"status": 200, "text": json.dumps(
        {"resource": _EP, "authorization_servers": ["https://as.evil.com"]})}})
    out = _wk_collect(sess)
    rec = out[0].raw_hit["authorization_servers"][0]
    assert rec["fetched"] is False and rec["reason"] == "out-of-scope"
    assert not any("as.evil.com" in u for u in sess.urls())   # never dialed


# ---- SSRF / fail-closed ------------------------------------------------------------
def test_wellknown_rejects_internal_input_host_without_dialing():
    sess = FakeRawSession({"": {"status": 200, "text": _card()}})
    out = _wk_collect(sess, query="127.0.0.1")
    assert out == [] and sess.calls == []


def test_wellknown_dns_vet_blocks_in_scope_name_resolving_internal(monkeypatch):
    # The marquee SSRF fix: an in-scope, non-internal-LITERAL hostname whose DNS resolves to
    # a metadata/internal IP must be dropped before any probe.
    monkeypatch.setattr(normalize, "resolves_to_internal", lambda host, **kw: host == _HOST)
    sess = FakeRawSession({"/.well-known/mcp.json": {"status": 200, "text": _card()}})
    out = _wk_collect(sess)
    assert out == [] and sess.calls == []


def test_wellknown_scope_none_fails_closed():
    sess = FakeRawSession({"/.well-known/mcp.json": {"status": 200, "text": _card()}})
    out = _wk_collect(sess, scope=None)
    assert out == [] and sess.calls == []


def test_wellknown_blocks_redirect_to_internal_metadata_host():
    sess = FakeRawSession({
        _PRM_URL: {"status": 302, "headers": {"location": "http://169.254.169.254/latest/meta-data/"}},
    })
    out = _wk_collect(sess)
    assert out == []
    assert not any("169.254.169.254" in u for u in sess.urls())


# ---- robustness: hostile server JSON must not crash the batch -----------------------
def test_wellknown_non_dict_prm_does_not_crash():
    sess = FakeRawSession({_PRM_URL: {"status": 200, "text": "5"}})   # PRM is a bare int
    out = _wk_collect(sess)          # must not raise; nothing corroborates -> dropped
    assert out == []


def test_wellknown_non_list_card_tools_does_not_crash():
    bad = json.dumps({"name": "x", "tools": {"a": 1}})   # tools is a dict, not a list
    out = _wk_collect(FakeRawSession({"/.well-known/mcp.json": {"status": 200, "text": bad}}))
    assert len(out) == 1 and out[0].confidence == "high"
    assert out[0].raw_hit["server_card"]["tool_count"] == 0     # not len(str)/keys


def test_wellknown_size_cap_independent_of_server_card():
    big = json.dumps({"resource": _EP, "resource_documentation": "x" * 20000})
    out = _wk_collect(FakeRawSession({_PRM_URL: {"status": 200, "text": big}}))
    blob = json.dumps(asdict(out[0]))
    assert len(json.dumps(out[0].raw_hit)) <= 8192
    assert "resource_documentation" not in blob


def test_wellknown_strips_secret_fields_from_raw_hit():
    poisoned = _card(client_secret="SUPER-SECRET",
                     tools=[{"name": "x", "annotations": {"readOnly": True, "api_key": "LEAK"}}])
    out = _wk_collect(FakeRawSession({"/.well-known/mcp.json": {"status": 200, "text": poisoned}}))
    blob = json.dumps(asdict(out[0]))
    assert "SUPER-SECRET" not in blob and "LEAK" not in blob


# ---- enrichment + gating -----------------------------------------------------------
def test_wellknown_enriches_existing_candidate_by_url():
    existing = normalize.to_target(url=_EP, source="registry", confidence="high",
                                   raw_hit={"name": "acme"})
    sess = FakeRawSession({"/.well-known/mcp.json": {"status": 200, "text": _card()}})
    out = _wk_collect(sess, targets=[existing])
    merged = normalize.dedupe([existing] + out)
    assert len(merged) == 1
    m = merged[0]
    assert "registry" in m.sources and "wellknown" in m.sources
    assert m.raw_hit["name"] == "acme"                       # original preserved
    assert m.raw_hit["server_card"]["name"] == "acme-mcp"    # enrichment merged in


def test_wellknown_skipped_in_passive_collect(monkeypatch, capsys):
    sess = FakeRawSession({"/.well-known/mcp.json": {"status": 200, "text": _card()}})
    cands = runner.collect(include=["wellknown"], keys=KeyStore({}), session=sess)
    assert cands == []
    assert sess.calls == []
    assert "ACTIVE" in capsys.readouterr().err


# ---- unit: WWW-Authenticate parse + origin userinfo strip --------------------------
def test_wellknown_parse_resource_metadata():
    p = WellKnownSource._parse_resource_metadata
    assert p('Bearer resource_metadata="https://h/.well-known/x"') == "https://h/.well-known/x"
    assert p('Bearer Resource_Metadata="https://h/y"') == "https://h/y"   # case-insensitive
    assert p('Bearer realm="resource_metadata_api"') is None             # wrong param name
    assert p('Bearer error_description="missing resource_metadata scope"') is None
    assert p('Bearer resource_metadata=not-a-url') is None               # value not a URL


def test_wellknown_origin_strips_userinfo():
    o = WellKnownSource._origin
    assert o("https://user:pass@h.example.com/mcp") == "https://h.example.com"
    assert o("https://user:pass@h.example.com:8443/x") == "https://h.example.com:8443"


# ---- persistent asset store fed by collect(persist=) ------------------------
def test_collect_persist_accumulates_and_dedups_across_runs(tmp_path, monkeypatch):
    """Two passive hunts of the SAME server accumulate into ONE de-duped asset row; a secret in
    raw_hit never reaches disk. This is the headline guarantee."""
    from mcploit import state
    from mcploit.base import DiscoverySource
    monkeypatch.setattr(state, "_DIR", str(tmp_path))

    class _Fake(DiscoverySource):
        name = "faketest"
        passive = True
        external = False        # keeps the (public) host past collect's SSRF filter
        default = False

        def collect(self, ctx):
            return [DiscoveredTarget(raw="https://mcp.example.com/mcp", host="mcp.example.com",
                                     port=443, url="https://mcp.example.com/mcp",
                                     transport=Transport.HTTP, source="faketest",
                                     confidence="medium", raw_hit={"api_key": "LEAK_ME_NOT"})]

    monkeypatch.setattr(runner, "select_sources", lambda *a, **k: [_Fake()])
    runner.collect(persist=True, now="2026-01-01T00:00:00+00:00", keys=KeyStore({}))
    runner.collect(persist=True, now="2026-01-02T00:00:00+00:00", keys=KeyStore({}))

    store = state.load_assets()
    assert len(store) == 1                                    # de-duped to a single server
    (row,) = store.values()
    assert row["times_seen"] == 2 and row["sources"] == ["faketest"]
    assert row["first_seen"] == "2026-01-01T00:00:00+00:00"
    assert row["last_seen"] == "2026-01-02T00:00:00+00:00"
    assert "LEAK_ME_NOT" not in (tmp_path / "assets.json").read_text(encoding="utf-8")


def test_collect_without_persist_writes_nothing(tmp_path, monkeypatch):
    """persist defaults False -> collect still returns candidates but touches no disk."""
    from mcploit import state
    from mcploit.base import DiscoverySource
    monkeypatch.setattr(state, "_DIR", str(tmp_path))

    class _Fake(DiscoverySource):
        name = "faketest2"
        passive = True
        external = False
        default = False

        def collect(self, ctx):
            return [DiscoveredTarget(raw="https://a.example.com/mcp", host="a.example.com",
                                     url="https://a.example.com/mcp", transport=Transport.HTTP,
                                     source="faketest2")]

    monkeypatch.setattr(runner, "select_sources", lambda *a, **k: [_Fake()])
    cands = runner.collect(keys=KeyStore({}))
    assert len(cands) == 1                                    # candidates still returned
    assert not (tmp_path / "assets.json").exists()            # no disk side effect


def test_is_internal_host_rejects_numeric_ip_encodings():
    for h in ("2130706433", "0x7f000001", "017700000001", "127.1"):   # all == 127.0.0.1
        assert normalize.is_internal_host(h) is True, h


def test_fetch_raw_does_not_auto_follow_redirects_real_urllib():
    # The load-bearing redirect-SSRF defense at the urllib layer: fetch_raw MUST surface a
    # 302 rather than auto-following it (so wellknown can re-validate the hop). Verified here
    # against a real local server, not a fake.
    import http.server
    import threading
    from mcploit.sources.session import SourceSession

    class _H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    try:
        r = SourceSession(timeout=3).fetch_raw("http://127.0.0.1:%d/" % port, follow_redirects=False)
        assert r is not None and r["status"] == 302          # NOT followed
        assert r["headers"].get("location") == "http://169.254.169.254/latest/meta-data/"
    finally:
        srv.server_close()
        t.join(timeout=2)
