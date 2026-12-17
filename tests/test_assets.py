"""Persistent asset store: secret-free + sanitized projection, and the
accumulate/de-dup/union merge semantics. Invariants (no secret on disk, no terminal-injection
carrier) are asserted first because they DRIVE the projection, not decorate it."""
import json

from mcploit import state
from mcploit.models import DiscoveredTarget, Transport
from mcploit.sources import normalize


def _dt(**kw):
    kw.setdefault("raw", kw.get("url") or kw.get("host") or "x")
    return DiscoveredTarget(**kw)


# --- invariants ------------------------------------------------------------------------------

def test_asset_record_is_secret_free_and_whitelisted():
    t = _dt(host="mcp.example.com", port=443, url="https://mcp.example.com/mcp",
            transport=Transport.HTTP, source="shodan", confidence="high",
            raw_hit={"api_key": "SECRETKEY123", "authorization": "Bearer XYZ"})
    rec = normalize.asset_record(t)
    allowed = {"host", "port", "url", "transport", "confidence", "sources", "query", "fingerprint"}
    assert set(rec) <= allowed and "raw_hit" not in rec and "api_key" not in rec
    blob = json.dumps(rec)
    assert "SECRETKEY123" not in blob and "Bearer" not in blob
    assert rec["sources"] == ["shodan"] and rec["transport"] == "http" and rec["port"] == 443
    assert "fingerprint" not in rec              # raw_hit had no advertised name/tools -> none derived


def test_secret_in_raw_hit_never_reaches_disk(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    t = _dt(host="h", url="http://h/mcp", source="s", raw_hit={"api_key": "TOPSECRET_DEADBEEF"})
    state.merge_assets([(normalize.canon_key(t), normalize.asset_record(t))], now="t")
    disk = (tmp_path / "assets.json").read_text(encoding="utf-8")
    assert "TOPSECRET_DEADBEEF" not in disk


def test_asset_record_strips_control_chars_and_bounds_length():
    evil = "evil\x1b[31m\r\n\x00host"
    rec = normalize.asset_record(_dt(host=evil, url="http://" + evil + "/x", source="s\x1brc"))
    assert rec["host"] == "evil[31mhost"                       # C0/ESC/NUL stripped, printable kept
    assert "\x1b" not in rec["url"] and all("\x1b" not in s for s in rec["sources"])
    r2 = normalize.asset_record(_dt(host="a" * 5000, url="http://" + "b" * 5000))
    assert len(r2["host"]) <= 253 and len(r2["url"]) <= 2048   # bounded


def test_asset_record_confidence_whitelist():
    assert normalize.asset_record(_dt(host="h", confidence="bogus"))["confidence"] == "medium"
    assert normalize.asset_record(_dt(host="h", confidence="high"))["confidence"] == "high"


# --- merge / union semantics ----------------------------------------------------------------

def test_merge_new_then_remerge_accumulates_and_unions(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    t = _dt(host="mcp.example.com", port=443, url="https://mcp.example.com/mcp",
            transport=Transport.HTTP, source="registry", confidence="medium")
    key = normalize.canon_key(t)
    assert state.merge_assets([(key, normalize.asset_record(t))],
                              now="2026-01-01T00:00:00+00:00") == {"added": 1, "updated": 0,
                                                                   "total": 1, "evicted": 0}
    a = state.load_assets()[key]
    assert a["first_seen"] == a["last_seen"] == "2026-01-01T00:00:00+00:00"
    assert a["times_seen"] == 1 and a["sources"] == ["registry"]

    t2 = _dt(host="mcp.example.com", port=443, url="https://mcp.example.com/mcp",
             transport=Transport.HTTP, source="shodan", confidence="high")
    assert state.merge_assets([(normalize.canon_key(t2), normalize.asset_record(t2))],
                              now="2026-01-02T00:00:00+00:00") == {"added": 0, "updated": 1,
                                                                   "total": 1, "evicted": 0}
    a = state.load_assets()[key]
    assert a["first_seen"] == "2026-01-01T00:00:00+00:00"      # immutable
    assert a["last_seen"] == "2026-01-02T00:00:00+00:00"       # advanced
    assert a["times_seen"] == 2
    assert a["sources"] == ["registry", "shodan"]              # unioned, order-stable
    assert a["confidence"] == "high"                           # upgraded


def test_merge_confidence_never_downgrades(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    k = normalize.canon_key(_dt(host="h", url="http://h/mcp"))
    state.merge_assets([(k, normalize.asset_record(_dt(host="h", url="http://h/mcp", source="a",
                                                       confidence="high")))], now="t1")
    state.merge_assets([(k, normalize.asset_record(_dt(host="h", url="http://h/mcp", source="b",
                                                       confidence="low")))], now="t2")
    assert state.load_assets()[k]["confidence"] == "high"      # a later low sighting can't lower it


def test_store_key_equals_dedupe_key(tmp_path, monkeypatch):
    """One canonical key for http/https, default vs explicit port, trailing slash -> one row."""
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    a = _dt(host="h", url="http://h/mcp", source="x")
    b = _dt(host="h", url="http://h:80/mcp/", source="y")
    assert normalize.canon_key(a) == normalize.canon_key(b)
    state.merge_assets([(normalize.canon_key(a), normalize.asset_record(a)),
                        (normalize.canon_key(b), normalize.asset_record(b))], now="t")
    assert len(state.load_assets()) == 1


# --- store hygiene ---------------------------------------------------------------------------

def test_empty_batch_writes_nothing(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    assert state.merge_assets([], now="t") == {"added": 0, "updated": 0, "total": 0, "evicted": 0}
    assert not (tmp_path / "assets.json").exists()             # no empty file, no mtime churn


def test_envelope_versioned_and_keys_sorted(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    for h in ("zeta", "alpha", "mike"):
        t = _dt(host=h, url="http://%s/mcp" % h, source="s")
        state.merge_assets([(normalize.canon_key(t), normalize.asset_record(t))], now="t")
    doc = json.loads((tmp_path / "assets.json").read_text(encoding="utf-8"))
    assert doc["version"] == 1 and isinstance(doc["assets"], dict)
    assert list(doc["assets"]) == sorted(doc["assets"])        # stable, diff-friendly output


def test_load_missing_returns_empty(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    assert state.load_assets() == {}


# --- durability & robustness --------------------------------------------------------

def test_corrupt_store_is_backed_up_not_lost(tmp_path, monkeypatch):
    """A corrupt file must be preserved (recoverable), never silently discarded, and the store
    self-heals on the next write."""
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    p = tmp_path / "assets.json"
    p.write_text("{ this is not valid json ]", encoding="utf-8")
    assert state.load_assets() == {}                           # fail-soft read
    backups = list(tmp_path.glob("assets.json.corrupt-*"))
    assert len(backups) == 1                                   # preserved, not lost
    assert backups[0].read_text(encoding="utf-8") == "{ this is not valid json ]"
    assert not p.exists()                                      # moved aside; heals on next merge
    t = _dt(host="h", url="http://h/mcp", source="s")
    state.merge_assets([(normalize.canon_key(t), normalize.asset_record(t))], now="t")
    assert len(state.load_assets()) == 1 and p.exists()        # self-healed


def test_newer_schema_is_not_downgraded(tmp_path, monkeypatch):
    """A v1 build must READ a newer-version store but REFUSE to rewrite (clobber) it."""
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    future = {"version": 999, "assets": {"k": {"host": "h", "sources": ["s"], "extra_future": 1,
                                               "first_seen": "t", "last_seen": "t", "times_seen": 1}}}
    (tmp_path / "assets.json").write_text(json.dumps(future), encoding="utf-8")
    assert state.load_assets()["k"]["host"] == "h"             # read works
    t = _dt(host="new", url="http://new/mcp", source="x")
    res = state.merge_assets([(normalize.canon_key(t), normalize.asset_record(t))], now="t2")
    assert res.get("skipped") == "newer-schema"                # write refused
    on_disk = json.loads((tmp_path / "assets.json").read_text(encoding="utf-8"))
    assert on_disk["version"] == 999 and "k" in on_disk["assets"]    # untouched
    assert on_disk["assets"]["k"]["extra_future"] == 1              # future field intact


def test_unknown_asset_fields_preserved_on_merge(tmp_path, monkeypatch):
    """A same-version merge touches known keys IN PLACE, so a newer build's extra per-asset field
    survives a round-trip through this build."""
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    doc = {"version": 1, "assets": {"h:80": {"host": "h", "url": "http://h", "sources": ["a"],
                                             "confidence": "low", "first_seen": "t0", "last_seen": "t0",
                                             "times_seen": 1, "geo": "US"}}}
    (tmp_path / "assets.json").write_text(json.dumps(doc), encoding="utf-8")
    rec = {"host": "h", "port": None, "url": "http://h", "transport": "http",
           "confidence": "high", "sources": ["b"]}
    state.merge_assets([("h:80", rec)], now="t1")
    a = state.load_assets()["h:80"]
    assert a["geo"] == "US"                                    # unknown field preserved
    assert a["times_seen"] == 2 and a["confidence"] == "high" and a["sources"] == ["a", "b"]


def test_eviction_drops_least_recently_seen(tmp_path, monkeypatch):
    """Over the cap, the oldest-by-last_seen entries are evicted and the count is reported."""
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    monkeypatch.setattr(state, "_MAX_ASSETS", 3)
    res = None
    for i, ts in enumerate(["t1", "t2", "t3", "t4", "t5"]):
        rec = {"host": "h%d" % i, "port": None, "url": "http://h%d" % i, "transport": "http",
               "confidence": "medium", "sources": ["s"]}
        res = state.merge_assets([("k%d" % i, rec)], now=ts)
    store = state.load_assets()
    assert set(store) == {"k2", "k3", "k4"}                    # k0,k1 (oldest last_seen) evicted
    assert len(store) == 3 and res["evicted"] == 1            # last merge evicted exactly one


# --- fingerprint, provenance, confirmed/alive ---------------------------------------

def test_asset_record_fingerprint_from_advertised_surface():
    """The fingerprint is DERIVED from advertised (public) name/tools, secret-free, sorted+deduped."""
    t = _dt(host="h", url="http://h/mcp", source="registry",
            raw_hit={"name": "acme-mcp",
                     "tools": [{"name": "write_file"}, {"name": "read_file"}, "search", "search"]})
    fp = normalize.asset_record(t)["fingerprint"]
    assert fp["server"] == "acme-mcp"
    assert fp["tools"] == ["read_file", "search", "write_file"]    # sorted + deduped


def test_fingerprint_ignores_secret_keys_in_raw_hit():
    t = _dt(host="h", url="http://h/mcp", raw_hit={"api_key": "SECRET", "authorization": "Bearer Z"})
    assert "fingerprint" not in normalize.asset_record(t)          # no advertised surface -> nothing


def test_merge_builds_provenance_and_unions_fingerprint(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    t1 = _dt(host="h", url="http://h/mcp", source="registry", query="q1",
             raw_hit={"name": "acme", "tools": [{"name": "a"}]})
    k = normalize.canon_key(t1)
    state.merge_assets([(k, normalize.asset_record(t1))], now="t1")
    t2 = _dt(host="h", url="http://h/mcp", source="shodan", query="q2",
             raw_hit={"tools": [{"name": "b"}]})
    state.merge_assets([(k, normalize.asset_record(t2))], now="t2")
    a = state.load_assets()[k]
    assert set(a["provenance"]) == {"registry", "shodan"}
    assert a["provenance"]["registry"] == {"first_seen": "t1", "last_seen": "t1", "count": 1, "query": "q1"}
    assert a["provenance"]["shodan"]["first_seen"] == "t2"
    assert a["fingerprint"]["server"] == "acme"                    # server filled from first sighting
    assert a["fingerprint"]["tools"] == ["a", "b"]                # tool-set unioned across sources
    assert len(a["fingerprint"]["tools_hash"]) == 12
    assert "query" not in a                                        # query lives in provenance, not top-level


def test_provenance_count_and_query_advance_on_resighting(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    t = _dt(host="h", url="http://h/mcp", source="registry", query="first")
    k = normalize.canon_key(t)
    state.merge_assets([(k, normalize.asset_record(t))], now="t1")
    t2 = _dt(host="h", url="http://h/mcp", source="registry", query="second")
    state.merge_assets([(k, normalize.asset_record(t2))], now="t2")
    p = state.load_assets()[k]["provenance"]["registry"]
    assert p["first_seen"] == "t1" and p["last_seen"] == "t2" and p["count"] == 2 and p["query"] == "second"


def test_mark_confirmed_stamps_existing_only(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    t = _dt(host="h", url="http://h/mcp", source="s")
    k = normalize.canon_key(t)
    state.merge_assets([(k, normalize.asset_record(t))], now="t0")
    n = state.mark_confirmed([(k, True), ("does:not:exist", True)], now="t1")
    assert n == 1                                                 # probe never CREATES an asset
    a = state.load_assets()[k]
    assert a["confirmed"] is True and a["last_confirmed"] == "t1" and a["alive"] is True


def test_assets_cli_list_forget_clear(tmp_path, monkeypatch, capsys):
    from argparse import Namespace
    from mcploit import cli
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    for h in ("a.example.com", "b.example.com"):
        t = _dt(host=h, url="http://%s/mcp" % h, source="registry")
        state.merge_assets([(normalize.canon_key(t), normalize.asset_record(t))], now="t")

    def ns(**kw):
        base = {"action": "list", "target": None, "format": "terminal", "source": None, "host": None}
        base.update(kw)
        return Namespace(**base)

    cli._cmd_assets(ns())
    out = capsys.readouterr().out
    assert "a.example.com" in out and "2 asset(s)" in out
    cli._cmd_assets(ns(action="forget", target="a.example.com"))
    assert len(state.load_assets()) == 1                          # forgot by exact host
    cli._cmd_assets(ns(action="clear"))
    assert state.load_assets() == {}
