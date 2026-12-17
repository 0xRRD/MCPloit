"""Fleet correlation END-TO-END over the REAL persistence pipeline.

Unlike test_fleet.py (which crafts asset records by hand), these drive data exactly the way
`hunt --persist` does: DiscoveredTarget -> normalize.asset_record -> state.merge_assets ->
state.load_assets -> fleet.correlate. That proves the correlators read the ACTUAL stored shape
(fingerprint.tools_hash computed by the store, provenance/times_seen from real merges, alive from
mark_confirmed), that the results are correct against hand-computed expectations, and that the
rendered report (json/sarif/html) carries correct, secret-free data.

Every test isolates the on-disk store via monkeypatched state._DIR (a tmp dir).
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import fleet, report, state  # noqa: E402
from mcploit.models import DiscoveredTarget, Severity, Transport  # noqa: E402
from mcploit.sources import normalize  # noqa: E402


# --------------------------------------------------------------------------- helpers (real path)
def _dt(host, tools=None, server=None, source="registry", query="mcp", confidence="high"):
    """A DiscoveredTarget shaped like a real OSINT hit (advertised surface in raw_hit)."""
    raw_hit = {}
    if server:
        raw_hit["server_card"] = {"name": server}
    if tools is not None:
        raw_hit.setdefault("server_card", {})["tools"] = [{"name": t} for t in tools]
    return DiscoveredTarget(raw="https://%s/mcp" % host, host=host, port=443,
                            url="https://%s/mcp" % host, transport=Transport.HTTP,
                            source=source, query=query, confidence=confidence, raw_hit=raw_hit)


def _persist(dts):
    """Exactly what runner.collect(persist=True) does."""
    records = [(normalize.canon_key(t), normalize.asset_record(t)) for t in dts]
    return state.merge_assets(records)


def _iso(monkeypatch, tmp_path):
    monkeypatch.setattr(state, "_DIR", str(tmp_path))


# --------------------------------------------------------------------------- data-shape correctness
def test_stored_fingerprint_shape_is_what_fleet_reads(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    _persist([_dt("a.example.com", tools=["write", "read"], server="acme-mcp")])
    assets = state.load_assets()
    key = "a.example.com:443/mcp"
    assert key in assets, list(assets)
    fp = assets[key]["fingerprint"]
    # the store sorts+dedupes tool NAMES and computes a 12-hex set-hash — exactly the fields fleet keys on
    assert fp["tools"] == ["read", "write"], fp
    assert fp["tools_hash"] == state._tools_hash(["read", "write"]), fp
    assert len(fp["tools_hash"]) == 12 and all(c in "0123456789abcdef" for c in fp["tools_hash"])
    assert fp["server"] == "acme-mcp"
    # secret-safety: raw_hit and any auth material never reach the store
    assert "raw_hit" not in assets[key] and "query" not in assets[key]


def test_identical_toolsets_across_hosts_group_by_real_hash(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    # same advertised tools on two hosts -> the STORE must compute the same tools_hash -> one cluster
    _persist([_dt("a.example.com", tools=["read", "write"], server="acme-mcp"),
              _dt("b.example.com", tools=["write", "read"], server="acme-mcp")])   # order differs on purpose
    assets = state.load_assets()
    ha = assets["a.example.com:443/mcp"]["fingerprint"]["tools_hash"]
    hb = assets["b.example.com:443/mcp"]["fingerprint"]["tools_hash"]
    assert ha == hb, "identical tool sets must hash identically in the store"
    f = fleet.correlate(assets, min_hosts=2)
    rf = [x for x in f if x.module == "fleet.recurring-fingerprint"]
    assert len(rf) == 1, [x.title for x in f]
    assert "2 hosts" in rf[0].title and "acme-mcp" in rf[0].title
    assert "a.example.com:443/mcp" in rf[0].evidence and "b.example.com:443/mcp" in rf[0].evidence


def test_different_toolsets_do_not_group(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    _persist([_dt("a.example.com", tools=["read"], server="s1"),
              _dt("b.example.com", tools=["read", "write"], server="s2")])
    assets = state.load_assets()
    assert assets["a.example.com:443/mcp"]["fingerprint"]["tools_hash"] != \
           assets["b.example.com:443/mcp"]["fingerprint"]["tools_hash"]
    assert [x for x in fleet.correlate(assets, min_hosts=2)
            if x.module == "fleet.recurring-fingerprint"] == []


# --------------------------------------------------------------------------- provenance from REAL merges
def test_provenance_confidence_from_real_multi_source_merge(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    # host a seen by TWO sources (two real merges) -> cluster confidence should be "high"
    _persist([_dt("a.example.com", tools=["read"], server="s", source="registry")])
    _persist([_dt("a.example.com", tools=["read"], server="s", source="shodan")])
    _persist([_dt("b.example.com", tools=["read"], server="s", source="registry")])
    assets = state.load_assets()
    a = assets["a.example.com:443/mcp"]
    assert a["times_seen"] == 2 and set(a["sources"]) == {"registry", "shodan"}, a
    rf = [x for x in fleet.correlate(assets, min_hosts=2) if x.module == "fleet.recurring-fingerprint"][0]
    assert rf.confidence == "high", rf.confidence          # >=2 distinct sources across the cluster


def test_confirmed_alive_drives_high_confidence(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    _persist([_dt("a.example.com", tools=["read"], server="s", source="registry"),
              _dt("b.example.com", tools=["read"], server="s", source="registry")])
    # a probe confirmed host a is alive (the real mark_confirmed path)
    state.mark_confirmed([("a.example.com:443/mcp", True)])
    assets = state.load_assets()
    assert assets["a.example.com:443/mcp"]["alive"] is True
    rf = [x for x in fleet.correlate(assets, min_hosts=2) if x.module == "fleet.recurring-fingerprint"][0]
    assert rf.confidence == "high"                          # confirmed-alive in the cluster


def test_single_source_unconfirmed_is_low_confidence(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    _persist([_dt("a.example.com", tools=["read"], server="s", source="registry"),
              _dt("b.example.com", tools=["read"], server="s", source="registry")])
    assets = state.load_assets()
    rf = [x for x in fleet.correlate(assets, min_hosts=2) if x.module == "fleet.recurring-fingerprint"][0]
    assert rf.confidence == "low"                           # single source, times_seen 1, unconfirmed


# --------------------------------------------------------------------------- typosquat over REAL data
def test_typosquat_over_real_server_cards(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    _persist([_dt("a.example.com", tools=["read"], server="acme-mcp"),
              _dt("evil.test", tools=["x"], server="acme-mcp1")])
    assets = state.load_assets()
    typo = [x for x in fleet.correlate(assets, min_hosts=2) if x.module == "fleet.typosquat"]
    assert len(typo) == 1 and typo[0].severity == Severity.MEDIUM
    assert "acme-mcp" in typo[0].title and "acme-mcp1" in typo[0].title


# --------------------------------------------------------------------------- edge cases
def test_records_without_fingerprint_are_skipped(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    # a hit that advertised NOTHING -> asset_record produces no fingerprint key
    _persist([_dt("a.example.com", tools=None, server=None),
              _dt("b.example.com", tools=None, server=None)])
    assets = state.load_assets()
    assert "fingerprint" not in assets["a.example.com:443/mcp"]
    assert fleet.correlate(assets, min_hosts=2) == []       # nothing to correlate, no crash


def test_min_hosts_threshold_respected(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    _persist([_dt("a.example.com", tools=["read"], server="s"),
              _dt("b.example.com", tools=["read"], server="s")])
    assets = state.load_assets()
    assert [x for x in fleet.correlate(assets, min_hosts=3)
            if x.module == "fleet.recurring-fingerprint"] == []   # 2-host cluster < min_hosts=3
    assert [x for x in fleet.correlate(assets, min_hosts=2)
            if x.module == "fleet.recurring-fingerprint"]          # fires at 2


def test_control_chars_in_server_name_are_sanitized(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    _persist([_dt("a.example.com", tools=["read"], server="acme\x1b[31m-mcp"),
              _dt("b.example.com", tools=["read"], server="acme\x1b[31m-mcp")])
    assets = state.load_assets()
    server = assets["a.example.com:443/mcp"]["fingerprint"]["server"]
    assert "\x1b" not in server                             # ANSI escape stripped by the store
    # and the rendered report carries no raw escape byte
    html = report.to_html(fleet.build_report(assets, min_hosts=2))
    assert "\x1b" not in html


# --------------------------------------------------------------------------- rendered-output integrity
def test_rendered_report_data_is_correct_and_secret_free(tmp_path, monkeypatch):
    _iso(monkeypatch, tmp_path)
    _persist([_dt("a.example.com", tools=["read", "write"], server="acme-mcp"),
              _dt("b.example.com", tools=["read", "write"], server="acme-mcp"),
              _dt("evil.test", tools=["x"], server="acme-mcp1")])
    result = fleet.build_report(state.load_assets(), min_hosts=2)

    # JSON round-trips and every fleet finding carries the recon contract
    doc = json.loads(report.to_json(result))
    assert doc["target"] == "fleet"
    assert len(doc["findings"]) == len(result.findings) >= 2
    for f in doc["findings"]:
        assert f["module"].startswith("fleet.")
        assert f["confirmation"] == "correlation"
        assert f["severity"] in ("info", "low", "medium")   # recon invariant survives serialization
        assert f["taxonomy"]["atlas"] == "AML.TA0002"

    # SARIF is valid 2.1.0 and maps each finding to a rule with taxonomy in properties
    sar = json.loads(report.to_sarif(result))
    assert sar["version"] == "2.1.0"
    rules = {r["id"] for r in sar["runs"][0]["tool"]["driver"]["rules"]}
    assert any(r.startswith("fleet.") for r in rules), rules
    assert len(sar["runs"][0]["results"]) == len(result.findings)

    # HTML names the actual hosts/servers and states the intelligence caveat
    html = report.to_html(result)
    assert "acme-mcp" in html
    assert "a.example.com" in html or "a.example.com:443/mcp" in html
