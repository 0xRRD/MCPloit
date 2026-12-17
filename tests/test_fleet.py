"""Fleet correlation (offline, over the asset store).

correlate() is PURE over a {canon_key: record} dict, so these tests craft stores directly (no disk).
Covers: recall (each of the 3 correlators fires), precision (null store stays silent), provenance
weighting (confidence tracks breadth), the recon INVARIANT (severity <= MEDIUM, confirmation=
"correlation"), report-render smoke (json/sarif/html), and a 10k-asset stress bound.
"""
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import fleet, report  # noqa: E402
from mcploit.models import Severity  # noqa: E402


def _rec(host, server, tools, thash, sources=("registry",), times=1, alive=None):
    r = {"host": host, "port": 443, "url": "https://%s/mcp" % host, "transport": "http",
         "sources": list(sources), "times_seen": times,
         "fingerprint": {"server": server, "tools": list(tools), "tools_hash": thash}}
    if alive is not None:
        r["alive"] = alive
    return r


def _recall_store():
    return {
        # recurring-fingerprint: alpha + bravo share tools_hash "h_shared"
        "alpha.example.com:443/mcp": _rec("alpha.example.com", "acme-mcp", ["read", "write"], "h_shared",
                                          sources=["registry"], times=2, alive=True),
        "bravo.example.com:443/mcp": _rec("bravo.example.com", "acme-mcp", ["read", "write"], "h_shared",
                                          sources=["shodan"], times=1),
        # recurring-tool: "search" on charlie + delta + echo (3 distinct hosts; non-confusable servers)
        "charlie.example.com:443/mcp": _rec("charlie.example.com", "srv-charlie", ["search"], "hc"),
        "delta.example.com:443/mcp": _rec("delta.example.com", "srv-delta", ["search"], "hd"),
        "echo.example.com:443/mcp": _rec("echo.example.com", "srv-echo", ["search"], "he"),
        # typosquat: server "acme-mcp1" (edit distance 1 from "acme-mcp") on an unrelated host
        "evilcorp.test:443/mcp": _rec("evilcorp.test", "acme-mcp1", ["x"], "hx", sources=["shodan"]),
    }


def _fired_modules(findings):
    return {f.module for f in findings}


def test_recall_all_three_correlators():
    f = fleet.correlate(_recall_store(), min_hosts=2)
    mods = _fired_modules(f)
    assert "fleet.recurring-fingerprint" in mods, mods
    assert "fleet.recurring-tool" in mods, mods
    assert "fleet.typosquat" in mods, mods
    # exactly one typosquat (acme-mcp ~ acme-mcp1); the non-confusable fillers must NOT fire
    typos = [x for x in f if x.module == "fleet.typosquat"]
    assert len(typos) == 1, [t.title for t in typos]
    assert "acme-mcp" in typos[0].title and "acme-mcp1" in typos[0].title, typos[0].title


def test_precision_null_store_is_silent():
    null = {
        "one.example.com:443/mcp": _rec("one.example.com", "uniq-one", ["read", "write"], "h1"),
        "two.other.org:443/mcp": _rec("two.other.org", "uniq-two", ["list"], "h2"),
    }
    assert fleet.correlate(null, min_hosts=2) == []


def test_recon_invariant_severity_capped_and_correlation_confirmation():
    for f in fleet.correlate(_recall_store(), min_hosts=2):
        assert f.severity in (Severity.INFO, Severity.LOW, Severity.MEDIUM), (f.module, f.severity)
        assert f.confirmation == "correlation", (f.module, f.confirmation)


def test_provenance_weighting_raises_confidence():
    # single source, times<3, unconfirmed -> low; two sources -> high (same tools_hash cluster)
    low = {
        "a.example.com:443/mcp": _rec("a.example.com", "srv", ["t"], "hh", sources=["registry"], times=1),
        "b.example.com:443/mcp": _rec("b.example.com", "srv", ["t"], "hh", sources=["registry"], times=1),
    }
    high = {
        "a.example.com:443/mcp": _rec("a.example.com", "srv", ["t"], "hh", sources=["registry"], times=1),
        "b.example.com:443/mcp": _rec("b.example.com", "srv", ["t"], "hh", sources=["shodan"], times=1, alive=True),
    }
    lf = [f for f in fleet.correlate(low, min_hosts=2) if f.module == "fleet.recurring-fingerprint"][0]
    hf = [f for f in fleet.correlate(high, min_hosts=2) if f.module == "fleet.recurring-fingerprint"][0]
    assert lf.confidence == "low", lf.confidence
    assert hf.confidence == "high", hf.confidence


def test_build_report_and_render_smoke():
    result = fleet.build_report(_recall_store(), min_hosts=2)
    assert result.target == "fleet"
    assert result.findings
    assert result.risk_score <= 40.0                       # capped intel/breadth score, not exploit risk
    # all four renderers must succeed
    js = report.to_json(result)
    json.loads(js)                                          # valid JSON
    sar = report.to_sarif(result)
    assert json.loads(sar)["version"] == "2.1.0"
    html = report.to_html(result)
    assert "<html" in html.lower() or "<!doctype" in html.lower() or "<div" in html.lower()
    term = fleet.to_terminal(result)
    assert "fleet correlation" in term


def test_empty_store_is_clean_empty_report():
    result = fleet.build_report({}, min_hosts=2)
    assert result.findings == []
    assert "no cross-host correlations" in fleet.to_terminal(result)
    json.loads(report.to_json(result))                      # still renders


def test_cli_correlate_returns_zero(tmp_path, monkeypatch, capsys):
    import types
    from mcploit import state, cli
    monkeypatch.setattr(state, "_DIR", str(tmp_path))
    state.save_assets(_recall_store())
    for fmt in ("terminal", "json", "sarif", "html"):
        args = types.SimpleNamespace(format=fmt, min_hosts=2, source=None, host=None)
        assert cli._cmd_correlate(args) == 0, fmt
    assert "acme-mcp" in capsys.readouterr().out


def test_fleet_findings_are_nonchaining_in_graph():
    from mcploit.attackpath2 import classify, NON_CHAINING
    for mod in ("fleet.recurring-fingerprint", "fleet.recurring-tool", "fleet.typosquat"):
        assert mod in NON_CHAINING
        assert classify({"module": mod, "title": "x"}) is None  # never a fabricated attack step


def test_stress_10k_assets_is_bounded():
    store = {}
    # 100 fingerprint clusters x 100 hosts each = 10k assets (exercises recurring-fingerprint grouping)
    for c in range(100):
        thash = "cluster%03d" % c
        for i in range(100):
            host = "h%03d-%03d.example%d.net" % (c, i, c % 7)     # diverse names -> small len buckets
            key = "%s:443/mcp" % host
            store[key] = _rec(host, "srv%03d" % c, ["tool%d" % (c % 20)], thash)
    t0 = time.time()
    result = fleet.build_report(store, min_hosts=2, max_findings=200)
    dt = time.time() - t0
    assert len(store) == 10000
    assert len(result.findings) <= 200                       # max_findings cap honoured
    assert dt < 30.0, "fleet correlation too slow on 10k assets: %.1fs" % dt
    report.to_html(result)                                   # render at scale must not blow up
