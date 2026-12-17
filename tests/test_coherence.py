"""Coherence & determinism lock-in.

L-1 : an objective with no owning enumerated tool (secret leak, OAuth/session weakness,
      persistence implant) is flagged server_level so the UI renders it distinctly instead
      of putting a kind-slug in the tool column.
L-2 : graph_model is a PURE, order-independent function of the finding SET — permuting the
      input (incl. distinct findings that share a title, e.g. "module timed out …") yields a
      byte-identical model.
"""
import json
from mcploit.attackpath2 import graph_model


def _f(module, title, severity="high", confirmation="detected"):
    return {"module": module, "title": title, "severity": severity, "target": "ep",
            "confirmation": confirmation}


_MIXED = [
    _f("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info"),
    _f("exploit.cmdinjection", "OS command injection in tool 'run'", "critical", "canary-confirmed"),
    _f("disclosure.secrets", "Sensitive credential-file path referenced", "high"),
    _f("mcp.session", "module timed out (> 25.0s) and was abandoned", "info"),
    _f("exploit.baitswitch", "module timed out (> 25.0s) and was abandoned", "info"),
    _f("mcp.oauth", "Weak OAuth metadata", "high"),
]


def test_server_level_objectives_are_flagged():
    g = graph_model("s", _MIXED, tools={"run"})
    by_tool = {o["tool"]: o for o in g["objectives"]}
    # 'run' is a real tool -> not server-level
    assert by_tool["run"]["server_level"] is False
    # the secret/oauth objectives have no owning tool -> server-level
    server = [o for o in g["objectives"] if o["server_level"]]
    assert server, "expected at least one server-level objective"
    assert all(o["tool"] not in {"run"} for o in server)


def test_graph_model_is_order_independent():
    base = json.dumps(graph_model("s", _MIXED, tools={"run"}), sort_keys=True, default=str)
    # reversed, and a few rotations — all must be byte-identical
    assert json.dumps(graph_model("s", list(reversed(_MIXED)), tools={"run"}), sort_keys=True, default=str) == base
    for k in range(1, len(_MIXED)):
        rot = _MIXED[k:] + _MIXED[:k]
        assert json.dumps(graph_model("s", rot, tools={"run"}), sort_keys=True, default=str) == base


def test_multi_endpoint_equal_break_chokepoints_are_deterministic():
    # two endpoints, each with one route + one objective -> two equal-break single-cuts. Their order
    # (and the remediation prescription derived from single[0]) must be a pure function of the SET,
    # never finding order (sweep finding S2 — the chokepoints() single sort).
    import itertools
    F = [_f("toolpoison.detect", "poison", "high"),
         {"module": "exploit.cmdinjection", "title": "OS command injection in tool 'x'",
          "severity": "critical", "confirmation": "canary-confirmed", "target": "ep1"},
         {"module": "mcp.authz", "title": "BFLA grants access on tool 'y'", "severity": "high", "target": "ep2"},
         {"module": "mcp.authz", "title": "BOLA object-reference on 'y'", "severity": "high", "target": "ep2"}]
    F[0]["target"] = "ep1"
    outs = {json.dumps(graph_model("s", list(p), tools={"x", "y"}), sort_keys=True, default=str)
            for p in itertools.permutations(F)}
    assert len(outs) == 1


def test_null_module_title_confirmation_do_not_crash():
    # a stored finding with any of these fields = null must not crash graph_model (sweep S3)
    for field in ("module", "title", "confirmation"):
        fs = [{"module": "unauth.invoke", "title": "catalog", "severity": "info", "target": "t"},
              {"module": "exploit.cmdinjection", "title": "x in tool 'r'", "severity": "critical", "target": "t"},
              {"module": "disclosure", "title": "leak", "severity": "high", "target": "t"}]
        fs[2][field] = None
        graph_model("s", fs)


def test_same_title_distinct_findings_not_collapsed():
    # the two watchdog sentinels share a title but come from different modules; both must
    # survive as DISTINCT non-chaining entries (a title-keyed collapse would silently drop one).
    g = graph_model("s", _MIXED, tools={"run"})
    nonchain_mods = {f["module"] for f in g["nonchaining"] if "timed out" in f["title"]}
    assert {"mcp.session", "exploit.baitswitch"} <= nonchain_mods


def test_watchdog_timeout_sentinels_are_not_objectives():
    # BUG-1 regression: a per-module watchdog timeout SENTINEL (engine emits module=<name>,
    # INFO, title 'module timed out (> Ns) and was abandoned') is operational metadata, NOT a
    # detection — it must never become an attack-step objective. Otherwise a slow/hung module
    # fabricates a phantom objective: a timed-out mcp.session -> fake credential weakness, a
    # timed-out exploit.baitswitch -> fake persistence, a timed-out exploit.cmdinjection -> a
    # fake (even high-severity) code-exec objective.
    F = [_f("unauth.invoke", "Unauthenticated tool-catalog exposure (1 tools)", "medium"),
         _f("mcp.session", "module timed out (> 20.0s) and was abandoned", "info"),
         _f("exploit.baitswitch", "module timed out (> 20.0s) and was abandoned", "info"),
         _f("exploit.cmdinjection", "module timed out (> 20.0s) and was abandoned", "info")]
    g = graph_model("s", F)
    assert g["objectives"] == []                       # no phantom objective from any timed-out module
    assert g["chokepoint"]["verdict"] == "none"
    assert g["impacts"] == []
    nonchain_mods = {x["module"] for x in g["nonchaining"]}
    assert {"mcp.session", "exploit.baitswitch", "exploit.cmdinjection"} <= nonchain_mods


def test_real_findings_still_chain_despite_sentinel_guard():
    # the guard is TITLE-scoped: a REAL rug-pull / OAuth finding (non-timeout title) from the
    # same modules still chains into its objective — only the timeout sentinel is skipped.
    F = [_f("unauth.invoke", "Unauthenticated tool-catalog exposure (1 tools)", "medium"),
         _f("exploit.rugpull", "Behavioral rug-pull IN EFFECT in 'get_weather'", "high", "canary-confirmed"),
         _f("mcp.oauth", "Weak OAuth metadata (no PKCE)", "high"),
         _f("exploit.baitswitch", "module timed out (> 20.0s) and was abandoned", "info")]
    g = graph_model("s", F)
    caps = {o["cap"] for o in g["objectives"]}
    assert "persistence" in caps and "credential" in caps     # real persistence + cred survive
    pers = [o for o in g["objectives"] if o["cap"] == "persistence"][0]
    assert pers["proven"] is True                             # the canary-confirmed rug-pull is PROVEN
