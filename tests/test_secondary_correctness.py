"""Secondary-correctness lock-in.

Counts       : graph counts are reported in DISTINCT tools / route-classes, not raw finding-nodes
               (one destructive tool flagged by three modules is ONE objective, not three; two
               access routes of the same class are one "independent way").
Confirmation : the confirmation bonus keys on the structured `confirmation` field (canary-confirmed),
               not a title-substring, so posture "…reachable" is not mis-credited and a confirmed
               finding without a keyword is not missed.
Tool names   : a token that is not one of the server's real tools (e.g. 'external', 'ghosttool')
               is not presented as a tool objective — it falls back to the node kind.
"""
from mcploit.attackpath2 import graph_model
from mcploit.models import ScanResult, Finding, Severity
from mcploit import triage


def _f(module, title, severity="high", confirmation="detected"):
    return {"module": module, "title": title, "severity": severity, "target": "ep",
            "confirmation": confirmation}


# ---- counts ----------------------------------------------------------------
def test_counts_are_distinct_tools_not_nodes():
    # one tool 'delrange' flagged by THREE modules -> one objective, impact n == 1
    findings = [_f("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info"),
                _f("unauth.invoke", "Destructive tool reachable without auth (report-only): delrange", "high"),
                _f("exploit.dangerous", "Destructive/side-effecting tool reachable: 'delrange'", "medium"),
                _f("mcp.leastpriv", "Destructive tool: 'delrange'", "medium")]
    g = graph_model("s", findings, tools={"delrange"})
    assert len(g["objectives"]) == 1 and g["objectives"][0]["tool"] == "delrange"
    assert g["chokepoint"]["n_objectives"] == 1
    assert [(i["cap"], i["n"]) for i in g["impacts"]] == [("data-destroy", 1)]


def test_independent_ways_counts_route_classes():
    # two route NODES of the same class (authz-bypass on two tools) = ONE independent way
    findings = [_f("mcp.authz", "Broken function-level authz (BFLA) on tool 'a'", "high"),
                _f("mcp.authz", "Broken function-level authz (BFLA) on tool 'b'", "high"),
                _f("exploit.dangerous", "Destructive tool reachable: 'a'", "medium")]
    g = graph_model("s", findings, tools={"a", "b"})
    assert g["chokepoint"]["n_routes"] == 1  # one CLASS (broken function-level authz), not two nodes


# ---- confirmation bonus ----------------------------------------------------
def _score(findings):
    r = ScanResult(target="x")
    r.findings = findings
    triage.score(r)
    return r


def _mk(mod, title, sev, conf="detected"):
    f = Finding(id="x", module=mod, title=title, severity=Severity(sev), description="", evidence="", remediation="")
    f.confirmation = conf
    return f


def test_confirmation_bonus_fires_on_canary_confirmed_without_keyword():
    r = _score([_mk("exploit.pathtraversal", "arbitrary file read in tool 'x'", "high", "canary-confirmed")])
    assert r.risk_factors["confirmation_bonus"] == 0.5


def test_confirmation_bonus_not_fired_by_posture_reachable_title():
    r = _score([_mk("exploit.dangerous", "Destructive tool reachable: del", "medium", "detected")])
    assert r.risk_factors["confirmation_bonus"] == 0.0
    r2 = _score([_mk("exploit.dangerous", "Destructive tool reachable: del", "medium", "manual-confirm-required")])
    assert r2.risk_factors["confirmation_bonus"] == 0.0


# ---- tools named by their own finding ---------------------------------------
def test_real_tool_reference_is_kept_even_if_unenumerated():
    # A tool named by its OWN exploit finding is real proof it exists, so it is shown by name even
    # when the enumerated `tools` list is incomplete (hidden/injection-only/rug-pull tools). Gating
    # on the enumerated list used to drop it and flip the chokepoint verdict.
    findings = [_f("toolpoison.detect", "injected instructions"),
                _f("exploit.cmdinjection", "OS command injection in tool 'ghosttool'", "critical", "canary-confirmed")]
    for tools in ({"realtool"}, None, {"ghosttool"}):
        g = graph_model("s", findings, tools=tools)
        assert any(o["tool"] == "ghosttool" for o in g["objectives"]), tools


def test_incomplete_tools_does_not_drop_objectives_or_flip_verdict():
    findings = [_f("toolpoison.detect", "poison"),
                _f("exploit.cmdinjection", "OS command injection in tool 'aaa'", "critical", "canary-confirmed"),
                _f("exploit.cmdinjection", "OS command injection in tool 'bbb'", "critical", "canary-confirmed")]
    full = graph_model("s", findings, tools=None)
    inc = graph_model("s", findings, tools={"other"})   # neither exploited tool enumerated
    assert len(inc["objectives"]) == len(full["objectives"]) == 2
    assert inc["chokepoint"]["verdict"] == full["chokepoint"]["verdict"]


def test_non_tool_objective_is_server_level_not_a_phantom_tool():
    # a toxic-flow egress objective is a cross-tool FLOW, not a tool — it must render server-level,
    # never as the phantom token ('external') the greedy tool_of extracts from its title.
    findings = [_f("disclosure", "catalog leak", "medium"),
                _f("mcp.tasks", "task read in tool 'x'", "high"),
                _f("toxicflow.detect", "Toxic flow (untrusted-to-action): external-content source + dest", "high")]
    g = graph_model("s", findings, tools={"x"})
    assert not any(o["tool"] == "external" for o in g["objectives"])


def test_none_target_dict_finding_does_not_crash():
    # a stored finding with target:null must not 500 the /graph endpoint
    graph_model("s", [{"module": "exploit.cmdinjection", "title": "x in tool 'run'", "severity": "critical", "target": None},
                      {"module": "unauth.invoke", "title": "catalog", "severity": "info", "target": "t"}])


def test_objective_capability_tie_is_deterministic():
    # two equal rank+score capabilities on ONE tool must resolve the same way under any input order
    base = [_f("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info"),
            _f("exploit.ssrf", "SSRF via tool 'fetch'", "high"),
            _f("exploit.dangerous", "Destructive/side-effecting tool reachable: 'fetch'", "high")]
    import json as _json
    outs = {_json.dumps(graph_model("s", [base[i] for i in perm], tools={"fetch"})["objectives"], sort_keys=True)
            for perm in ([0, 1, 2], [2, 1, 0], [1, 2, 0], [0, 2, 1])}
    assert len(outs) == 1
