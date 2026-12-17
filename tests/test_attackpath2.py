"""Correctness tests for attackpath2 — the monotonic provides/requires attack graph.

These lock in the properties the old phase-co-occurrence engine violated:
edges are real (no spurious chains), severity is derived (proof beats posture),
chokepoints are a true min-cut, BOLA is a data objective, and every registered
module is consciously handled. All data is COMPUTED by the engine (no hand-authoring)."""
import json

import mcploit.engine  # noqa: F401  (register all modules)
from mcploit import attackpath2 as ap2, webui
from mcploit.base import all_modules
from mcploit.models import Finding, Severity


def F(module, title, sev="high", target="s", confirmation="detected", remediation="fix it"):
    return {"module": module, "title": title, "severity": sev, "target": target,
            "confirmation": confirmation, "remediation": remediation, "evidence": "ev"}


# ---- drift guard: no registered module may silently fall through ----

def test_every_registered_module_is_handled_or_nonchaining():
    registered = {m.name for m in all_modules()}
    uncovered = registered - ap2.HANDLED_MODULES - ap2.NON_CHAINING
    assert not uncovered, "attackpath2 does not account for: " + str(sorted(uncovered))


def test_handled_and_nonchaining_are_disjoint():
    assert not (ap2.HANDLED_MODULES & ap2.NON_CHAINING)


# ---- the core property: an edge is a proof, not co-occurrence ----

def test_spurious_findings_form_no_chain():
    """A typosquat + a robustness nit share no capability -> NO objective, NO chain.
    (The old engine fabricated a CRITICAL 'Remote agent takeover' here.)"""
    findings = [F("pkg.typosquat", "Dependency looks typosquatted: reqessts", "medium"),
                F("schema.fuzz", "Wrong-typed input accepted without error: t", "low")]
    m = ap2.graph_model("s", findings)
    assert m["objectives"] == []
    assert m["chokepoint"]["verdict"] == "none"


def test_cross_endpoint_isolation():
    """An access route on server A must contribute nothing to an objective on server B —
    edges only form when provides/requires match ON THE SAME ENDPOINT."""
    A = [F("toolpoison.detect", "injected instructions", target="A")]
    B = [F("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info", target="B"),
         F("exploit.cmdinjection", "OS command injection in tool 'run'", "critical", target="B",
           confirmation="canary-confirmed")]
    m_a = ap2.graph_model("A", A)
    m_b = ap2.graph_model("B", B)
    m_ab = ap2.graph_model("AB", A + B)
    assert m_a["objectives"] == []                                   # injection alone -> no objective
    assert any(o["cap"] == "code-exec" for o in m_b["objectives"])   # B chains via its OWN route
    assert len(m_ab["objectives"]) == len(m_b["objectives"])         # A adds nothing to B's chain


# ---- severity is DERIVED, and proof beats posture (order-independent) ----

def test_proven_rce_is_critical():
    findings = [F("unauth.invoke", "Unauthenticated tool-catalog exposure (3 tools)", "info"),
                F("exploit.cmdinjection", "OS command injection in tool 'run'", "critical",
                  confirmation="canary-confirmed")]
    m = ap2.graph_model("s", findings)
    rce = [o for o in m["objectives"] if o["cap"] == "code-exec"][0]
    assert rce["sev"] == "critical" and rce["proven"] is True


def test_proof_beats_posture_order_independent():
    """A tool with a PROVEN path-traversal and a POSTURE leastpriv-exec must resolve to the
    proven capability regardless of finding order (the order-dependent bug we fixed)."""
    a = F("exploit.pathtraversal", "Path traversal / arbitrary file read in tool 'rf'", "high",
          confirmation="canary-confirmed")
    b = F("mcp.leastpriv", "Over-privileged tool (wildcard execution): rf", "high")
    base = [F("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info")]
    m1 = ap2.graph_model("s", base + [a, b])
    m2 = ap2.graph_model("s", base + [b, a])
    o1 = [o for o in m1["objectives"] if o["tool"] == "rf"][0]
    o2 = [o for o in m2["objectives"] if o["tool"] == "rf"][0]
    assert (o1["cap"], o1["proven"], o1["sev"]) == (o2["cap"], o2["proven"], o2["sev"])
    assert o1["cap"] == "file-read" and o1["proven"] is True  # proof wins over posture


# ---- BOLA fix: object-level authz is a data objective, function-level is a route ----

def test_bola_is_objective_bfla_is_route():
    findings = [F("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info"),
                F("mcp.authz", "BOLA candidate: object-reference param(s) on 'get_user'", "low"),
                F("mcp.authz", "BFLA candidate: privileged tool 'delete_x'", "low")]
    m = ap2.graph_model("s", findings)
    assert any("BOLA" in o["cap_label"] for o in m["objectives"])         # BOLA -> objective
    assert any(r["kind"] == "authz-bypass" for r in m["routes"])          # BFLA -> route


# ---- min-cut chokepoints are real (remove-and-recount), not path frequency ----

def test_min_cut_no_single_when_multiple_routes():
    findings = [F("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info"),
                F("unauth.invoke", "Exec-capable tool reachable unauthenticated (report-only): run", "high"),
                F("toolpoison.detect", "injected instructions"),
                F("exploit.cmdinjection", "OS command injection in tool 'run'", "critical",
                  confirmation="canary-confirmed")]
    m = ap2.graph_model("s", findings)
    # multiple independent tool-access routes exist -> no single node is a cut
    assert m["chokepoint"]["verdict"] == "no-single-cut"
    assert m["chokepoint"]["n_routes"] >= 2


def test_min_cut_single_when_one_route():
    findings = [F("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info"),
                F("exploit.cmdinjection", "OS command injection in tool 'run'", "critical",
                  confirmation="canary-confirmed")]
    m = ap2.graph_model("s", findings)
    # RCE requires tool-access; only the catalog provides it -> removing it disconnects RCE
    assert m["chokepoint"]["verdict"] == "single-cut"


# ---- conservation + no contamination + serialisable model ----

def test_conservation_every_finding_accounted_for():
    findings = [F("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info"),
                F("exploit.cmdinjection", "OS command injection in tool 'run'", "critical", confirmation="canary-confirmed"),
                F("schema.fuzz", "Wrong-typed input accepted without error: run", "low"),
                F("exploit.reflection", "reflected into tool output in 'run'", "low")]
    m = ap2.graph_model("s", findings)
    obj_findings = sum(len(o["findings"]) for o in m["objectives"])
    # every finding is either behind an objective/route or surfaced as non-chaining/context
    assert m["n_nonchaining"] == 2  # fuzz + reflection
    assert obj_findings >= 1


def test_no_cross_tool_contamination():
    findings = [F("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info"),
                F("exploit.cmdinjection", "OS command injection in tool 'alpha'", "critical", confirmation="canary-confirmed"),
                F("exploit.sqli", "SQL injection in tool 'beta'", "critical", confirmation="canary-confirmed")]
    m = ap2.graph_model("s", findings)
    for o in m["objectives"]:
        for f in o["findings"]:
            tf = ap2.tool_of(f["title"])
            assert tf is None or tf == o["tool"], (o["tool"], tf)


def test_graph_model_is_complete_and_serialisable():
    findings = [F("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info"),
                F("exploit.cmdinjection", "OS command injection in tool 'run'", "critical", confirmation="canary-confirmed")]
    m = ap2.graph_model("s", findings)
    for k in ("routes", "objectives", "impacts", "remediation", "ai_context", "chokepoint",
              "nonchaining", "context", "n_findings"):
        assert k in m, k
    json.dumps(m)  # must round-trip for the API


# ---- deterministic remediation (from code, no AI) ----

def test_remediation_is_deterministic_and_from_findings():
    findings = [F("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info", remediation="Require auth."),
                F("exploit.cmdinjection", "OS command injection in tool 'run'", "critical",
                  confirmation="canary-confirmed", remediation="Never pass tool input to a shell.")]
    m = ap2.graph_model("s", findings)
    assert m["remediation"]["prescription"]
    fixes = [p["fix"] for p in m["remediation"]["priority_fixes"]]
    assert any("shell" in fx for fx in fixes)                       # per-finding stored fix surfaced
    # the AI-study context is assembled from the graph, deterministically
    assert "Objectives:" in m["ai_context"] and "run" in m["ai_context"]


# ---- the live API path uses attackpath2 ----

def test_webui_graph_endpoint_returns_v2_model():
    result_dict = {"target": "s", "risk_score": 10.0, "findings": [
        F("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info"),
        F("exploit.cmdinjection", "OS command injection in tool 'run'", "critical", confirmation="canary-confirmed")]}
    g = webui._graph_from_result("sid1", result_dict)
    assert "objectives" in g and "chokepoint" in g and "phases" not in g  # NOT the old model
    assert any(o["cap"] == "code-exec" for o in g["objectives"])
