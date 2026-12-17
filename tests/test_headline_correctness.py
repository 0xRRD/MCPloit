"""Headline-correctness lock-in.

H-1 : risk_score's kill-chain bonus must come from attackpath2 (the graph the UI draws),
      so the risk number can never claim a critical chain the graph denies. A proven RCE
      still earns the critical bonus; a co-occurrence of injection + a reachable (but not
      exec-proven) tool must NOT synthesise a critical chain.
H-2 : a toolshadow finding ("Tool 'notes' … redirects to other tool 'read_file'") must be
      attributed to the poisoned SUBJECT ('notes'), not the redirect target ('read_file').
"""
from mcploit.attackpath2 import tool_of
from mcploit.models import ScanResult, Finding, Severity
from mcploit import triage


# ---- H-2 -------------------------------------------------------------------
def test_toolshadow_attributes_to_subject_tool():
    assert tool_of("Tool 'notes' description redirects to other tool 'read_file'") == "notes"
    assert tool_of("Tool 'A' description redirects to other tool 'B'") == "A"


def test_tool_of_unchanged_for_normal_titles():
    assert tool_of("Unauthenticated tool invocation succeeded: calculator") == "calculator"
    assert tool_of("OS command execution/injection in tool 'run_command'") == "run_command"
    assert tool_of("Destructive tool reachable without auth (report-only): delete_range") == "delete_range"


# ---- H-1 -------------------------------------------------------------------
def _mk(mod, title, sev, conf="detected"):
    f = Finding(id="x", module=mod, title=title, severity=Severity(sev),
                description="", evidence="", remediation="")
    f.confirmation = conf
    f.target = "stdio:x"
    return f


def _score(findings):
    r = ScanResult(target="x")
    r.findings = findings
    triage.score(r)
    return r


def test_proven_rce_earns_critical_chain_bonus():
    r = _score([_mk("toolpoison.detect", "Tool-poisoning indicator in tool description", "high"),
                _mk("exploit.cmdinjection", "OS command execution/injection in tool 'run'", "critical", "canary-confirmed")])
    assert r.risk_factors["chain_bonus"] == 1.5
    assert "code-exec" in r.risk_factors["correlated_chains"]


def test_cooccurrence_without_proof_does_not_fabricate_critical_chain():
    # injection vector + an unauthenticated catalog exposure — the OLD model called this
    # 'Remote agent takeover [critical]'; attackpath2 has no code-exec chain, so no +1.5.
    r = _score([_mk("toolpoison.detect", "Tool-poisoning indicator in tool description", "high"),
                _mk("unauth.invoke", "Unauthenticated tool-catalog exposure (2 tools)", "info")])
    assert r.risk_factors["chain_bonus"] < 1.5


def test_posture_only_findings_get_no_chain_bonus():
    r = _score([_mk("exploit.dangerous", "Destructive tool reachable (report-only): del", "medium")])
    assert r.risk_factors["chain_bonus"] == 0.0


def test_chain_bonus_agrees_with_graph_severity():
    # invariant: a critical bonus (1.5) implies attackpath2 produced a critical-severity chain.
    from mcploit import attackpath2
    r = _score([_mk("exploit.codeeval", "Code execution via eval in tool 'ev'", "critical", "canary-confirmed")])
    dicts = [{"module": f.module, "title": f.title, "target": f.target,
              "severity": f.severity.value, "confirmation": f.confirmation} for f in r.findings]
    sevs = {c["severity"] for c in attackpath2.build(dicts)["chains"]}
    if r.risk_factors["chain_bonus"] == 1.5:
        assert "critical" in sevs
