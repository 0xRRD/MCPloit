"""Report enrichment: exported HTML / SARIF carry impact, reproduction, references
(parity with the UI finding drawer). JSON already serializes the full dataclass."""
import json

from mcploit import report
from mcploit.models import Finding, ScanResult, Severity


def _result():
    f = Finding(
        id="f1", module="unauth.invoke", title="Exec-capable tool reachable: run_command",
        severity=Severity.HIGH, description="An exec tool is reachable without auth.",
        evidence="run_command", remediation="Require auth; sandbox exec tools.",
        taxonomy={"owasp_asi": "ASI03", "owasp_llm": "LLM06", "atlas": "AML.T0086", "maestro": "L4"},
        impact="Prompt injection that reaches this tool yields RCE on the host.",
        repro=["Connect to the server.", "List tools.", "Confirm reachable without auth."],
        refs=["CWE-78 OS Command Injection", "OWASP LLM06 Excessive Agency"])
    r = ScanResult(target="stdio:x")
    r.findings = [f]
    r.risk_score = 9.0
    r.endpoints = []
    return r


def test_html_includes_impact_repro_refs():
    h = report.to_html(_result())
    assert "Prompt injection that reaches this tool yields RCE" in h
    assert "Reproduction" in h and "<li>Connect to the server.</li>" in h
    assert "References" in h and "CWE-78" in h


def test_sarif_includes_impact_repro_refs():
    s = json.loads(report.to_sarif(_result()))
    props = s["runs"][0]["results"][0]["properties"]
    assert props["impact"].startswith("Prompt injection")
    assert props["reproduction"][0] == "Connect to the server."
    assert any("CWE-78" in r for r in props["references"])


def test_json_still_carries_new_fields():
    d = json.loads(report.to_json(_result()))
    fd = d["findings"][0]
    assert fd["impact"] and fd["repro"] and fd["refs"]
