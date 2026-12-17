"""CI gate + risk report card."""
import json
import subprocess
import sys

import mcploit.engine  # noqa: F401
from mcploit import report
from mcploit.models import Finding, ScanResult, Severity


def test_grade_for_thresholds():
    assert report.grade_for(10) == "F"
    assert report.grade_for(8) == "D"
    assert report.grade_for(5) == "C"
    assert report.grade_for(2) == "B"
    assert report.grade_for(0) == "A"


def _result():
    r = ScanResult(target="stdio:x")
    r.risk_score = 9.0
    r.findings = [
        Finding(id="1", module="unauth.invoke", title="Exec reachable", severity=Severity.HIGH,
                taxonomy={"owasp_asi": "ASI03", "atlas": "AML.T0086"}),
        Finding(id="2", module="schema.fuzz", title="Wrong type accepted", severity=Severity.LOW,
                taxonomy={"owasp_asi": "ASI02"}),
    ]
    return r


def test_to_summary_structure():
    s = report.to_summary(_result())
    assert s["grade"] == "F" and s["total"] == 2
    assert s["counts"]["high"] == 1 and s["counts"]["low"] == 1
    assert s["top"][0]["severity"] == "high"
    assert s["frameworks_touched"] >= 2
    assert "report card" in report.to_summary_text(_result()).lower()


def _cli(target, *extra):
    return subprocess.run([sys.executable, "-m", "mcploit.cli", "run", target,
                           "--stdio", "--authorized", "--passive", "--format", "json", *extra],
                          capture_output=True, text=True, timeout=40).returncode


def test_ci_gate_fails_on_vulnerable_passes_on_clean():
    assert _cli("python3 lab/mini_mcp_server.py", "--fail-on", "high") == 2
    assert _cli("python3 lab/spec_mcp_server.py", "--fail-on", "high") == 0
