"""Richer findings (impact/repro/refs) + finding serialisation.

The attack graph runs entirely on attackpath2 now (tests/test_attackpath2.py); the retired
phase-co-occurrence model (attackpath.py) has been removed, so only finding-model behaviour
that is still live is tested here."""
import json

from mcploit import webui
from mcploit.models import Finding, Severity


def test_finding_new_fields_default():
    f = Finding(id="x", module="m", title="t")
    assert f.impact == "" and f.repro == [] and f.refs == []


def test_secrets_findings_are_enriched():
    from mcploit.modules_secrets import SecretDisclosure
    fs = SecretDisclosure().scan_text("AWS_KEY=AKIAIOSFODNN7EXAMPLE", "internal://credentials")
    assert fs, "expected a secret finding"
    f = fs[0]
    assert f.impact and f.repro and f.refs
    assert any("CWE" in r for r in f.refs)


def test_finding_phase_survives_json_roundtrip():
    from mcploit import report
    from mcploit.models import ScanResult
    res = ScanResult(target="t")
    res.findings = [Finding(id="a", module="unauth.invoke", title="x", phase="Impact")]
    back = webui._result_from_dict(json.loads(report.to_json(res)))
    assert back.findings[0].phase == "Impact"
