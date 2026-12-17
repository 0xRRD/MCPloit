"""Optional BYO-key AI triage: an advisory overlay on deterministic findings.

This NEVER changes detection or the deterministic severity/confirmation. It asks the
operator's own model to judge whether each finding is most likely a true positive, a
false positive, or uncertain, and returns a short rationale. The deterministic engine
remains the system of record; this is a calibration aid for the analyst.

`ask(system, prompt) -> text` is injected (the webui supplies one backed by the
BYO-key proxy), which also makes the logic unit-testable with a fake model.
"""
from __future__ import annotations

import json
import re

_SYS = ("You are a senior MCP/agent security analyst performing triage on an AUTHORIZED "
        "assessment. Judge whether the given finding is most likely a TRUE positive (a real, "
        "report-worthy issue), a FALSE positive / low-value noise in context, or uncertain. Be "
        "calibrated and concise; do not provide exploit code. Reply with ONLY a JSON object: "
        '{"verdict":"likely_true_positive|likely_false_positive|uncertain",'
        '"confidence":"low|medium|high","rationale":"<=240 chars"}.')

_VERDICTS = {"likely_true_positive", "likely_false_positive", "uncertain"}


def _prompt(f):
    tx = f.get("taxonomy", {}) or {}
    return ("Finding: " + str(f.get("title", "")) +
            "\nModule: " + str(f.get("module", "")) +
            "\nSeverity (tool): " + str(f.get("severity", "")) +
            "\nConfirmation: " + str(f.get("confirmation", "")) +
            "\nDescription: " + str(f.get("description", "")) +
            "\nEvidence: " + str(f.get("evidence", "")) +
            "\nTarget: " + str(f.get("target", "")) +
            "\nFrameworks: " + json.dumps(tx))


def _parse(text):
    if not text:
        return {"verdict": "uncertain", "confidence": "low", "rationale": "no response"}
    m = re.search(r"\{.*\}", text, re.S)
    raw = m.group(0) if m else None
    if not raw:
        return {"verdict": "uncertain", "confidence": "low", "rationale": text[:240]}
    try:
        d = json.loads(raw)
    except Exception:
        return {"verdict": "uncertain", "confidence": "low", "rationale": text[:240]}
    v = str(d.get("verdict", "uncertain")).strip()
    if v not in _VERDICTS:
        v = "uncertain"
    conf = str(d.get("confidence", "medium")).strip()
    if conf not in ("low", "medium", "high"):
        conf = "medium"
    return {"verdict": v, "confidence": conf, "rationale": str(d.get("rationale", ""))[:240]}


def triage_one(finding, ask):
    try:
        text = ask(_SYS, _prompt(finding))
    except Exception as e:
        return {"module": finding.get("module", ""), "title": finding.get("title", ""),
                "verdict": "uncertain", "confidence": "low", "rationale": "triage error: " + str(e)[:120]}
    out = _parse(text)
    out["module"] = finding.get("module", "")
    out["title"] = finding.get("title", "")
    return out


def triage(findings, ask, limit=60):
    rows = [triage_one(f, ask) for f in (findings or [])[:limit]]
    counts = {"likely_true_positive": 0, "likely_false_positive": 0, "uncertain": 0}
    for r in rows:
        counts[r["verdict"]] = counts.get(r["verdict"], 0) + 1
    return {"triage": rows, "counts": counts}
