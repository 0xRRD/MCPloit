"""Reporting: JSON, SARIF (SIEM/CI), and a rich self-contained HTML report. Stdlib only."""
from __future__ import annotations

import hashlib
import html
import json
import re
from dataclasses import asdict

from .models import ScanResult

_SARIF_LEVEL = {"info": "note", "low": "note", "medium": "warning", "high": "error", "critical": "error"}
_SARIF_SCORE = {"info": "2.0", "low": "3.9", "medium": "6.9", "high": "8.9", "critical": "9.8"}
_SEV_ORDER = ["critical", "high", "medium", "low", "info"]
_SEV_COLOR = {"critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309", "low": "#1d4ed8", "info": "#475569"}


def connect_error(result):
    """Why the target could not be enumerated, or None if it was (or if this result has no endpoints
    by design, e.g. a skills scan). Reports must show this: no findings is not the same as clean."""
    errs = []
    for ep in result.endpoints or []:
        caps = (ep.get("capabilities") if isinstance(ep, dict) else ep.capabilities) or {}
        errs.append(caps.get("error"))
    return str(errs[0]) if errs and all(errs) else None


def to_json(result: ScanResult) -> str:
    return json.dumps(asdict(result), indent=2, default=str)


def to_sarif(result: ScanResult) -> str:
    """SARIF 2.1.0. A finding has no source file, so each one points at a synthetic path named after
    the target (code-scanning consumers require a location) plus the real target as a logical one."""
    rules, results = {}, []
    for f in result.findings:
        score = _SARIF_SCORE.get(f.severity.value, "5.0")
        rule = rules.setdefault(f.module, {"id": f.module, "shortDescription": {"text": f.module},
                                           "properties": {"tags": ["security"], "security-severity": score}})
        if float(score) > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = score
        where = str(f.target or result.target or "target")
        uri = "mcp-target/" + (re.sub(r"[^A-Za-z0-9._-]+", "-", where).strip("-.")[:100] or "target")
        mark = hashlib.sha256("\0".join((f.module, f.title, where)).encode("utf-8", "replace")).hexdigest()[:16]
        results.append({
            "ruleId": f.module, "level": _SARIF_LEVEL.get(f.severity.value, "note"),
            "message": {"text": f.title},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}},
                           "logicalLocations": [{"fullyQualifiedName": where}]}],
            "partialFingerprints": {"primaryLocationLineHash": mark + ":1"},
            "properties": {"taxonomy": f.taxonomy, "evidence": f.evidence, "detection": f.detection,
                           "security-severity": score,
                           "owasp": f.taxonomy.get("owasp_asi", ""),
                           "owasp_llm": f.taxonomy.get("owasp_llm", ""),
                           "atlas": f.taxonomy.get("atlas", ""),
                           "maestro": f.taxonomy.get("maestro", ""),
                           "impact": getattr(f, "impact", ""),
                           "reproduction": getattr(f, "repro", []),
                           "references": getattr(f, "refs", [])},
        })
    err = connect_error(result)
    invocation = {"executionSuccessful": err is None}
    if err:
        invocation["toolExecutionNotifications"] = [
            {"level": "error", "message": {"text": "could not connect to the target: " + err}}]
    doc = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
           "runs": [{"tool": {"driver": {"name": "MCPloit", "informationUri": "https://github.com/0xRRD/MCPloit",
                                          "rules": list(rules.values())}},
                     "invocations": [invocation], "results": results, "properties": {"engagement": getattr(result, "engagement", {})}}]}
    return json.dumps(doc, indent=2)


def _chip(text, bg="#e2e8f0", fg="#0f172a"):
    return ("<span style='display:inline-block;background:" + bg + ";color:" + fg +
            ";border-radius:10px;padding:1px 8px;margin:1px;font-size:12px'>" + html.escape(str(text)) + "</span>")


def to_html(result: ScanResult) -> str:
    e = html.escape
    counts = {s: 0 for s in _SEV_ORDER}
    for f in result.findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1

    chips = "".join(
        _chip(s + ": " + str(counts[s]), _SEV_COLOR[s], "#fff") for s in _SEV_ORDER if counts[s]
    ) or _chip("no findings", "#16a34a", "#fff")
    err = connect_error(result)
    if err:
        chips = (_chip("NOT TESTED" if not result.findings else "PARTIAL", _SEV_COLOR["high"], "#fff")
                 + " Could not connect to the target: <code>" + e(err) + "</code>"
                 + ("" if not result.findings else "<br>" + chips))

    eng = ""
    if getattr(result, "engagement", None):
        eng = "<p class='meta'>" + " &middot; ".join(e(str(k)) + ": <b>" + e(str(v)) + "</b>"
                                                      for k, v in result.engagement.items()) + "</p>"

    try:
        from .taxonomy_map import ASI_LABELS, ATLAS_LABELS, LLM_LABELS, MAESTRO_LABELS

        def _row(title, key, labels):
            ids = sorted({str((f.taxonomy or {}).get(key)) for f in result.findings if (f.taxonomy or {}).get(key)})
            if not ids:
                return ""
            chips = "".join(_chip(i + (" " + labels[i] if i in labels else "")) for i in ids)
            return "<tr><td class='fw'>" + title + "</td><td>" + chips + "</td></tr>"

        rows = (_row("OWASP-ASI 2026", "owasp_asi", ASI_LABELS) + _row("OWASP LLM Top 10", "owasp_llm", LLM_LABELS)
                + _row("MITRE ATLAS", "atlas", ATLAS_LABELS) + _row("MAESTRO", "maestro", MAESTRO_LABELS)
                + _row("Microsoft", "ms", {}))
        cov_html = ("<div class='card'><h3>Framework categories in these findings</h3><table class='cov'>"
                    + rows + "</table></div>") if rows else ""
    except Exception:
        cov_html = ""

    try:
        # Render the SAME monotonic provides/requires graph the web UI draws (attackpath2),
        # as a self-contained HTML card — no external mermaid/CDN, and no reliance on the
        # retired phase-co-occurrence model.
        from . import attackpath2
        ap_html = attackpath2.to_html_fragment(attackpath2.model_from_result(result))
    except Exception:
        ap_html = ""
    ap_js = ""

    blocks = []
    for sev in _SEV_ORDER:
        group = [f for f in result.findings if f.severity.value == sev]
        if not group:
            continue
        blocks.append("<h2 style='color:" + _SEV_COLOR[sev] + "'>" + sev.upper() + " (" + str(len(group)) + ")</h2>")
        for f in group:
            tax = "".join(_chip(k.upper() + ":" + str(v)) for k, v in (f.taxonomy or {}).items() if v)
            body = ("<p>" + e(f.description) + "</p>"
                    + ("<p><b>Impact:</b> " + e(getattr(f, "impact", "")) + "</p>" if getattr(f, "impact", "") else "")
                    + ("<pre>" + e(f.evidence) + "</pre>" if f.evidence else "")
                    + ("<p><b>Reproduction:</b></p><ol>"
                       + "".join("<li>" + e(s) + "</li>" for s in (getattr(f, "repro", []) or []))
                       + "</ol>" if (getattr(f, "repro", []) or []) else "")
                    + ("<p><b>Remediation:</b> " + e(f.remediation) + "</p>" if f.remediation else "")
                    + ("<p><b>Detection:</b> " + e(f.detection) + "</p>" if f.detection else "")
                    + ("<p><b>References:</b> " + ", ".join(e(r) for r in (getattr(f, "refs", []) or [])) + "</p>"
                       if (getattr(f, "refs", []) or []) else "")
                    + ("<p>" + tax + "</p>" if tax else ""))
            blocks.append("<details class='finding'><summary><b style='color:" + _SEV_COLOR[sev] + "'>["
                          + sev + "]</b> <code>" + e(f.module) + "</code> &mdash; " + e(f.title)
                          + "</summary>" + body + "</details>")

    return (
        "<!doctype html><html><head><meta charset='utf-8'><title>MCPloit report</title><style>"
        "body{font-family:system-ui,Segoe UI,Arial;margin:2rem;color:#0f172a;max-width:1000px}"
        "h1{margin-bottom:.2rem}.meta{color:#475569}.card{background:#f8fafc;border:1px solid #e2e8f0;"
        "border-radius:8px;padding:.6rem 1rem;margin:1rem 0}.finding{border:1px solid #e2e8f0;border-radius:8px;"
        "padding:.4rem .8rem;margin:.4rem 0}summary{cursor:pointer}pre{background:#0f172a;color:#e2e8f0;"
        "padding:.6rem;border-radius:6px;overflow:auto;white-space:pre-wrap}code{background:#eef;padding:1px 5px;border-radius:4px}"
        "table.cov{border-collapse:collapse;width:100%}table.cov td{vertical-align:top;padding:5px 8px;border-bottom:1px solid #eef}td.fw{white-space:nowrap;font-weight:600;color:#334155}"
        "</style></head><body>"
        "<h1>MCPloit report</h1><p class='meta'>target: <b>" + e(result.target) + "</b> &middot; risk score: <b>"
        + str(result.risk_score) + "</b> &middot; findings: " + str(len(result.findings))
        + " &middot; endpoints: " + str(len(result.endpoints)) + "</p>"
        + eng + "<div class='card'>" + chips + "</div>" + cov_html + ap_html
        + "".join(blocks) + ap_js + "</body></html>"
    )


_GRADE_THRESHOLDS = [(9.0, "F"), (7.0, "D"), (4.0, "C"), (1.0, "B")]


def grade_for(score):
    for thr, g in _GRADE_THRESHOLDS:
        if score >= thr:
            return g
    return "A"


def to_summary(result) -> dict:
    """Executive risk report card: posture grade, severity counts, top findings,
    framework breadth. Advisory roll-up over the deterministic findings."""
    counts = {s: 0 for s in _SEV_ORDER}
    for f in result.findings:
        counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    top = sorted(result.findings, key=lambda f: _SEV_ORDER.index(f.severity.value))[:5]
    fw = set()
    for f in result.findings:
        for k in ("owasp_asi", "owasp_llm", "atlas", "maestro"):
            v = (f.taxonomy or {}).get(k)
            if v:
                fw.add(k + ":" + v)
    err = connect_error(result)
    return {"target": result.target, "risk_score": result.risk_score,
            "grade": "n/a" if err else grade_for(result.risk_score), "error": err, "counts": counts, "total": len(result.findings),
            "top": [{"severity": f.severity.value, "module": f.module, "title": f.title} for f in top],
            "frameworks_touched": len(fw)}


def to_summary_text(result) -> str:
    s = to_summary(result)
    cs = ", ".join("%s %d" % (k, s["counts"][k]) for k in _SEV_ORDER if s["counts"][k]) or "none"
    lines = ["MCPloit risk report card", "=" * 24,
             "target            : " + str(s["target"]),
             "posture grade     : " + (s["grade"] + "   (could not connect: " + s["error"] + ")" if s["error"]
                                       else s["grade"] + "   (risk " + str(s["risk_score"]) + "/10)"),
             "findings          : " + str(s["total"]) + "  [" + cs + "]",
             "framework IDs     : " + str(s["frameworks_touched"]), "", "top findings:"]
    for t in s["top"]:
        lines.append("  [%-8s] %-22s %s" % (t["severity"], t["module"], t["title"]))
    if not s["top"]:
        lines.append("  (none - target was not tested)" if s["error"] else "  (none - clean)")
    return "\n".join(lines)
