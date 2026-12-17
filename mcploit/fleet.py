"""fleet.py — offline fleet correlation over the persistent asset store.

Cross-target INTELLIGENCE (recurring tool-set / recurring tool / typosquat across hosts) computed
OFFLINE over `state.load_assets()` — the secret-free OSINT inventory `hunt` populates. It is an
analyzer, NOT engine modules and NOT matrix rows (mirrors the crossserver/xserver precedent): the
`mcploit correlate` CLI command reads the store and emits Finding objects the existing report
renderers (report.to_json/to_sarif/to_html) consume.

HARD PRINCIPLE — OSINT breadth is NOT proven exploitability. Every finding is recon-severity
(<= MEDIUM), carries confirmation="correlation" (never "canary-confirmed"/"detected"), and provenance
(distinct sources / times_seen / confirmed-alive) weights only its CONFIDENCE, never its severity.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from .config_scan import _lev            # capped Levenshtein (abs len-diff > 3 -> 99)
from .models import Finding, ScanResult, Severity

_RECON_TAX = {
    "recurring-fingerprint": {"ms": "Fleet: recurring tool-set across hosts", "owasp_asi": "ASI04",
                              "owasp_llm": "LLM05", "atlas": "AML.TA0002", "maestro": "L1"},
    "recurring-tool": {"ms": "Fleet: recurring tool across hosts", "owasp_asi": "ASI04",
                       "owasp_llm": "LLM05", "atlas": "AML.TA0002", "maestro": "L1"},
    "typosquat": {"ms": "Fleet: cross-host typosquat / impersonation", "owasp_asi": "ASI04",
                  "owasp_llm": "LLM05", "atlas": "AML.TA0002", "maestro": "L1"},
}
_ALLOWED_SEV = (Severity.INFO, Severity.LOW, Severity.MEDIUM)   # recon invariant: never HIGH/CRITICAL
_TOOL_TOPK = 25            # cap recurring-tool findings (breadth-ranked)
_TYPO_MAX_NAMES = 2000     # cap distinct names entering the pairwise pass (perf bound)
_TYPO_BUDGET = 500_000     # hard cap on pairwise comparisons (belt-and-suspenders)
_SAMPLE = 8                # hosts named in evidence


def _now():
    return datetime.now(timezone.utc).isoformat()


def _cid():
    return uuid.uuid4().hex[:8]


def _prov(records):
    """Provenance weight for a cluster of asset records -> (confidence, factors). Breadth of
    provenance raises CONFIDENCE only — never severity."""
    sources, times, confirmed = set(), 0, 0
    for r in records:
        sources.update(r.get("sources") or [])
        try:
            times += int(r.get("times_seen") or 0)
        except (TypeError, ValueError):
            pass
        if r.get("alive") is True or r.get("confirmed") is True:
            confirmed += 1
    if confirmed or len(sources) >= 2:
        conf = "high"
    elif times >= 3:
        conf = "medium"
    else:
        conf = "low"
    return conf, {"sources": sorted(sources), "times_seen": times,
                  "confirmed_hosts": confirmed, "hosts": len(records)}


def _finding(kind, title, severity, desc, ev, impact, confidence):
    if severity not in _ALLOWED_SEV:      # defensive: correlation must never overclaim exploitability
        severity = Severity.MEDIUM
    return Finding(
        id=_cid(), module="fleet." + kind, title=title, severity=severity,
        description=desc, evidence=ev[:400], taxonomy=_RECON_TAX[kind],
        remediation="Validate manually: this is OSINT-derived correlation (breadth), NOT proven "
                    "exploitability. Confirm each host is in scope and authorized before acting.",
        detection="Offline correlation over the MCPloit asset store (recurring fingerprint / tool / "
                  "typosquat across hosts), provenance-weighted.",
        target="fleet", confirmation="correlation", confidence=confidence, impact=impact)


def _hosts_str(keys):
    keys = sorted(keys)
    head = ", ".join(keys[:_SAMPLE])
    return head + ((" ... (+%d more)" % (len(keys) - _SAMPLE)) if len(keys) > _SAMPLE else "")


# --------------------------------------------------------------------------- correlator 1
def _recurring_fingerprint(assets, min_hosts):
    groups = {}
    for key, rec in assets.items():
        fp = rec.get("fingerprint") or {}
        h, tools = fp.get("tools_hash"), (fp.get("tools") or [])
        if h and tools:
            groups.setdefault(h, []).append((key, rec, fp))
    out = []
    for h, entries in sorted(groups.items()):
        keys = {k for k, _, _ in entries}
        if len(keys) < min_hosts:
            continue
        server = next((fp.get("server") for _, _, fp in entries if fp.get("server")), None) or "?"
        n_tools = len(entries[0][2].get("tools") or [])
        conf, factors = _prov([r for _, r, _ in entries])
        out.append((len(keys), _finding(
            "recurring-fingerprint",
            "Recurring tool-set fingerprint across %d hosts (server '%s')" % (len(keys), server),
            Severity.LOW,
            "%d distinct hosts advertise an IDENTICAL tool-set fingerprint (tools_hash=%s, %d tools, "
            "server '%s'). A shared or cloned MCP surface: a flaw or a poisoned tool in one instance "
            "likely generalizes across all %d. Provenance: %r." % (len(keys), h, n_tools, server, len(keys), factors),
            "tools_hash=%s hosts=%d: %s" % (h, len(keys), _hosts_str(keys)),
            "Blast radius: one confirmed vulnerability likely applies to all %d deployments." % len(keys),
            conf)))
    return out


# --------------------------------------------------------------------------- correlator 2
def _recurring_tool(assets, min_hosts):
    threshold = max(3, min_hosts)
    namemap, recmap = {}, {}
    for key, rec in assets.items():
        for t in ((rec.get("fingerprint") or {}).get("tools") or []):
            if not t:
                continue
            namemap.setdefault(t, set()).add(key)
            recmap.setdefault(t, []).append(rec)
    ranked = sorted(((len(hosts), name) for name, hosts in namemap.items() if len(hosts) >= threshold),
                    reverse=True)[:_TOOL_TOPK]
    out = []
    for n, name in ranked:
        keys = namemap[name]
        conf, factors = _prov(recmap[name])
        out.append((n, _finding(
            "recurring-tool",
            "Tool '%s' deployed across %d hosts" % (name, n),
            Severity.INFO,
            "The tool name '%s' appears on %d distinct hosts. Breadth intelligence (supply-chain reach) — "
            "a generic name may be coincidental, a distinctive one may indicate a shared/forked server or a "
            "propagated tool. Provenance: %r." % (name, n, factors),
            "tool='%s' hosts=%d: %s" % (name, n, _hosts_str(keys)),
            "If this tool is later proven vulnerable or malicious, %d hosts fall in scope." % n,
            conf)))
    return out


# --------------------------------------------------------------------------- correlator 3
def _strip_digits(s):
    return "".join(c for c in s if not c.isdigit())


def _numbered(s):
    return sum(c.isdigit() for c in s) >= 2


def _typo_pairs(names):
    """Cross-name edit-distance-1..2 pairs over advertised SERVER names. Length-bucketed + capped.
    Skips sequential-enumeration families (srv000 ~ srv001): identical once digits are removed AND
    both are numbered — while KEEPING an appended digit (acme-mcp ~ acme-mcp1), a real squat."""
    names = sorted({n for n in names if n and len(n) >= 4})[:_TYPO_MAX_NAMES]
    by_len = {}
    for n in names:
        by_len.setdefault(len(n), []).append(n)
    seen, pairs = 0, []
    for a in names:
        for length in range(len(a) - 2, len(a) + 3):      # |len diff| <= 2 (edit distance <=2 bound)
            for b in by_len.get(length, ()):
                if b <= a:                                 # each unordered pair once; skip self
                    continue
                seen += 1
                if seen > _TYPO_BUDGET:
                    return pairs
                d = _lev(a, b)
                if 1 <= d <= 2:
                    if _strip_digits(a) == _strip_digits(b) and _numbered(a) and _numbered(b):
                        continue                           # sequential enumeration, not impersonation
                    pairs.append((a, b, d))
    return pairs


def _typosquat(assets, min_hosts):
    """Look-alike advertised SERVER identities across hosts (host-name matching is deliberately
    excluded — enumerated host names are noisy and low-signal; server identity is the impersonation
    threat)."""
    servers = {}
    for key, rec in assets.items():
        s = (rec.get("fingerprint") or {}).get("server")
        if s:
            servers.setdefault(s, set()).add(key)
    out = []
    for a, b, d in _typo_pairs(servers.keys()):
        akeys, bkeys = servers[a], servers[b]
        if len(akeys | bkeys) < 2:                         # must span >= 2 distinct hosts (cross-host)
            continue
        conf, factors = _prov([assets[k] for k in (akeys | bkeys)])
        out.append((10 - d, _finding(                      # rank closer edit-distance higher
            "typosquat",
            "Possible cross-host server-name typosquat: '%s' ~ '%s' (edit distance %d)" % (a, b, d),
            Severity.MEDIUM,
            "Two advertised server names differ by only %d character(s) across hosts — a possible "
            "impersonation or look-alike ('%s' vs '%s'). Intelligence only: confirm ownership and "
            "intent manually. Provenance: %r." % (d, a, b, factors),
            "server '%s' (%s) ~ '%s' (%s)" % (a, _hosts_str(akeys), b, _hosts_str(bkeys)),
            "A look-alike server identity can indicate impersonation of a trusted MCP server or "
            "supply-chain confusion.",
            conf)))
    return out


# --------------------------------------------------------------------------- public API
def correlate(assets, *, min_hosts=2, max_findings=200):
    """Pure: {canon_key: record} -> ranked list[Finding] (recon severity, provenance-weighted)."""
    assets = assets or {}
    scored = []
    scored += _recurring_fingerprint(assets, min_hosts)
    scored += _recurring_tool(assets, min_hosts)
    scored += _typosquat(assets, min_hosts)
    sev_w = {Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}
    scored.sort(key=lambda t: (sev_w.get(t[1].severity, 0), t[0]), reverse=True)
    return [f for _, f in scored[:max_findings]]


def build_report(assets, *, min_hosts=2, max_findings=200):
    """Wrap correlations in a ScanResult(target='fleet') for the standard report renderers."""
    assets = assets or {}
    findings = correlate(assets, min_hosts=min_hosts, max_findings=max_findings)
    n_fp = sum(1 for r in assets.values() if (r.get("fingerprint") or {}).get("tools"))
    n_alive = sum(1 for r in assets.values() if r.get("alive") is True or r.get("confirmed") is True)
    result = ScanResult(target="fleet")
    result.findings = findings
    result.engagement = {"engagement": "fleet-correlation", "generated": _now()}
    # An intel/BREADTH index — deliberately capped and labelled; NOT an exploit-proven risk score.
    sev_w = {Severity.MEDIUM: 6, Severity.LOW: 3, Severity.INFO: 1}
    result.risk_score = float(min(40.0, sum(sev_w.get(f.severity, 0) for f in findings)))
    result.risk_factors = {
        "fleet": {"assets": len(assets), "hosts_with_fingerprint": n_fp,
                  "confirmed_alive": n_alive, "findings": len(findings)},
        "note": "OSINT breadth / recon intelligence — not proven exploitability."}
    result.finished = _now()
    return result


def to_terminal(result):
    ff = result.risk_factors.get("fleet", {}) if isinstance(getattr(result, "risk_factors", None), dict) else {}
    lines = ["MCPloit fleet correlation - %d finding(s)" % len(result.findings),
             "  store: %s assets, %s with fingerprint, %s confirmed-alive"
             % (ff.get("assets", "?"), ff.get("hosts_with_fingerprint", "?"), ff.get("confirmed_alive", "?")),
             "  (intelligence - OSINT breadth, not proven exploitability)"]
    if not result.findings:
        lines.append("  no cross-host correlations found")
        return "\n".join(lines)
    for f in result.findings:
        sev = getattr(f.severity, "value", f.severity)
        lines.append("  [%-6s] %-26s %s" % (sev, f.module, f.title))
        lines.append("           conf=%s  %s" % (f.confidence, f.evidence))
    return "\n".join(lines)
