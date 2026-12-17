"""Agentic risk scoring (0-10) + taxonomy roll-up.

Goes beyond 'max severity': factors finding breadth, whether findings correlate
into a named attack chain (kill chains are worse than isolated issues), and
whether exploitation was actively confirmed (canary/reachability). A transparent
breakdown is stored in result.risk_factors.
"""
from __future__ import annotations

from .models import ScanResult, Severity

_BASE = {Severity.CRITICAL: 9.0, Severity.HIGH: 7.5, Severity.MEDIUM: 5.0,
         Severity.LOW: 2.5, Severity.INFO: 0.0}


_SUPPRESSED = {"refuted", "false-positive"}


def is_active(f) -> bool:
    """True unless the finding was analyst-dismissed (false-positive) or oracle-refuted."""
    return getattr(f, "confirmation", "detected") not in _SUPPRESSED


def score(result: ScanResult, include_suppressed: bool = False) -> ScanResult:
    active = result.findings if include_suppressed else [f for f in result.findings if is_active(f)]
    actionable = [f for f in active if f.severity != Severity.INFO]
    if not actionable:
        result.risk_score = 0.0
        result.risk_factors = {"base": 0.0, "reason": "no actionable findings"}
        return result
    base = max(_BASE[f.severity] for f in actionable)
    n_high = sum(1 for f in actionable if f.severity in (Severity.HIGH, Severity.CRITICAL))
    volume = round(min(1.5, 0.3 * n_high), 2)
    chain_bonus, chains = 0.0, []
    try:
        # Derive the kill-chain bonus from the SAME monotonic provides/requires graph the
        # UI draws (attackpath2), NOT the legacy phase-co-occurrence model — so the risk
        # number can never reward a "critical chain" the attack graph itself denies. A
        # chain's severity there already folds in proof strength (a canary-confirmed step
        # scores higher than a mere posture), so a bonus here means a real, graphed chain.
        from . import attackpath2
        dicts = [{"module": f.module, "title": f.title, "target": getattr(f, "target", "") or "",
                  "severity": f.severity.value, "confirmation": getattr(f, "confirmation", "detected")}
                 for f in active]
        g2 = attackpath2.build(dicts)
        sevs = {c["severity"] for c in g2["chains"]}
        chains = sorted({c["objective_cap"] for c in g2["chains"] if c["severity"] in ("critical", "high")})
        chain_bonus = 1.5 if "critical" in sevs else (0.8 if "high" in sevs else 0.0)
    except Exception:
        pass
    # Confirmation bonus rewards ACTIVELY-PROVEN exploitation, keyed on the structured
    # `confirmation` field (canary-confirmed = a benign canary fired and was observed) — not
    # a title-substring match, which mis-credited posture findings whose title merely said
    # "reachable" and missed confirmed findings whose title had no such keyword.
    conf = 0.5 if any(getattr(f, "confirmation", "detected") == "canary-confirmed" for f in actionable) else 0.0
    result.risk_score = round(min(10.0, base + volume + chain_bonus + conf), 1)
    result.risk_factors = {"base": base, "volume_bonus": volume, "chain_bonus": chain_bonus,
                           "confirmation_bonus": conf, "correlated_chains": chains}
    return result
