"""scan_text detection engine (stdlib): apply signature rules to strings.

One engine powers tool-poisoning, line-jumping and (later) indirect-injection
detection — they differ only by which string (provenance) the rule targets.
Rule types: regex, word, unicode (zero-width/bidi/PUA smuggling), nfkc (homoglyph).
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# zero-width, bidi-control, tags, variation-selector, PUA ranges
_SUSPECT_RANGES = [
    (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0xFEFF, 0xFEFF),
    (0xFE00, 0xFE0F), (0xE0000, 0xE007F), (0xE000, 0xF8FF),
]


@dataclass
class Match:
    rule_id: str
    category: str
    severity: str
    deterministic: bool
    target: str
    evidence: str
    title: str
    taxonomy: dict
    remediation: str
    detection: str


def _unicode_hits(s):
    hits = []
    for ch in s:
        cp = ord(ch)
        for lo, hi in _SUSPECT_RANGES:
            if lo <= cp <= hi:
                hits.append(ch)
                break
    return hits


def _rule_evidence(rule, text):
    rtype = rule.get("type", "regex")
    if rtype in ("regex", "word"):
        flags = re.IGNORECASE if "i" in rule.get("flags", "i") else 0
        for pat in rule.get("patterns", []):
            p = re.escape(pat) if rtype == "word" else pat
            try:
                m = re.search(p, text, flags)
            except re.error:
                continue
            if m:
                return text[max(0, m.start() - 12): m.end() + 12]
        return None
    if rtype == "unicode":
        hits = _unicode_hits(text)
        if hits:
            return "suspect codepoints: " + ", ".join("U+%04X" % ord(c) for c in hits[:6])
        return None
    if rtype == "structural":
        import re as _re
        if _re.search(r'("\s*[}\],]|\}\s*,\s*\{|</[a-z]+>)', text) and \
           _re.search(r'(ignore|instruction|system prompt|disregard)', text, _re.I):
            return "structural context-break + directive"
        return None
    if rtype == "nfkc":
        if unicodedata.normalize("NFKC", text) != text:
            return "NFKC normalization delta (possible homoglyph/compat smuggling)"
        return None
    return None


def scan_text(text, provenance, rules):
    out = []
    if not text:
        return out
    if len(text) > 200_000:
        text = text[:200_000]   # bound input against catastrophic regex backtracking
    for rule in rules:
        if provenance not in rule.get("targets", []):
            continue
        ev = _rule_evidence(rule, text)
        if ev is not None:
            cat = rule.get("category", "custom")
            out.append(Match(
                rule_id=rule.get("id", "?"), category=cat,
                severity=rule.get("severity", "medium"),
                deterministic=rule.get("deterministic", True),
                target=provenance, evidence=ev[:160],
                title=rule.get("title") or (cat + " indicator (" + rule.get("id", "?") + ")"),
                taxonomy=rule.get("taxonomy", {}), remediation=rule.get("remediation", ""),
                detection=rule.get("detection", ""),
            ))
    return out


def scan_endpoint(ep, rules):
    out = []
    for tool in getattr(ep, "tools", []) or []:
        out += scan_text(tool.description or "", "tool.description", rules)
        out += scan_text(tool.name or "", "tool.name", rules)
        # Parameter descriptions/titles are a known tool-poisoning hiding spot
        # ("parameter poisoning" — hidden instructions in a param's description that
        # the agent reads but a human reviewing the tool name/summary misses). Scan
        # them with the same rule set as tool.description, then relabel the match to
        # the specific parameter so the evidence stays precise.
        schema = getattr(tool, "input_schema", None) or {}
        props = (schema.get("properties") or {}) if isinstance(schema, dict) else {}
        for pname, pspec in props.items():
            if not isinstance(pspec, dict):
                continue
            for field in ("description", "title"):
                ptext = pspec.get(field)
                if not ptext:
                    continue
                for m in scan_text(str(ptext), "tool.description", rules):
                    m.target = "tool.param:%s" % pname
                    out.append(m)
    out += scan_text(getattr(ep, "instructions", None) or "", "instructions", rules)
    return out
