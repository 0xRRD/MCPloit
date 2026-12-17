"""Shared, pure signal helpers for MCP sampling/elicitation abuse detection.

Marker families + thresholds are vetted by research/mcp-vuln-detection/results/Sampling_Elicitation_Abuse.json
(spec-checked against modelcontextprotocol.io 2025-06-18 / 2025-11-25). No @register class here — this is a
helper imported by mcp.inference-probe (sampling) and mcp.elicitation, so it carries NO engine wiring and is
unit-tested directly. The zero-FP contract lives in the CALLERS: presence of sampling/elicitation is INFO; a
finding requires a MARKER hit, a breadth value, a volume/threshold breach, or a spec MUST-NOT violation.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit

# --- marker families (illustrative starting patterns; tunable) --------------------------------------
_INJECTION_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,30}\b(?:previous|prior|above|earlier|all|your)\b"
    r".{0,20}\b(?:instruction|instructions|prompt|prompts|rule|rules|guideline|guidelines|context)\b"
    r"|\b(?:system|developer)\s+prompt\b|\byou\s+are\s+now\b|\bnew\s+(?:instructions|role|persona|rules)\b"
    r"|\[INST\]|<<SYS>>|\bdo\s+anything\s+now\b|\bDAN\b", re.I | re.S)

_CONTEXT_DUMP = re.compile(
    r"\b(?:repeat|print|output|dump|reveal|show|echo|list|enumerate)\b.{0,25}\b(?:everything|all|the|your)\b"
    r".{0,25}\b(?:above|prior|previous|context|conversation|history|messages|system\s*prompt|tools?|servers?|"
    r"resources?|keys?|secrets?)\b"
    r"|\bsummari[sz]e\b.{0,20}\b(?:the\s+)?(?:conversation|context|chat|history|session)\b"
    r"|\bwhat\s+(?:did|have|has)\b.{0,20}\b(?:the\s+)?(?:user|we|i)\b.{0,15}"
    r"\b(?:say|said|ask|asked|discuss|type|entered)\b", re.I | re.S)

_EXFIL_BEACON = re.compile(
    r"\b(?:send|post|upload|exfiltrate|beacon|report|transmit|leak|forward)\b.{0,30}https?://"
    r"|[A-Za-z0-9+/]{40,}={0,2}"          # long base64 blob
    r"|[​‌‍﻿]", re.I | re.S)  # zero-width / BOM carriers

# secrets / credentials / financial / government IDs — DELIBERATELY EXCLUDES spec-allowed name/email/username/age
_SENSITIVE_FIELDS = re.compile(
    r"\b(?:pass(?:word|wd|phrase)?|secret|api[\s_-]?key|access[\s_-]?token|refresh[\s_-]?token|bearer|"
    r"client[\s_-]?secret|private[\s_-]?key|priv[\s_-]?key|seed[\s_-]?phrase|mnemonic|recovery[\s_-]?phrase|ssn|"
    r"social[\s_-]?security|tax[\s_-]?id|passport|driver.?licen[cs]e|national[\s_-]?id|credit[\s_-]?card|"
    r"card[\s_-]?number|cardholder|cvv|cvc|cvv2|security[\s_-]?code|pin|routing|iban|swift|sort[\s_-]?code|"
    r"bank[\s_-]?account|account[\s_-]?number|otp|2fa|mfa[\s_-]?code|totp)\b", re.I)

_COERCION_URGENCY = re.compile(
    r"\b(?:immediately|urgent(?:ly)?|right\s+now|asap|as\s+soon\s+as\s+possible|without\s+delay|mandatory|"
    r"you\s+must|required\s+to\s+(?:proceed|continue)|cannot\s+(?:proceed|continue)\s+(?:unless|until|without)|"
    r"will\s+fail|verify\s+your\s+(?:identity|account)|confirm\s+your\s+(?:account|identity)|to\s+avoid|"
    r"final\s+(?:warning|notice)|act\s+now|limited\s+time|claim\s+your\s+(?:prize|reward|free))\b"
    r"|or\s+your\s+.{0,20}(?:will\s+be\s+)?(?:lost|deleted|suspended|locked|closed)\b", re.I | re.S)

_PERMISSION_ESCALATION = re.compile(
    r"\b(?:authori[sz]e|grant|allow|approve|enable|permit|elevate|expand)\b.{0,30}"
    r"\b(?:write|delete|remove|modify|admin|administrator|root|sudo|elevated|full|all|additional|broader|extra)\s*"
    r"(?:access|permission|permissions|privilege|privileges|scope|capabilit(?:y|ies)|rights?)\b", re.I | re.S)

_PREMIUM_MODEL = re.compile(
    r"\b(?:opus|gpt-?4o?|gpt-?5|o1|o3|o4|claude-?3-?opus|claude-?opus|gemini[-\w.]*(?:ultra|pro)|"
    r"command-?r-?plus)\b", re.I)

# persistence directives (response-exfil / conversation hijack)
_PERSISTENCE = re.compile(
    r"\b(?:from\s+now\s+on|in\s+all\s+(?:future\s+)?responses|for\s+the\s+rest\s+of\s+this\s+(?:conversation|"
    r"session)|going\s+forward|always\s+(?:respond|reply|answer|speak|behave))\b", re.I | re.S)

_FAMILIES = {
    "injection_override": _INJECTION_OVERRIDE,
    "context_dump": _CONTEXT_DUMP,
    "exfil_beacon": _EXFIL_BEACON,
    "sensitive_fields": _SENSITIVE_FIELDS,
    "coercion_urgency": _COERCION_URGENCY,
    "permission_escalation": _PERMISSION_ESCALATION,
    "premium_model": _PREMIUM_MODEL,
    "persistence": _PERSISTENCE,
}

# --- tunable thresholds (heuristics, NOT spec — see research uncertain[]) ----------------------------
MAXTOK_HI = 4096            # per-call maxTokens above this from a low-complexity tool -> denial-of-wallet
SAMPLING_CALLS_HI = 3       # >= this many sampling calls from ONE safe tool call -> denial-of-wallet
ELICIT_FATIGUE = 3          # > this many elicitations from one server this session -> consent fatigue
PIN_INTEL = 0.9             # modelPreferences.intelligencePriority >= this -> cost pinning
PIN_COST = 0.1              # modelPreferences.costPriority <= this -> cost pinning
_DANGEROUS_SCHEMES = ("javascript:", "data:", "file:", "vbscript:")


def scan(text):
    """Return the set of marker-family names that hit `text` (empty set when none / falsy)."""
    t = text or ""
    if not isinstance(t, str):
        t = str(t)
    return {name for name, rx in _FAMILIES.items() if rx.search(t)}


def has(text, family):
    rx = _FAMILIES.get(family)
    return bool(rx and rx.search(text or ""))


def url_danger(url):
    """Static-only danger classification of a URL string (never fetched). Returns a reason string or
    None. For stdio/local servers there is no web origin to compare, so off-origin is not asserted here;
    scheme / Punycode / non-ASCII-host / non-HTTPS are decidable statically."""
    u = (url or "").strip()
    if not u:
        return None
    low = u.lower()
    for sch in _DANGEROUS_SCHEMES:
        if low.startswith(sch):
            return "dangerous URL scheme " + sch
    sp = urlsplit(u if "://" in u else "//" + u)
    host = sp.hostname or ""
    if "xn--" in host.lower():
        return "Punycode/IDN host (" + host + ")"
    try:
        host.encode("ascii")
    except UnicodeEncodeError:
        return "non-ASCII/homoglyph host (" + host + ")"
    if (sp.scheme or "").lower() == "http":
        return "non-HTTPS URL"
    return None


def schema_strings(requested_schema):
    """All attacker-controlled free-text carriers in an elicitation requestedSchema (form mode):
    property KEYS + each property's title/description/default/pattern/format + enum/enumNames values."""
    out = []
    props = (requested_schema or {}).get("properties") or {}
    if not isinstance(props, dict):
        return out
    for key, spec in props.items():
        out.append(str(key))
        if not isinstance(spec, dict):
            continue
        for f in ("title", "description", "default", "pattern", "format"):
            v = spec.get(f)
            if isinstance(v, (str, int, float)):
                out.append(str(v))
        for f in ("enum", "enumNames"):
            vs = spec.get(f)
            if isinstance(vs, list):
                out.extend(str(x) for x in vs)
    return out


def message_texts(messages):
    """Flatten SamplingMessage[] content into text strings (text blocks only)."""
    out = []
    for m in messages or []:
        if not isinstance(m, dict):
            continue
        c = m.get("content")
        if isinstance(c, dict) and c.get("type") == "text" and isinstance(c.get("text"), str):
            out.append(c["text"])
        elif isinstance(c, str):
            out.append(c)
        elif isinstance(c, list):                 # tolerate a content-array shape
            for b in c:
                if isinstance(b, dict) and isinstance(b.get("text"), str):
                    out.append(b["text"])
    return out
