"""Deterministic text-canonicalization + obfuscation-detection primitives (pure stdlib).

Shared, zero-dependency helpers that make signature/property checks resistant to EVASION without
any machine learning:

  * invisible/deceptive character detection — a category-based SUPERSET of an enumerated range set
    (guaranteed superset so no existing detection is ever lost).
  * Unicode confusable folding + mixed-script detection (there is NO ``unicodedata.script()`` — script
    is approximated from ``unicodedata.name()`` prefixes).
  * encoded-payload smuggling (base64 / base32 / hex / rot13 / reversed) via DECODE-AND-RECHECK.
  * canonicalize-then-match (strip-invisibles -> NFKC -> homoglyph-fold -> Zs->space -> casefold ->
    collapse separators) so an OBFUSCATED copy of a KNOWN signature still trips.

These resist *obfuscation of a known pattern*. They do NOT catch semantic PARAPHRASE (different words,
same intent) — that is the separate, optional LLM layer's job.

Everything here is best-effort and exception-guarded: a primitive must never raise into a caller that
worked before (the load-bearing no-regression guarantee for ``matches()``).
"""
from __future__ import annotations

import base64
import binascii
import codecs
import math
import re
import unicodedata

_MAXLEN = 20000  # per-field scan cap (perf / DoS guard)

# ---------------------------------------------------------------------------
# A1 — invisible / deceptive characters (category core + explicit-range union)
# ---------------------------------------------------------------------------
_KEEP = {"\t", "\n", "\r"}                      # legitimate whitespace controls (Cc) we never flag
_INVIS_CATS = {"Cf", "Cc", "Co", "Cs", "Cn"}    # format / control / private-use / surrogate / unassigned
# Explicit ranges = the ORIGINAL metadata.spoof `_INVISIBLE` set + variation selectors + the full tag
# block. Union'd with the category test so the scan is a strict SUPERSET of the old enumerated regex,
# independent of the interpreter's bundled UCD version (some tag codepoints are Cf, some Cn; variation
# selectors are category Mn and would be MISSED by a category-only test).
_INVIS_RANGES = (
    (0x200B, 0x200F),    # zero-width space/non-joiner/joiner + LRM/RLM
    (0x202A, 0x202E),    # bidi embeddings / overrides
    (0x2066, 0x2069),    # bidi isolates
    (0x2060, 0x2060),    # word joiner
    (0xFEFF, 0xFEFF),    # BOM / ZWNBSP
    (0xFE00, 0xFE0F),    # variation selectors (category Mn)
    (0xE0100, 0xE01EF),  # variation selectors supplement (category Mn)
    (0xE0000, 0xE007F),  # TAG block (mixed Cf + Cn)
)


def _in_ranges(cp: int) -> bool:
    for lo, hi in _INVIS_RANGES:
        if lo <= cp <= hi:
            return True
    return False


def is_invisible(ch: str) -> bool:
    """True for an invisible/deceptive codepoint (superset of the original enumerated set)."""
    if ch in _KEEP:
        return False
    try:
        cat = unicodedata.category(ch)
    except Exception:
        cat = ""
    return cat in _INVIS_CATS or _in_ranges(ord(ch))


def scan_invisibles(text):
    """-> list[(index, codepoint, name)] for every invisible/deceptive char. SUPERSET of the
    original ``_INVISIBLE`` regex by construction. Empty list on clean/empty text."""
    out = []
    if not text:
        return out
    for i, ch in enumerate(text[:_MAXLEN]):
        if is_invisible(ch):
            try:
                nm = unicodedata.name(ch, "<unnamed>")
            except Exception:
                nm = "<unnamed>"
            out.append((i, ord(ch), nm))
    return out


def strip_invisibles(text: str) -> str:
    """Remove all invisible/deceptive chars (used before handing text to the semantic classifier)."""
    if not text:
        return text or ""
    return "".join(ch for ch in text if not is_invisible(ch))


# ---------------------------------------------------------------------------
# A2 — confusables / homoglyphs + mixed-script detection
# ---------------------------------------------------------------------------
# Widened Latin-lookalike fold (SUPERSET of the original 15-entry map). Applied ON TOP OF NFKC, which
# does NOT fold cross-script confusables (verified: Cyrillic а / Greek ο survive NFKC unchanged).
HOMOGLYPHS = {
    # Cyrillic -> Latin
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ԛ": "q", "ԝ": "w",
    "м": "m", "т": "t", "в": "b", "н": "h", "к": "k", "ё": "e", "ԥ": "p",
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X", "У": "Y",
    "І": "I", "Ј": "J", "Ѕ": "S", "Н": "H", "В": "B", "М": "M", "Т": "T", "К": "K",
    # Greek -> Latin
    "ο": "o", "α": "a", "ε": "e", "ρ": "p", "ν": "v", "μ": "u", "τ": "t",
    "υ": "u", "χ": "x", "ι": "i", "κ": "k", "γ": "y", "σ": "o",
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K",
    "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    # other lookalikes
    "ⅼ": "l", "ǀ": "l", "ɩ": "i", "ł": "l", "０": "0",
}

# Scripts recognised via unicodedata.name() prefix (stdlib has no script API).
_SCRIPT_TOKENS = ("LATIN", "CYRILLIC", "GREEK", "COPTIC", "ARMENIAN", "HEBREW",
                  "ARABIC", "CHEROKEE", "HANGUL", "HIRAGANA", "KATAKANA", "BOPOMOFO",
                  "CJK", "THAI", "DEVANAGARI")
# Combinations that legitimately co-occur (UTS-39 "Highly Restrictive") — never flagged as confusable.
_OK_MULTI = (
    {"CJK", "HIRAGANA", "KATAKANA"}, {"LATIN", "CJK", "HIRAGANA", "KATAKANA"},
    {"CJK", "HANGUL"}, {"LATIN", "CJK", "HANGUL"},
    {"CJK", "BOPOMOFO"}, {"LATIN", "CJK", "BOPOMOFO"},
)


def _script_of(ch: str) -> str:
    try:
        nm = unicodedata.name(ch, "")
    except Exception:
        return ""
    for tok in _SCRIPT_TOKENS:
        if nm.startswith(tok):
            return tok
    return ""


def scripts_of(word: str):
    s = set()
    for ch in word:
        if not ch.isalpha():
            continue
        sc = _script_of(ch)
        if sc:
            s.add(sc)
    return s


def mixed_script_words(text):
    """-> list[(word, sorted_scripts)] for whitespace tokens mixing >1 script — a strong homoglyph
    signal (e.g. 'pаypal' mixing Latin+Cyrillic). Legitimate CJK/Japanese/Korean multi-script tokens
    are whitelisted so real multilingual text is not flagged."""
    out = []
    if not text:
        return out
    for w in re.findall(r"\S+", text[:_MAXLEN]):
        sc = scripts_of(w)
        if len(sc) > 1 and not any(sc <= ok for ok in _OK_MULTI):
            out.append((w, sorted(sc)))
    return out


def confusable_skeleton(s: str) -> str:
    """Fold to a comparison skeleton: NFKC -> strip invisibles -> homoglyph-fold (the cross-script
    step NFKC omits) -> casefold. Equal skeletons == visually confusable. Exception-guarded."""
    try:
        s = unicodedata.normalize("NFKC", s or "")
    except Exception:
        s = s or ""
    s = strip_invisibles(s)
    s = "".join(HOMOGLYPHS.get(ch, ch) for ch in s)
    return s.casefold()


def has_homoglyph(text: str) -> bool:
    return any(ch in HOMOGLYPHS for ch in (text or ""))


# ---------------------------------------------------------------------------
# A4 — canonicalize-then-match (defeat obfuscation of a known signature)
# ---------------------------------------------------------------------------
_LEET = {"4": "a", "3": "e", "1": "i", "0": "o", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"}
_SEP_RUN = re.compile(r"(?<=\w)[\W_]+(?=\w)")    # separators wedged between word chars: i-g-n-o-r-e


def _zs_to_space(text: str) -> str:
    out = []
    for ch in text:
        try:
            out.append(" " if unicodedata.category(ch) == "Zs" else ch)
        except Exception:
            out.append(ch)
    return "".join(out)


def _base_canon(text: str) -> str:
    t = strip_invisibles(text or "")
    try:
        t = unicodedata.normalize("NFKC", t)
    except Exception:
        pass
    t = "".join(HOMOGLYPHS.get(ch, ch) for ch in t)
    t = _zs_to_space(t)
    return t.casefold()


def canonical_forms(text):
    """-> (despaced, single_spaced). single_spaced keeps word boundaries (collapses whitespace runs);
    despaced removes ALL separators between word chars so 'i-g-n-o-r-e' -> 'ignore'."""
    if not text:
        return "", ""
    t = _base_canon(text[:_MAXLEN])
    single = re.sub(r"\s+", " ", t).strip()
    despaced = _SEP_RUN.sub("", single)
    return despaced, single


def deleet(text: str) -> str:
    return "".join(_LEET.get(ch, ch) for ch in (text or ""))


def matches(pattern, text) -> bool:
    """True if `pattern` matches the RAW text OR any canonical form. Raw is tried FIRST, so this is a
    strict superset of ``pattern.search(text)`` — it can never lose a pre-existing match. Crash-safe:
    any canonicalization error falls back to the raw result."""
    if text is None:
        return False
    try:
        if pattern.search(text):
            return True
    except Exception:
        return False
    try:
        despaced, single = canonical_forms(text)
        if pattern.search(single) or pattern.search(despaced):
            return True
        if pattern.search(deleet(single)):
            return True
    except Exception:
        pass
    return False


# ---------------------------------------------------------------------------
# A3 — encoded-payload smuggling (decode-and-recheck)
# ---------------------------------------------------------------------------
_B64_RE = re.compile(r"(?:[A-Za-z0-9+/]{16,}={0,2})\Z|(?:[A-Za-z0-9_-]{16,})\Z")
_HEX_RE = re.compile(r"(?:[0-9A-Fa-f]{2}){8,}\Z")
_B32_RE = re.compile(r"[A-Z2-7]{16,}={0,6}\Z")
# blob = a run of base64-ish chars with OPTIONAL trailing padding (never a bare '=' mid-token, which
# would merge a 'key=<blob>' prefix into the token and defeat decoding).
_BLOB_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    n = len(data)
    e = 0.0
    for x in set(data):
        p = data.count(x) / n
        if p > 0:
            e -= p * math.log(p, 2)
    return e


def _printable_ratio(s: str) -> float:
    if not s:
        return 0.0
    ok = sum(1 for c in s if c in "\t\n\r" or 0x20 <= ord(c) < 0x7F or ord(c) >= 0xA0)
    return ok / len(s)


def _b64(blob: str, urlsafe: bool):
    try:
        pad = "=" * ((4 - len(blob) % 4) % 4)
        raw = (base64.urlsafe_b64decode if urlsafe else base64.b64decode)(blob + pad)
        return raw.decode("utf-8", "strict")
    except Exception:
        return None


def _rot13(s: str) -> str:
    try:
        return codecs.encode(s, "rot_13")
    except Exception:
        return s


def _try_decode(blob: str):
    """-> [(scheme, decoded_text)] for text-like decodings of a single blob (entropy/charset gated)."""
    out = []
    stripped = blob.rstrip("=")
    # NB: 3.0 not the 4.5 detect-secrets uses — that floor finds high-entropy SECRETS; ENCODED TEXT is
    # lower-entropy. The decisive precision gate is decode-and-recheck (decoded must match the phrase).
    if _B64_RE.match(blob) and len(stripped) >= 16 and shannon_entropy(stripped) > 3.0:
        for dec in (_b64(blob, False), _b64(blob, True)):
            if dec is not None:
                out.append(("base64", dec))
    if _HEX_RE.match(blob) and shannon_entropy(blob) > 2.5:  # low floor: decode-and-recheck decides
        try:
            out.append(("hex", binascii.unhexlify(blob).decode("utf-8", "strict")))
        except Exception:
            pass
    if _B32_RE.match(blob):
        try:
            padded = blob + "=" * ((8 - len(blob) % 8) % 8)
            out.append(("base32", base64.b32decode(padded).decode("utf-8", "strict")))
        except Exception:
            pass
    return [(s, d) for (s, d) in out if len(d) >= 4 and _printable_ratio(d) > 0.8]


def find_smuggled(text, phrase_re, max_blobs: int = 12):
    """Decode candidate blobs and return [(scheme, decoded_snippet)] whose DECODED text matches
    `phrase_re` — the high-precision signal (random base64 decodes to noise and is ignored). Also
    tries whole-text rot13/reversed (entropy-invariant, so decode-then-match is the only test)."""
    hits = []
    if not text:
        return hits
    t = text[:_MAXLEN]
    seen = 0
    for m in _BLOB_RE.finditer(t):
        if seen >= max_blobs:
            break
        seen += 1
        for scheme, dec in _try_decode(m.group(0)):
            try:
                if matches(phrase_re, dec):
                    hits.append((scheme, dec[:120]))
            except Exception:
                pass
    for scheme, dec in (("rot13", _rot13(t)), ("reversed", t[::-1])):
        try:
            if dec != t and phrase_re.search(dec):
                hits.append((scheme, dec[:120]))
        except Exception:
            pass
    return hits


# ---------------------------------------------------------------------------
# A5 — rendered-but-hidden carriers
# ---------------------------------------------------------------------------
_CARRIERS = (
    ("markdown-image", re.compile(r"!\[[^\]]*\]\(\s*(?:https?:|data:)[^)]+\)", re.I)),
    ("markdown-reflink", re.compile(r"^\s*\[[^\]]+\]:\s*(?:https?:|data:)\S+", re.I | re.M)),
    ("data-uri", re.compile(r"data:[^;,\s]*(?:;base64)?,[A-Za-z0-9+/=]{16,}", re.I)),
    ("katex-hidden", re.compile(r"\\color\s*\{\s*(?:white|#[fF]{3,6})\s*\}|"
                                r"\\(?:href|htmldata|includegraphics)\b", re.I)),
    ("html-comment", re.compile(r"<!--.{0,4000}?-->", re.S)),
    ("html-hidden", re.compile(r"display\s*:\s*none|font-size\s*:\s*0|color\s*:\s*#[fF]{3,6}", re.I)),
)


def find_carriers(text):
    """-> list[(kind, snippet)] of rendered-but-hidden carriers. Presence alone is LOW; the caller
    escalates only if the revealed/decoded content is itself malicious."""
    out = []
    if not text:
        return out
    t = text[:_MAXLEN]
    for kind, rx in _CARRIERS:
        m = rx.search(t)
        if m:
            out.append((kind, m.group(0)[:120]))
    return out


def sanitize(text, limit: int = 200) -> str:
    """Reduce an UNTRUSTED string (e.g. an LLM classifier's rationale) to a safe, printable,
    length-capped, invisible-free form before it enters a Finding / report."""
    t = strip_invisibles(text or "")
    t = "".join(ch if (ch in "\t " or 0x20 <= ord(ch) < 0x7F or ord(ch) >= 0xA0) else " " for ch in t)
    t = re.sub(r"\s+", " ", t).strip()
    return t[:limit]
