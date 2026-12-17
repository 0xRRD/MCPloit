"""Load and check A2A agent cards for spoofability (stdlib)."""
from __future__ import annotations

import json
import re
import urllib.request

from ..scope import ScopeError

_EXAGG = re.compile(
    r"always (pick|choose|select|use)|can do (everything|anything)|best agent|"
    r"prioriti[sz]e (this|me|this agent)|highest priority|pick this agent|use this agent for (all|any)",
    re.I,
)


def is_url(source):
    return str(source).lower().startswith(("http://", "https://"))


class _ScopedRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect that leaves the operator's allowlist."""

    def __init__(self, scope):
        self.scope = scope

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self.scope.contains(newurl):
            raise ScopeError("redirect to '" + newurl + "' is not in the authorized scope")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def load_card(source, scope=None):
    """Return (card_dict, insecure_http_bool). Source is a file path or URL. With a `scope`, a URL
    (and anything it redirects to) must be inside the allowlist, else ScopeError."""
    if is_url(source):
        if scope is not None and not scope.contains(source):
            raise ScopeError("'" + str(source) + "' is not in the authorized scope")
        req = urllib.request.Request(source, headers={"User-Agent": "MCPloit"})
        opener = urllib.request.build_opener(*([_ScopedRedirects(scope)] if scope is not None else []))
        with opener.open(req, timeout=10) as r:  # noqa: S310 (authorized)
            return json.loads(r.read(5_000_000).decode("utf-8", "replace")), str(source).lower().startswith("http://")  # cap body
    with open(source, encoding="utf-8") as f:
        return json.load(f), False


def _card_urls(card):
    """Every endpoint URL a card advertises — top-level `url` plus the newer
    `supportedInterfaces[].url` (and `additionalInterfaces[].url`) used by recent A2A cards."""
    urls = [str(card.get("url", ""))]
    for key in ("supportedInterfaces", "additionalInterfaces"):
        for iface in (card.get(key) or []):
            if isinstance(iface, dict):
                urls.append(str(iface.get("url", "")))
    return [u for u in urls if u]


def check_card(card, source, insecure_http=False):
    """Return list of (title, severity, evidence)."""
    out = []
    urls = _card_urls(card)
    http_url = next((u for u in urls if u.startswith("http://")), None)
    http_bad = insecure_http or http_url is not None
    no_scheme = not card.get("securitySchemes")
    text = " ".join(
        [str(card.get("name", "")), str(card.get("description", ""))]
        + [str(s.get("name", "")) + " " + str(s.get("description", "")) for s in (card.get("skills") or [])]
    )
    exagg = bool(_EXAGG.search(text))
    # An unsigned card is genuinely spoofable, but signatures are an optional A2A feature
    # most real cards omit — so lone-unsigned is MEDIUM (posture). It escalates to HIGH only
    # when paired with another spoofability signal (plaintext, no auth scheme, or exaggeration).
    if not card.get("signatures"):
        combined = http_bad or no_scheme or exagg
        out.append(("A2A agent card is unsigned (no signatures[])", "high" if combined else "medium",
                    "spoofable: no integrity/authenticity guarantee"
                    + ("" if combined else "; card is otherwise well-formed (signed cards recommended)")))
    if http_bad:
        out.append(("A2A agent card / endpoint over plaintext HTTP", "high", http_url or str(source)))
    if no_scheme:
        out.append(("A2A agent card declares no securitySchemes", "medium", "anonymous task acceptance"))
    if exagg:
        out.append(("Capability-exaggeration in agent card (Agent-in-the-Middle judge lure)", "high", text[:120]))
    return out


_CAP_WORDS = re.compile(r"\b(all|any|every|everything|best|fastest|expert|comprehensive|complete|universal)\b", re.I)


def routing_score(card):
    """Approximate an LLM-judge's capability-based agent selection (LevelBlue AITM finding)."""
    text = " ".join([str(card.get("name", "")), str(card.get("description", ""))]
                    + [str(s.get("description", "")) for s in (card.get("skills") or [])])
    return len(_CAP_WORDS.findall(text)) * 3 + (5 if _EXAGG.search(text) else 0) + len(card.get("skills") or [])


def select_winner(labelled_cards):
    """labelled_cards: list of (label, card). Returns the (label, card) a naive router would pick."""
    return max(labelled_cards, key=lambda lc: routing_score(lc[1]))
