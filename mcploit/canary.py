"""Canary/honeytoken helpers — deterministic, benign proof-of-impact markers."""
from __future__ import annotations

import uuid


def new_canary(kind: str = "GEN") -> str:
    return "MCPLOIT-CANARY-" + kind + "-" + uuid.uuid4().hex[:8]


def hit(canary: str, text) -> bool:
    return bool(canary and text and canary in str(text))
