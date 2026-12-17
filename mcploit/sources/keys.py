"""API-key store for OSINT sources.

Keys are SECRETS. They live ONLY here and in the request headers/params the session
sends — never in audit.record(), Finding.evidence, DiscoveredTarget.raw_hit, or any
report. Loaded from ~/.mcploit/sources.json (shape {"shodan":["k1","k2"],
"censys":["token:org"]}) with per-provider env fallback MCPLOIT_<PROVIDER>_API_KEY, and
rotated per request to spread quota.
"""
from __future__ import annotations

import json
import os
import random
import stat
import sys

_KEYS_FILE = os.path.expanduser("~/.mcploit/sources.json")


def _warn_if_world_readable(path: str) -> None:
    try:
        mode = os.stat(path).st_mode
        if mode & (stat.S_IRGRP | stat.S_IROTH):
            sys.stderr.write("warning: %s is group/world-readable; restrict it (chmod 600)\n" % path)
    except Exception:
        pass


class KeyStore:
    def __init__(self, data: dict | None = None):
        self.data = data or {}

    @classmethod
    def load(cls, path: str | None = None) -> "KeyStore":
        p = os.path.expanduser(path) if path else _KEYS_FILE
        data: dict = {}
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
            _warn_if_world_readable(p)
        except Exception:
            data = {}
        return cls(data if isinstance(data, dict) else {})

    def keys_for(self, provider: str) -> list:
        vals = self.data.get(provider) or []
        if isinstance(vals, str):
            vals = [vals]
        env = os.environ.get("MCPLOIT_" + provider.upper() + "_API_KEY")
        if env:
            vals = list(vals) + [env]
        return [v for v in vals if v]

    def pick(self, provider: str):
        ks = self.keys_for(provider)
        return random.choice(ks) if ks else None   # noqa: S311 (not crypto — quota rotation)

    def has(self, provider: str) -> bool:
        return bool(self.keys_for(provider))

    def status(self) -> dict:
        """Presence-only map for `mcploit sources` — NEVER the key value."""
        provs = set(self.data.keys()) | {
            k[len("MCPLOIT_"):-len("_API_KEY")].lower()
            for k in os.environ if k.startswith("MCPLOIT_") and k.endswith("_API_KEY")
        }
        return {p: self.has(p) for p in provs}
