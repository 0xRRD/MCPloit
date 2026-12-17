"""Scan profiles: named bundles of modules/settings (builtin + ~/.mcploit/profiles)."""
from __future__ import annotations

import glob
import json
import os

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DIRS = [os.path.join(_REPO, "packs", "profiles"),
         os.path.expanduser("~/.mcploit/profiles"),
         os.path.join(os.getcwd(), ".mcploit", "profiles")]


def load_profile(name):
    for d in _DIRS:
        if not os.path.isdir(d):
            continue
        for path in sorted(glob.glob(os.path.join(d, "*.json"))):
            try:
                with open(path, encoding="utf-8") as f:
                    data = json.load(f)
            except Exception:
                continue
            if data.get("id") == name or os.path.splitext(os.path.basename(path))[0] == name:
                return data
    return None
