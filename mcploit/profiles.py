"""Scan profiles: named bundles of modules/settings (builtin + ~/.mcploit/profiles)."""
from __future__ import annotations

import glob
import json
import os

from . import paths

_DIRS = [paths.packs("profiles"), *paths.local("profiles")]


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
            if not isinstance(data, dict):
                continue
            if data.get("id") == name or os.path.splitext(os.path.basename(path))[0] == name:
                return data
    return None
