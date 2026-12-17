"""BYOE signature-pack loader. JSON natively; YAML if PyYAML is installed.

Loads builtin packs (packs/signatures), then ~/.mcploit/signatures and
./.mcploit/signatures, then any packs added via add_pack() (e.g. --signatures).
Later-loaded rules can override builtin by sharing an id.
"""
from __future__ import annotations

import glob
import json
import os
import sys

_PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # .../mcploit
_REPO_DIR = os.path.dirname(_PKG_DIR)                                   # repo root
_BUILTIN = os.path.join(_REPO_DIR, "packs", "signatures")
_USER = os.path.expanduser("~/.mcploit/signatures")
_PROJECT = os.path.join(os.getcwd(), ".mcploit", "signatures")

_RULES: list = []
_LOADED = False


def builtin_available() -> bool:
    """False in a non-editable install, which does not carry the packs/ directory."""
    return os.path.isdir(_BUILTIN)


def _load_file(path):
    try:
        if path.endswith((".yaml", ".yml")):
            try:
                import yaml  # optional
            except ImportError:
                print("warning: skipped " + path + " (YAML packs need PyYAML: pip install pyyaml)", file=sys.stderr)
                return []
            with open(path, encoding="utf-8") as f:
                data = yaml.safe_load(f)
        else:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
    except Exception:
        return []
    if not isinstance(data, dict):
        return []
    info = data.get("info", {})
    rules = []
    for r in data.get("rules", []):
        r = dict(r)
        r.setdefault("taxonomy", info.get("taxonomy", {}))
        r.setdefault("severity", info.get("severity", "medium"))
        r["_pack"] = data.get("id", os.path.basename(path))
        rules.append(r)
    return rules


def _load_dir(d):
    out = []
    for ext in ("*.json", "*.yaml", "*.yml"):
        for path in sorted(glob.glob(os.path.join(d, ext))):
            out += _load_file(path)
    return out


def load(force=False):
    global _RULES, _LOADED
    if _LOADED and not force:
        return _RULES
    rules = []
    for d in (_BUILTIN, _USER, _PROJECT):
        if os.path.isdir(d):
            rules += _load_dir(d)
    _RULES = rules
    _LOADED = True
    return _RULES


def add_pack(path):
    load()
    _RULES.extend(_load_file(path))
    return _RULES


def active_rules(category=None):
    load()
    if category is None:
        return list(_RULES)
    return [r for r in _RULES if r.get("category") == category]
