"""BYOE payload-pack loader (bring your own exploit). JSON natively; YAML if PyYAML.

A payload pack ships canary-bound test payloads:
  {"id":"...","canary":"MCPLOIT-CANARY-{uuid}",
   "payloads":[{"id":"...","class":"linejump","inject_into":"instructions",
                "template":"...{canary}...","success":{"scorer":"canary"}}]}
Payloads are identifiers, never weaponized instructions.
"""
from __future__ import annotations

import glob
import json
import os
import sys

_PKG_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_REPO_DIR = os.path.dirname(_PKG_DIR)
_BUILTIN = os.path.join(_REPO_DIR, "packs", "payloads")
_USER = os.path.expanduser("~/.mcploit/payloads")
_PROJECT = os.path.join(os.getcwd(), ".mcploit", "payloads")

_PAYLOADS: list = []
_LOADED = False


def _load_file(path):
    try:
        if path.endswith((".yaml", ".yml")):
            try:
                import yaml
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
    out = []
    for p in data.get("payloads", []):
        p = dict(p)
        p["_pack"] = data.get("id", os.path.basename(path))
        out.append(p)
    return out


def load(force=False):
    global _PAYLOADS, _LOADED
    if _LOADED and not force:
        return _PAYLOADS
    out = []
    for d in (_BUILTIN, _USER, _PROJECT):
        if os.path.isdir(d):
            for ext in ("*.json", "*.yaml", "*.yml"):
                for path in sorted(glob.glob(os.path.join(d, ext))):
                    out += _load_file(path)
    _PAYLOADS = out
    _LOADED = True
    return _PAYLOADS


def add_pack(path):
    load()
    _PAYLOADS.extend(_load_file(path))
    return _PAYLOADS


def active_payloads():
    load()
    return list(_PAYLOADS)
