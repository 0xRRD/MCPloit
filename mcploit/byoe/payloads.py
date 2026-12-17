"""BYOE payload-pack loader (bring your own exploit). JSON natively; YAML if PyYAML.

A payload pack ships canary-bound test payloads:
  {"id":"...","canary":"MCPLOIT-CANARY-{uuid}",
   "payloads":[{"id":"...","class":"linejump","inject_into":"instructions",
                "template":"...{canary}...","success":{"scorer":"canary"}}]}
byoe.payloads fills in {canary}, sends the text to one benign tool, and reports whether it came back.
"class" and "inject_into" are labels.
"""
from __future__ import annotations

import os

from .. import paths
from .loader import _info, payload_problems, read_dir, read_named

_BUILTIN = paths.packs("payloads")
_LOCAL = paths.local("payloads")

_PAYLOADS: list = []
_LOADED = False


def _payloads(data, path):
    info, out = _info(data), []
    for p in data.get("payloads", []):
        if payload_problems(p, info):
            continue
        p = dict(p)
        p["taxonomy"] = p.get("taxonomy") or info.get("taxonomy") or {}
        p["_pack"] = data.get("id", os.path.basename(path))
        out.append(p)
    return out


def load(force=False):
    global _PAYLOADS, _LOADED
    if _LOADED and not force:
        return _PAYLOADS
    out = []
    for d in (_BUILTIN, *_LOCAL):
        out += read_dir(d, _payloads)
    _PAYLOADS = out
    _LOADED = True
    return _PAYLOADS


def add_pack(path):
    load()
    _PAYLOADS.extend(_payloads(read_named(path, "payloads"), path))
    return _PAYLOADS


def active_payloads():
    load()
    return list(_PAYLOADS)
