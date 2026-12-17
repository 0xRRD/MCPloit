"""BYOE signature-pack loader. JSON natively; YAML if PyYAML is installed.

Loads builtin packs (mcploit/packs/signatures), then ~/.mcploit/signatures and
./.mcploit/signatures, then any packs added via add_pack() (e.g. --signatures).
Rules from every pack run side by side; a pack cannot switch a built-in rule off.
"""
from __future__ import annotations

import glob
import json
import os
import re
import sys

from .. import paths

_BUILTIN = paths.packs("signatures")
_LOCAL = paths.local("signatures")

_RULES: list = []
_LOADED = False

_TYPES = ("regex", "word", "unicode", "nfkc", "structural")
_SEVERITIES = ("info", "low", "medium", "high", "critical")
_TARGETS = ("tool.name", "tool.description", "instructions", "prompt", "resource")


class PackError(ValueError):
    """A pack that cannot be used, with the reason."""


def read_pack(path):
    """Parse a signature or payload pack. Raises PackError when the file is unusable."""
    try:
        with open(path, encoding="utf-8-sig") as f:
            if path.endswith((".yaml", ".yml")):
                try:
                    import yaml  # optional
                except ImportError:
                    raise PackError("YAML packs need PyYAML: pip install pyyaml") from None
                data = yaml.safe_load(f)
            else:
                data = json.load(f)
    except PackError:
        raise
    except Exception as exc:            # missing, unreadable, or not JSON/YAML
        raise PackError(str(exc)) from exc
    if not isinstance(data, dict):
        raise PackError("a pack must be an object with an 'id' and a list of 'rules' or 'payloads'")
    for key in ("rules", "payloads"):
        items = data.get(key, [])
        if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
            raise PackError(f"'{key}' must be a list of objects")
    return data


def _info(data):
    return data.get("info") if isinstance(data.get("info"), dict) else {}


def _not_text(item, keys):
    return [f"needs text for '{k}' (put it in quotes)" for k in keys if item.get(k) is not None and not isinstance(item[k], str)]


def rule_problems(r, info):
    """Everything that would stop this rule from working."""
    kind, targets, taxonomy = r.get("type", "regex"), r.get("targets"), r.get("taxonomy") or info.get("taxonomy") or {}
    severity = r.get("severity", info.get("severity", "medium"))
    out = [f"is missing {k}" for k in ("id", "category") if not r.get(k)]
    out += _not_text(r, ("id", "category", "title", "remediation", "detection"))
    if not isinstance(r.get("flags", "i"), str):
        out.append("needs text for 'flags'")
    if not isinstance(taxonomy, dict):
        out.append("needs an object for 'taxonomy'")
    if kind not in _TYPES:
        out.append(f"has an unknown type '{kind}' (use {', '.join(_TYPES)})")
    if severity not in _SEVERITIES:
        out.append(f"has an unknown severity '{severity}' (use {', '.join(_SEVERITIES)})")
    if not isinstance(targets, list) or not targets:
        out.append("has no targets")
    else:
        out += [f"has an unknown target '{t}' (use {', '.join(_TARGETS)})" for t in targets if t not in _TARGETS]
        if r.get("category") != "indirect" and all(t in ("prompt", "resource") for t in targets):
            out.append("can never match: the targets prompt and resource need category 'indirect'")
    if kind in ("regex", "word"):
        patterns = r.get("patterns")
        if not isinstance(patterns, list) or not patterns or not all(isinstance(p, str) for p in patterns):
            out.append("needs a list of patterns")
        elif kind == "regex":
            for p in patterns:
                try:
                    re.compile(p)
                except (re.error, OverflowError, RecursionError) as exc:
                    out.append(f"has an invalid pattern '{p}': {exc}")
    return out


def payload_problems(p, info):
    out = [] if p.get("id") else ["is missing id"]
    if not isinstance(p.get("template"), str) or "{canary}" not in p["template"]:
        out.append("needs a template containing {canary}")
    if not isinstance(p.get("taxonomy") or info.get("taxonomy") or {}, dict):
        out.append("needs an object for 'taxonomy'")
    return out + _not_text(p, ("remediation",))


def problems(data):
    """Everything in a parsed pack that would stop one of its rules or payloads from working."""
    out = [] if data.get("id") else ["missing id"]
    if not data.get("rules") and not data.get("payloads"):
        out.append("no rules or payloads")
    for key, check in (("rules", rule_problems), ("payloads", payload_problems)):
        for n, item in enumerate(data.get(key, []), 1):
            where = key[:-1] + (f" '{item['id']}'" if item.get("id") else f" {n}")
            out += [f"{where} {why}" for why in check(item, _info(data))]
    return out


def _rules(data, path):
    """The rules that can work. problems() names the others, and they are left out: a rule that fails
    during a scan would take the module's other findings down with it."""
    info, rules = _info(data), []
    for r in data.get("rules", []):
        if rule_problems(r, info):
            continue
        r = dict(r)
        r["taxonomy"] = r.get("taxonomy") or info.get("taxonomy") or {}
        r.setdefault("severity", info.get("severity", "medium"))
        r["_pack"] = data.get("id", os.path.basename(path))
        rules.append(r)
    return rules


def read_dir(d, convert):
    """Read every pack in a folder. A broken pack, rule or payload is reported and skipped; the rest load."""
    out = []
    for ext in ("*.json", "*.yaml", "*.yml"):
        for path in sorted(glob.glob(os.path.join(d, ext))):
            try:
                data = read_pack(path)
            except PackError as exc:
                print(f"warning: skipped pack {path}: {exc}", file=sys.stderr)
                continue
            for problem in problems(data):
                print(f"warning: pack {path}: {problem}" + (" (skipped)" if problem.startswith(("rule ", "payload ")) else ""),
                      file=sys.stderr)
            out += convert(data, path)
    return out


def read_named(path, key):
    """Read a pack the operator named on the command line; anything wrong with it is an error."""
    data = read_pack(path)
    bad = problems(data) or ([] if data.get(key) else [f"it has no {key}"])
    if bad:
        raise PackError("; ".join(bad))
    return data


def load(force=False):
    global _RULES, _LOADED
    if _LOADED and not force:
        return _RULES
    rules = []
    for d in (_BUILTIN, *_LOCAL):
        rules += read_dir(d, _rules)
    _RULES = rules
    _LOADED = True
    return _RULES


def add_pack(path):
    load()
    _RULES.extend(_rules(read_named(path, "rules"), path))
    return _RULES


def active_rules(category=None):
    load()
    if category is None:
        return list(_RULES)
    return [r for r in _RULES if r.get("category") == category]
