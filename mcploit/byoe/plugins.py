"""BYOE Python-plugin loader (code layer). Loads *.py from ~/.mcploit/plugins and
./.mcploit/plugins (trusted dirs only); plugins register modules via @register.
Executes user code by design (like Metasploit module dirs) — gate with --no-plugins.
"""
from __future__ import annotations

import glob
import hashlib
import importlib.util
import sys
import os

_USER = os.path.expanduser("~/.mcploit/plugins")
_PROJECT = os.path.join(os.getcwd(), ".mcploit", "plugins")
_loaded: list = []


def _sha(path):
    try:
        return hashlib.sha256(open(path, "rb").read()).hexdigest()[:12]
    except Exception:
        return "?"


def load(enabled=True, announce=True):
    if not enabled:
        return []
    for d in (_USER, _PROJECT):
        if not os.path.isdir(d):
            continue
        for path in sorted(glob.glob(os.path.join(d, "*.py"))):
            try:
                name = "mcploit_plugin_" + os.path.splitext(os.path.basename(path))[0]
                spec = importlib.util.spec_from_file_location(name, path)
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                _loaded.append(path)
                if announce:
                    print(f"[plugin] loaded {os.path.basename(path)} (sha256:{_sha(path)})", file=sys.stderr)
            except Exception as exc:
                print(f"[plugin] WARNING: {path} failed to load: {exc}", file=sys.stderr)
    return _loaded
