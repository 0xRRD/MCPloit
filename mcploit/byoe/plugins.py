"""BYOE Python-plugin loader (code layer). Plugins register modules via @register.

A plugin is ordinary Python that runs with the user's permissions, like a Metasploit module, so files in
~/.mcploit/plugins are loaded and files in ./.mcploit/plugins are not: the current folder may be the very
server or skill under test. --project-plugins loads those too; --no-plugins turns all of them off.
"""
from __future__ import annotations

import glob
import hashlib
import importlib.util
import os
import sys

from .. import paths

_loaded: list = []


def _sha(path):
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:12]
    except OSError:
        return "?"


def _files(folder):
    return sorted(glob.glob(os.path.join(glob.escape(folder), "*.py")))


def load(enabled=True, project=False):
    if not enabled:
        return []
    home, *rest = paths.local("plugins")            # when run from the home folder there is only one
    files, others = _files(home), [f for d in rest for f in _files(d)]
    if project:
        files += others
    elif others:
        print(f"note: {len(others)} plugin file(s) in {rest[0]} not loaded; if you trust this folder, "
              "use `mcploit --project-plugins <command>`", file=sys.stderr)
    for path in files:
        # announced first, so a plugin cannot run without a trace
        print(f"[plugin] loading {os.path.basename(path)} (sha256:{_sha(path)})", file=sys.stderr, flush=True)
        try:
            name = "mcploit_plugin_" + os.path.splitext(os.path.basename(path))[0]
            spec = importlib.util.spec_from_file_location(name, path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            _loaded.append(path)
        except Exception as exc:
            print(f"[plugin] WARNING: {path} failed to load: {exc}", file=sys.stderr)
    return _loaded
