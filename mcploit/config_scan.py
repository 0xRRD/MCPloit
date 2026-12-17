"""Scan MCP client configs (mcp.json / claude_desktop_config.json) for plaintext
secrets and typosquatted server packages. Read-only, stdlib."""
from __future__ import annotations

import json
import os
import re

_SECRET = re.compile(
    r"sk-live-[A-Za-z0-9]+|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]+|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_\-]{20,}|"
    r"postgres://[^\s\"']+|mysql://[^\s\"']+|mongodb(\+srv)?://[^\s\"']+"
)


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _servers(cfg):
    return cfg.get("mcpServers") or (cfg.get("mcp", {}) or {}).get("servers") or {}


def find_secrets(cfg):
    hits = []
    for name, s in _servers(cfg).items():
        blob = json.dumps(s)
        for m in _SECRET.finditer(blob):
            val = m.group(0)
            if "${" in val:
                continue
            hits.append((name, val))
    return hits


def _pkg_name(s):
    for a in (s.get("args", []) or []):
        if a.startswith("-") or a in ("run", "exec", "dlx", "x"):
            continue
        return a
    return s.get("command", "")


def _lev(a, b):
    m, n = len(a), len(b)
    if abs(m - n) > 3:
        return 99
    prev = list(range(n + 1))
    for i in range(1, m + 1):
        cur = [i] + [0] * n
        for j in range(1, n + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[n]


def find_typosquats(cfg, allow):
    hits = []
    allow_l = [g.lower() for g in allow]
    for name, s in _servers(cfg).items():
        pkg = _pkg_name(s)
        base = os.path.basename(str(pkg)).lower()
        if not base:
            continue
        for good in allow_l:
            d = _lev(base, good)
            if 1 <= d <= 2 and base != good:
                hits.append((name, pkg, good, d))
                break
    return hits
