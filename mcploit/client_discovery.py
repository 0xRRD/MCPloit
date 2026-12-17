"""Local MCP client-config discovery.

Enumerate MCP servers already wired into the host's agent clients (Claude Desktop /
Claude Code / Cursor / Windsurf / VS Code / Gemini CLI / Codex ...) by reading their
config files. This surfaces the servers actually in use — including *shadow* servers
an operator didn't know were configured — so they can be handed to `mcploit run`.

Filesystem-only, read-only. JSON configs are parsed natively; TOML (Codex) is parsed
only if a TOML library is available.
"""
from __future__ import annotations

import json
import os

# client -> (list of candidate config paths, json key holding the server map)
# Paths use ~ and env vars. Where they differ, Linux, macOS and Windows locations are listed.
_CLIENTS = {
    "Claude Desktop": (
        ["~/.config/Claude/claude_desktop_config.json",
         "~/Library/Application Support/Claude/claude_desktop_config.json",
         "$APPDATA/Claude/claude_desktop_config.json"],
        "mcpServers"),
    "Claude Code": (
        ["~/.claude.json", "~/.config/claude/mcp.json", "~/.claude/mcp.json"],
        "mcpServers"),
    "Cursor": (
        ["~/.cursor/mcp.json", "~/Library/Application Support/Cursor/User/mcp.json"],
        "mcpServers"),
    "Windsurf": (
        ["~/.codeium/windsurf/mcp_config.json"],
        "mcpServers"),
    "VS Code": (
        ["~/.config/Code/User/mcp.json", "~/.config/Code/User/settings.json",
         "~/Library/Application Support/Code/User/mcp.json",
         "$APPDATA/Code/User/mcp.json", "$APPDATA/Code/User/settings.json"],
        "servers"),
    "Gemini CLI": (
        ["~/.gemini/settings.json"],
        "mcpServers"),
    "Codex": (
        ["~/.codex/config.toml"],
        "mcp_servers"),
}

# Also probe for project-local configs relative to a scan root: (relpath, json key).
_PROJECT_FILES = [(".mcp.json", "mcpServers"), (".cursor/mcp.json", "mcpServers"),
                  (".vscode/mcp.json", "servers")]


def _expand(p):
    return os.path.expanduser(os.path.expandvars(p))


def _load(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            data = f.read()
    except OSError:
        return None
    if path.endswith(".toml"):
        try:
            import tomllib  # py3.11+
            return tomllib.loads(data)
        except Exception:
            try:
                import toml  # optional
                return toml.loads(data)
            except Exception:
                return None
    try:
        return json.loads(data)
    except Exception:
        return None


def _servers_from(cfg, key):
    """Extract {name: entry} from a parsed config. Handles both the top-level key and
    VS Code's nested 'mcp.servers'."""
    if not isinstance(cfg, dict):
        return {}
    node = cfg.get(key)
    if node is None and isinstance(cfg.get("mcp"), dict):
        node = cfg["mcp"].get("servers")
    return node if isinstance(node, dict) else {}


def _summarize(entry):
    """Turn a server entry into (kind, launch-or-url)."""
    if not isinstance(entry, dict):
        return ("?", str(entry))
    if entry.get("url"):
        return ("http", entry["url"])
    cmd = entry.get("command")
    if cmd:
        args = entry.get("args") or []
        return ("stdio", " ".join([str(cmd)] + [str(a) for a in args]))
    if entry.get("type") == "sse" and entry.get("serverUrl"):
        return ("sse", entry["serverUrl"])
    return ("?", json.dumps(entry)[:120])


def discover_clients(extra_roots=None):
    """Return a list of dicts: {client, config, name, kind, launch}. One per configured
    MCP server found across all client configs (and optional project roots)."""
    out = []
    seen_cfg = set()

    def harvest(client, path, key):
        rp = _expand(path)
        if rp in seen_cfg or not os.path.isfile(rp):
            return
        seen_cfg.add(rp)
        cfg = _load(rp)
        for name, entry in _servers_from(cfg, key).items():
            kind, launch = _summarize(entry)
            out.append({"client": client, "config": rp, "name": name, "kind": kind, "launch": launch})

    for client, (paths, key) in _CLIENTS.items():
        for p in paths:
            harvest(client, p, key)
    for root in (extra_roots or []):
        for pf, key in _PROJECT_FILES:
            harvest("project:" + root, os.path.join(root, pf), key)
    return out
