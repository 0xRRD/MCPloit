"""Supply-chain modules: secrets + typosquats in MCP client configs.
Active only when --mcp-config <path> is supplied (ctx.options['mcp_config'])."""
from __future__ import annotations

import os
import uuid

from . import config_scan
from .base import Module, register
from .models import Finding, Severity

_ALLOW_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           "packs", "allowlists", "known-packages.txt")


def _fid():
    return uuid.uuid4().hex[:8]


def _allow():
    out = []
    try:
        with open(_ALLOW_PATH, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    out.append(line)
    except Exception:
        pass
    return out


def _cfg(ctx):
    path = (ctx.options or {}).get("mcp_config")
    if not path or not os.path.exists(path):
        return None, None
    try:
        return config_scan.load(path), path
    except Exception:
        return None, None


@register
class PkgSecrets(Module):
    name = "pkg.secrets"
    severity = "high"
    safe = True
    description = "Detect plaintext secrets in MCP client configs (mcp.json/claude_desktop_config.json)."
    taxonomy = {"ms": "Token theft", "owasp_asi": "ASI03"}
    detection = "Flag literal credentials in MCP config env/args (not ${ENV} placeholders)."

    def run(self, ctx):
        cfg, path = _cfg(ctx)
        if cfg is None:
            return []
        out = []
        for name, val in config_scan.find_secrets(cfg):
            out.append(Finding(id=_fid(), module=self.name,
                               title="Plaintext secret in MCP config server '" + name + "'",
                               severity=Severity.HIGH,
                               description="A literal credential is stored in the MCP client config.",
                               evidence=val[:60], taxonomy=self.taxonomy,
                               remediation="Use ${ENV} placeholders or a secret manager; rotate the exposed secret.",
                               detection=self.detection, target=path))
        return out


@register
class PkgTyposquat(Module):
    name = "pkg.typosquat"
    severity = "high"
    safe = True
    description = "Detect typosquatted MCP server packages in client configs."
    taxonomy = {"ms": "Agentic supply-chain compromise", "owasp_asi": "ASI04"}
    detection = "Edit-distance match of config package names against a known-good allowlist."

    def run(self, ctx):
        cfg, path = _cfg(ctx)
        if cfg is None:
            return []
        out = []
        for name, pkg, good, d in config_scan.find_typosquats(cfg, _allow()):
            out.append(Finding(id=_fid(), module=self.name,
                               title="Possible typosquatted MCP package '" + str(pkg) + "'",
                               severity=Severity.HIGH,
                               description="Server '" + name + "' references a package within edit-distance "
                                           + str(d) + " of known-good '" + good + "'.",
                               evidence=str(pkg) + " ~ " + good, taxonomy=self.taxonomy,
                               remediation="Verify the package name/publisher; pin to the known-good package.",
                               detection=self.detection, target=path))
        return out
