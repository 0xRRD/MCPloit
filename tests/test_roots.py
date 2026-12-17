"""New technique class: mcp.roots (roots-boundary abuse)."""

import mcploit.engine  # noqa: F401  (ensure all modules are registered)
from mcploit import catalog, discovery
from mcploit.base import Context, get_module
from mcploit.mcp_matrix import module_names
from mcploit.models import Target
from mcploit.scope import Scope


def test_roots_registered_in_matrix_and_catalog():
    assert get_module("mcp.roots") is not None
    assert "mcp.roots" in module_names()
    assert catalog.build()["modules"]["mcp.roots"]["id"] == "MCP-T1006"


def test_roots_detects_boundary_escape_candidate():
    tgt = Target(raw="stdio:python3 lab/roots_mcp_server.py", authorized=True)
    sc = Scope(authorized=True, allow=["*"])
    eps = discovery.discover(tgt, sc, timeout=8)
    assert eps
    fs = get_module("mcp.roots").run(Context(target=tgt, endpoint=eps[0], scope=sc))
    titles = " ".join(f.title for f in fs)
    assert "roots" in titles.lower() and any(f.severity.value in ("medium", "info") for f in fs), titles
