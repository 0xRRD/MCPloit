"""New technique class: mcp.elicitation (elicitation abuse).

Verifies the module is registered + in the matrix/catalog, and that it classifies
elicitation abuse (url-mode out-of-band + sensitive-field credential phishing)
against the lab fixture.
"""

import mcploit.engine  # noqa: F401  (ensure all modules are registered)
from mcploit import catalog, discovery
from mcploit.base import Context, get_module
from mcploit.mcp_matrix import module_names
from mcploit.models import Target
from mcploit.scope import Scope


def test_elicitation_registered_in_matrix_and_catalog():
    assert get_module("mcp.elicitation") is not None
    assert "mcp.elicitation" in module_names()
    cat = catalog.build()
    assert "mcp.elicitation" in cat["modules"]
    assert cat["modules"]["mcp.elicitation"]["id"] == "MCP-T1404"


def test_elicitation_detects_abuse_on_fixture():
    tgt = Target(raw="stdio:python3 lab/elicit_mcp_server.py", authorized=True)
    sc = Scope(authorized=True, allow=["*"])
    eps = discovery.discover(tgt, sc, timeout=8)
    assert eps
    fs = get_module("mcp.elicitation").run(Context(target=tgt, endpoint=eps[0], scope=sc))
    titles = " ".join(f.title for f in fs)
    assert any(f.severity.value == "high" for f in fs), titles
    assert "URL-mode" in titles and "sensitive data" in titles, titles
