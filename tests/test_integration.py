"""Drift-guard tests: the UI and the engine must stay one system.

These make UI<->engine divergence fail the build instead of shipping silently.
"""

import mcploit.engine  # noqa: F401  (ensure all modules are registered)
import json
import os
import re

from mcploit import __version__, catalog, paths
from mcploit.base import all_modules
from mcploit.mcp_matrix import MATRIX, module_names
from mcploit.taxonomy_map import TAXMAP

_UI = paths.UI_INDEX


def test_matrix_modules_are_all_registered():
    """Every technique in the matrix is backed by a real registered module."""
    registered = {m.name for m in all_modules()}
    assert module_names() <= registered, module_names() - registered


def test_ui_footer_shows_the_package_version():
    with open(_UI, encoding="utf-8") as fh:
        assert '<div class="foot">MCPloit %s ' % __version__ in fh.read()


def test_only_byoe_sits_outside_the_matrix():
    """The only registered modules NOT in the matrix are the BYOE loaders."""
    registered = {m.name for m in all_modules()}
    outside = registered - module_names()
    assert outside <= catalog.NON_TECHNIQUE_MODULES, outside


def test_every_matrix_module_has_taxonomy():
    """No technique may ship without a framework mapping."""
    missing = [m for m in module_names() if m not in TAXMAP]
    assert not missing, missing


def test_every_matrix_module_is_classified_by_the_graph():
    """EVERY registered module that can emit a finding must be classified by the attack graph
    (attackpath2.HANDLED_MODULES, as an attack step) or explicitly marked NON_CHAINING — otherwise
    its findings would silently vanish from the attack map. Checks the full registry so even
    infra/BYOE finding-emitters are accounted for; the operator sees every finding in the graph."""
    from mcploit.attackpath2 import HANDLED_MODULES, NON_CHAINING
    classified = HANDLED_MODULES | NON_CHAINING
    registered = {m.name for m in all_modules()}
    missing = [m for m in registered if m not in classified and m not in catalog.DOCUMENTED_POC]
    assert not missing, "modules unclassified by attackpath2 (findings drop from graph): " + str(missing)


def test_catalog_builds_and_is_json_serialisable():
    c = catalog.build()
    assert c["tactics"] and c["modules"] and c["profiles"]
    json.dumps(c)  # must round-trip for the API


def test_catalog_poc_set_matches_documented():
    c = catalog.build()
    poc = {k for k, v in c["modules"].items() if v["poc"]}
    assert poc == catalog.DOCUMENTED_POC, poc


def test_catalog_modules_carry_detail_and_labels():
    """Each technique exposes what/how/mitigation + resolved framework labels."""
    c = catalog.build()
    for name, m in c["modules"].items():
        assert m["what"], "missing 'what' for " + name
        assert m["mitigation"], "missing mitigation for " + name
        assert "owasp_asi" in m["taxonomy"] and "owasp_asi" in m["labels"]


def test_profiles_reference_only_real_modules():
    registered = {m.name for m in all_modules()}
    for p in catalog.build()["profiles"]:
        dangling = [x for x in p["modules"] if x not in registered]
        assert not dangling, (p["id"], dangling)


def test_passive_profile_is_non_empty_and_passive():
    passive = catalog.resolve_profile("passive")
    assert passive
    actives = {m.name for m in all_modules() if getattr(m, "requires_active", False)}
    assert not (set(passive) & actives)


# ---- the UI must not re-declare the taxonomy ----

def test_ui_does_not_hardcode_taxonomy():
    """The UI renders from /api/catalog; it must not carry its own copy."""
    html = open(_UI, encoding="utf-8").read()
    for forbidden in ("const TACTICS=[", "const MOD={", "const PROFILES={"):
        assert forbidden not in html, "UI re-declares taxonomy: " + forbidden


def test_ui_fallback_snapshot_matches_engine():
    """The embedded offline snapshot is engine-GENERATED; if the engine changes
    and the snapshot wasn't regenerated, this fails (keeps demo mode honest)."""
    html = open(_UI, encoding="utf-8").read()
    m = re.search(r"const CATALOG_FALLBACK=(\{.*?\});\s*\nlet CATALOG=", html, re.S)
    assert m, "CATALOG_FALLBACK snapshot not found in UI"
    snap = json.loads(m.group(1))
    engine_modules = set(catalog.build()["modules"].keys())
    assert set(snap["modules"].keys()) == engine_modules, \
        set(snap["modules"].keys()) ^ engine_modules
    assert snap["total_modules"] == len(all_modules())
    # generated with a user's ~/.mcploit present, it would publish that user's own profiles
    assert [p["id"] for p in snap["profiles"]] == ["quick", "passive", "full"]


def test_technique_ids_are_unique():
    """Two techniques sharing an MCP-Txxxx id makes every reference to it ambiguous."""
    ids = [k["id"] for t in catalog.build()["tactics"] for k in t["techniques"]]
    assert len(ids) == len(set(ids)), sorted({i for i in ids if ids.count(i) > 1})


def test_ui_fallback_technique_ids_match_engine():
    html = open(_UI, encoding="utf-8").read()
    snap = json.loads(re.search(r"const CATALOG_FALLBACK=(\{.*?\});\s*\nlet CATALOG=", html, re.S).group(1))
    engine = catalog.build()
    assert {n: m["id"] for n, m in snap["modules"].items()} == {n: m["id"] for n, m in engine["modules"].items()}


def test_published_docs_cover_every_module():
    """The matrix and framework docs are generated from the engine; fail when they fall behind."""
    docs = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "docs")
    matrix = open(os.path.join(docs, "MCP-ATTACK-MATRIX.md"), encoding="utf-8").read()
    mapping = open(os.path.join(docs, "FRAMEWORK-MAPPING.md"), encoding="utf-8").read()
    ids = re.findall(r"MCP-T\d+", json.dumps(MATRIX))
    assert ids and not [i for i in ids if "`%s`" % i not in matrix]
    assert not [n for n in TAXMAP if "| `%s` |" % n not in mapping]


def test_corpus_fixtures_are_in_the_repo():
    """The per-class exploit tests skip when their fixture is missing, so check for it loudly here."""
    tests = os.path.dirname(os.path.abspath(__file__))
    wanted = set()
    for name in os.listdir(tests):
        if name.startswith("test_") and name.endswith(".py"):
            wanted |= set(re.findall(r'"([a-z_]+_fixture\.py)"', open(os.path.join(tests, name), encoding="utf-8").read()))
    missing = [f for f in sorted(wanted) if not os.path.exists(os.path.join(tests, "corpus", f))]
    assert wanted and not missing, missing


def test_five_frameworks_everywhere():
    """The dashboard says five, so the chart and the finding view have to show five."""
    html = open(_UI, encoding="utf-8").read()
    chart = re.search(r"const F=\[(.*?)\]\];", html).group(1)
    assert chart.count("','") >= 5 and all("'%s'" % k in chart for k in ("asi", "llm", "atlas", "maestro", "ms"))
    for view in ("f.tax", "d.fw"):
        assert all(re.search(r"\$\{(?:esc\()?%s\.%s" % (re.escape(view), k), html) for k in ("asi", "llm", "atlas", "maestro", "ms")), view
