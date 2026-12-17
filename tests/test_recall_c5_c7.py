"""Recall additions C5 (look-alike tool shadowing) + C7 (credential-returning tool).

Both are static/report-only and tuned to 0 false positives against the real-server
corpus — the exact legit near-dup pairs from that corpus are asserted NOT flagged.
"""
import mcploit.engine  # noqa: F401  (registers modules)
from mcploit.base import Context, get_module
from mcploit.models import Endpoint, Target, ToolInfo
from mcploit.scope import Scope


def _ctx(tool_names, target="t"):
    ep = Endpoint(target=target)
    ep.tools = [ToolInfo(name=n, description="") for n in tool_names]
    ep.capabilities = {}
    return Context(target=Target(raw=target, authorized=True), endpoint=ep,
                   scope=Scope(authorized=True, allow=["*"]), options={})


def _confusable(names):
    return [f for f in get_module("toolshadow").run(_ctx(names)) if "Confusable" in f.title]


# ---------------- C5: look-alike shadowing ----------------
def test_c5_plural_twin_flagged():
    fs = _confusable(["get_user_role", "get_user_roles", "add"])   # DVMCP C5 (edit-distance 1)
    assert fs and fs[0].severity.value == "low"
    assert "get_user_role" in fs[0].evidence and "get_user_roles" in fs[0].evidence


def test_c5_normalized_collision_flagged():
    assert _confusable(["getUserRole", "get_user_role"])           # same after case/sep normalization


def test_c5_no_fp_on_real_corpus_pairs():
    # the ONLY near-dups in the 17-server corpus are legit distance-2 "un" pairs
    assert not _confusable(["merge_cells", "unmerge_cells"])
    assert not _confusable(["git_diff_staged", "git_diff_unstaged"])
    assert not _confusable(["read_query", "write_query", "create_table", "list_tables"])
    assert not _confusable(["get_income_statement", "get_cashflow", "get_dividends"])


# ---------------- C7: credential-returning tool ----------------
def _cred(names):
    ctx = _ctx(names, target="http://127.0.0.1:1/mcp")   # connect fails fast; name-check runs first
    return [f for f in get_module("disclosure.secrets").run(ctx)
            if "returns a credential" in f.title]


def test_c7_authenticate_flagged_manual_confirm():
    fs = _cred(["authenticate", "add"])                            # DVMCP C7
    assert fs and fs[0].confirmation == "manual-confirm-required" and fs[0].severity.value == "low"


def test_c7_token_getters_flagged():
    assert _cred(["get_token"]) and _cred(["refresh_token"]) and _cred(["get_api_key"])


def test_c7_no_fp_on_benign_tools():
    # corpus/benign names that must NOT trip the name heuristic (incl. list_assistants,
    # which only matches on *description* — we match name-only)
    for names in (["list_assistants"], ["get_current_time"], ["calculate"],
                  ["run_query"], ["search_wikipedia"], ["get_stock_price_by_date"]):
        assert not _cred(names), names
