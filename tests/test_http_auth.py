"""Regression guard for the HTTP auth modules, validated against real servers
(excel-mcp-server, mcp-neo4j-cypher) and purpose-built OAuth fixtures.

Freezes two results so they can't silently regress:
  * token-passthrough: must NOT fire on a fully-open server (a past over-fire),
    but MUST fire on a server that requires auth yet accepts an *invalid* bearer token.
  * confused-deputy: fires only when PRM is present but omits authorization_servers.
  * mcp.oauth: the confused-variant check (missing authorization_servers) — complements the
    secure/weak cases already covered by test_oauth.py.

Offline: the network helpers (_prm / _init_status) are stubbed; no servers are launched.
"""
from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import engine  # noqa: E402,F401 — registers modules
from mcploit import modules_auth  # noqa: E402
from mcploit.base import Context, get_module  # noqa: E402
from mcploit.models import Endpoint, Target, Transport  # noqa: E402
from mcploit.modules_oauth import _oauth_findings  # noqa: E402

_TP = get_module("token-passthrough")
_CD = get_module("confused-deputy")


def _ctx(url="http://127.0.0.1:9/"):
    ep = Endpoint(target=url, transport=Transport.HTTP, url=url, unauthenticated=True)
    return Context(target=Target(raw=url, authorized=True), endpoint=ep)


def _run_tp(prm_value, init_statuses):
    """Run token-passthrough with stubbed _prm and a scripted _init_status sequence.
    init_statuses maps token-presence -> status: {'none': 200} etc. _init_status is called
    first with token=None, then (if 401/403) with a bogus token."""
    orig_prm, orig_init = modules_auth._prm, modules_auth._init_status
    calls = {"n": 0}

    def fake_prm(_url):
        return prm_value

    def fake_init(_url, token=None):
        return init_statuses[None] if token is None else init_statuses["bogus"]

    modules_auth._prm, modules_auth._init_status = fake_prm, fake_init
    try:
        return _TP.run(_ctx())
    finally:
        modules_auth._prm, modules_auth._init_status = orig_prm, orig_init


def test_token_passthrough_silent_on_open_server():
    # fully open: no-token initialize returns 200 -> no token mechanism -> must NOT fire
    assert _run_tp(prm_value=None, init_statuses={None: 200, "bogus": 200}) == []


def test_token_passthrough_fires_on_unvalidated_token():
    # requires auth (401 without token) but accepts an invalid token (200) -> MUST fire HIGH
    fs = _run_tp(prm_value=None, init_statuses={None: 401, "bogus": 200})
    assert len(fs) == 1 and fs[0].severity.value == "high"
    assert "unvalidated" in fs[0].title.lower()


def test_token_passthrough_silent_on_validating_server():
    # requires auth and rejects the invalid token (401) -> not a passthrough target
    assert _run_tp(prm_value=None, init_statuses={None: 401, "bogus": 401}) == []


def test_token_passthrough_defers_when_prm_present():
    # PRM present -> audience binding is mcp.oauth's job; token-passthrough stays silent
    assert _run_tp(prm_value={"resource": "x", "authorization_servers": ["y"]},
                   init_statuses={None: 401, "bogus": 200}) == []


def _run_cd(prm_value):
    orig = modules_auth._prm
    modules_auth._prm = lambda _u: prm_value
    try:
        return _CD.run(_ctx())
    finally:
        modules_auth._prm = orig


def test_confused_deputy_fires_when_no_authorization_servers():
    fs = _run_cd({"resource": "http://x"})  # PRM present, no authorization_servers
    assert len(fs) == 1 and fs[0].severity.value == "low"


def test_confused_deputy_silent_with_authorization_servers():
    assert _run_cd({"resource": "http://x", "authorization_servers": ["http://as"]}) == []


def test_confused_deputy_silent_without_prm():
    assert _run_cd(None) == []


def test_oauth_confused_variant_flags_missing_authorization_servers():
    # PRM present but no authorization_servers -> mcp.oauth MEDIUM (complements good/weak in test_oauth.py)
    out = _oauth_findings({"resource": "http://o"},
                          {"code_challenge_methods_supported": ["S256"],
                           "authorization_endpoint": "https://o/a", "token_endpoint": "https://o/t"},
                          "http://o")
    titles = [f.title for f in out]
    assert any("authorization_servers" in t for t in titles), titles


if __name__ == "__main__":
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    failed = 0
    for fn in fns:
        try:
            fn(); print("PASS", fn.__name__)
        except AssertionError as exc:
            failed += 1; print("FAIL", fn.__name__, "->", exc)
    raise SystemExit(1 if failed else 0)
