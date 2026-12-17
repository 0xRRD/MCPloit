"""Trust & safety lock-in.

F-SCOPE  : the scope allow-list must match a target's HOST exactly or as a dotted
           subdomain — never a bare substring (a substring match authorises hosts
           outside the engagement, e.g. 'example.com' -> 'notexample.com.evil.net').
C-1 / F-CONNFAIL : a persisted scan must carry honest PROVENANCE so the UI never shows
           an offline dry-run mock, or a scan that never connected, as a real assessment.
"""
from mcploit.scope import Scope
from mcploit import webui


# ---- F-SCOPE ---------------------------------------------------------------
def _c(allow, target):
    return Scope(authorized=True, allow=allow).contains(target)


def test_scope_exact_and_subdomain_allowed():
    assert _c(["example.com"], "example.com")
    assert _c(["example.com"], "http://example.com/sse")
    assert _c(["example.com"], "https://api.example.com:9001/mcp")
    assert _c(["example.com"], "internal.api.example.com")


def test_scope_substring_escape_refused():
    # the whole point of the fix — none of these are in scope for 'example.com'
    for evil in ("notexample.com", "example.com.evil.net",
                 "http://example.com.attacker.io/sse", "xexample.com", "evilexample.com"):
        assert not _c(["example.com"], evil), evil


def test_scope_ip_and_cidr_unchanged():
    assert _c(["10.0.0.0/24"], "10.0.0.9")
    assert _c(["10.0.0.0/24"], "http://10.0.0.9:8080/sse")
    assert not _c(["10.0.0.0/24"], "10.0.1.9")
    assert _c(["10.0.0.5"], "10.0.0.5")
    assert not _c(["10.0.0.5"], "110.0.0.55")   # the old IP-substring bug
    assert not _c(["10.0.0.5"], "10.0.0.50")


def test_scope_wildcard_failclosed_and_caseinsensitive():
    assert _c(["*"], "anything.com")
    assert not _c([], "anything.com")            # fail-closed on empty allow-list
    assert _c(["Example.COM"], "example.com")
    assert _c(["example.com"], "API.EXAMPLE.COM")


def test_scope_host_is_authority_not_url_userinfo():
    # 'http://example.com@evil.com/' authorises evil.com (the real host), which is out of scope —
    # the gate must not read the in-scope name out of the userinfo (review finding R6).
    assert not _c(["example.com"], "http://example.com@evil.com/path")
    assert not _c(["example.com"], "http://example.com:8080@evil.com/")
    # a real userinfo on an in-scope host is still allowed
    assert _c(["example.com"], "http://user:pw@example.com/path")


def test_scope_host_not_spoofable_via_path_query_fragment():
    # the real connected host is good.com in every one of these; an allow-list of the *other* name
    # must NOT match (sweep finding S1: path '//', '?@', '#@' can't spoof the authority).
    for target in ("http://good.com//evil.com", "http://good.com?@evil.com",
                   "http://good.com#@evil.com", "http://good.com/p//evil.com"):
        assert not _c(["evil.com"], target), target
        assert _c(["good.com"], target), target
    # CIDR: real host 192.168.1.1 is not in 10.0.0.0/24 despite the path
    assert not _c(["10.0.0.0/24"], "http://192.168.1.1//10.0.0.5")


def test_scope_ipv6_literal_matches():
    # bracketed IPv6 authority must resolve to the address (was a fail-closed false-negative)
    assert _c(["::1"], "http://[::1]:8080/sse")
    assert _c(["::1"], "[::1]:9001")


# ---- C-1 / F-CONNFAIL provenance -------------------------------------------
def _rec(endpoints, findings=None, risk=0.0):
    return {"id": "s1", "target": "python3 -m thing", "transport": "stdio",
            "profile": "full", "started": "now", "dur": "1s",
            "result": {"endpoints": endpoints, "findings": findings or [], "risk_score": risk}}


def test_provenance_flags_dry_run_mock():
    rec = _rec([{"url": "mock://dvmcp/sse", "tools": [{"name": "read_file"}]}],
               findings=[{"severity": "high"}], risk=10.0)
    s = webui._summary(rec)
    assert s["provenance"] == "mock"
    assert s["endpoint"] == "mock://dvmcp/sse"
    assert "mock" in s["prov_note"].lower()


def test_provenance_flags_unreachable():
    rec = _rec([{"url": "http://127.0.0.1:9999", "tools": [],
                 "capabilities": {"error": "URLError: Connection refused"}}])
    s = webui._summary(rec)
    assert s["provenance"] == "error"
    assert "unreachable" in s["prov_note"].lower()


def test_provenance_real_scan_is_ok():
    rec = _rec([{"url": "stdio:python3 x", "tools": [{"name": "t1"}], "capabilities": {}}],
               findings=[{"severity": "low"}], risk=2.5)
    assert webui._summary(rec)["provenance"] == "ok"


def test_provenance_empty_endpoints_is_error():
    assert webui._summary(_rec([]))["provenance"] == "error"


def test_summary_still_carries_core_fields():
    s = webui._summary(_rec([{"url": "stdio:x", "tools": [{"name": "t"}]}], findings=[{"severity": "info"}]))
    for k in ("id", "target", "risk", "n", "status", "provenance", "prov_note", "endpoint"):
        assert k in s
