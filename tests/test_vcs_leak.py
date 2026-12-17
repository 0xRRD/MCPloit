"""Tests for the vcs-leak discovery source (exposed .git/.svn/.hg — existence+type only).

Uses a fake session (no network); the fail-closed SSRF guards are monkeypatched off for the happy
path and exercised directly for the internal-host and no-scope cases.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from mcploit import base  # noqa: E402
from mcploit.base import SourceContext  # noqa: E402
from mcploit.sources import normalize, vcs_leak  # noqa: E402


class _FakeSession:
    def __init__(self, responses):
        self.responses = responses            # {url-suffix: (status, text)}

    def fetch_raw(self, url, headers=None, method="GET", data=None, follow_redirects=False):
        for suf, (st, txt) in self.responses.items():
            if url.endswith(suf):
                return {"status": st, "headers": {}, "text": txt}
        return {"status": 404, "headers": {}, "text": ""}


class _OpenScope:
    def contains(self, url):
        return True


def _ctx(session, query="example.com", scope=_OpenScope()):
    return SourceContext(query=query, session=session, scope=scope, options={})


def _allow(monkeypatch):
    monkeypatch.setattr(normalize, "is_internal_host", lambda h: False)
    monkeypatch.setattr(normalize, "resolves_to_internal", lambda h, timeout=None: False)


def test_vcs_leak_is_opt_in_and_active():
    src = vcs_leak.VcsLeakSource()
    assert src.default is False and src.passive is False        # OFF by default, active (scope-gated)
    assert "vcs-leak" in base._SOURCE_REGISTRY                  # registered


def test_vcs_leak_detects_exposed_git(monkeypatch):
    _allow(monkeypatch)
    sess = _FakeSession({".git/HEAD": (200, "ref: refs/heads/main\n")})
    out = vcs_leak.VcsLeakSource().collect(_ctx(sess))
    assert len(out) == 1
    leak = out[0].raw_hit["vcs_leak"]
    assert leak["type"] == "git" and leak["path"] == "/.git/HEAD"


def test_vcs_leak_detects_svn_sqlite(monkeypatch):
    _allow(monkeypatch)
    sess = _FakeSession({".svn/wc.db": (200, "SQLite format 3\x00...")})
    out = vcs_leak.VcsLeakSource().collect(_ctx(sess))
    assert len(out) == 1 and out[0].raw_hit["vcs_leak"]["type"] == "svn"
    assert "\x00" not in out[0].raw_hit["vcs_leak"]["evidence"]   # control bytes stripped


def test_vcs_leak_silent_when_not_exposed(monkeypatch):
    _allow(monkeypatch)
    sess = _FakeSession({})                    # 404 for everything
    assert vcs_leak.VcsLeakSource().collect(_ctx(sess)) == []


def test_vcs_leak_ignores_200_without_signature(monkeypatch):
    _allow(monkeypatch)
    # a catch-all 200 that serves an HTML page (SPA) at every path must NOT be flagged
    sess = _FakeSession({".git/HEAD": (200, "<!doctype html><html>not found</html>"),
                         ".git/config": (200, "<!doctype html>"),
                         ".svn/entries": (200, "<html>"), ".svn/wc.db": (200, "<html>"),
                         ".hg/requires": (200, "<html>"), ".bzr/branch-format": (200, "<html>")})
    assert vcs_leak.VcsLeakSource().collect(_ctx(sess)) == []


def test_vcs_leak_requires_scope(monkeypatch):
    _allow(monkeypatch)
    sess = _FakeSession({".git/HEAD": (200, "ref: refs/heads/main\n")})
    assert vcs_leak.VcsLeakSource().collect(_ctx(sess, scope=None)) == []   # fail closed


def test_vcs_leak_rejects_internal_host():
    # real SSRF guard (not monkeypatched): an internal/loopback host is refused before any fetch
    sess = _FakeSession({".git/HEAD": (200, "ref: refs/heads/main\n")})
    assert vcs_leak.VcsLeakSource().collect(_ctx(sess, query="127.0.0.1")) == []
