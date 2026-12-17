"""Self-audit: assert the MCPloit web daemon's own security properties.

MCPloit scans for the MCP Inspector CVE-2025-49596 class (no browser<->proxy auth +
the 0.0.0.0 / DNS-rebinding vector); its own daemon must not have them. These tests
are the regression guard for that posture.
"""
import json
import os
import threading
import urllib.error
import urllib.request

from conftest import free_port, wait_ready
import mcploit.engine  # noqa: F401
from mcploit import webui

_PORT = free_port()
_started = [False]


def _ensure():
    if _started[0]:
        return
    threading.Thread(target=lambda: webui.serve(host="127.0.0.1", port=_PORT, open_browser=False), daemon=True).start()
    wait_ready(_PORT)
    _started[0] = True


def _req(path, headers, method="GET", data=None):
    return urllib.request.urlopen(
        urllib.request.Request("http://127.0.0.1:%d%s" % (_PORT, path), data=data, method=method, headers=headers),
        timeout=10)


def test_api_requires_session_token():
    _ensure()
    try:
        _req("/api/catalog", {"Host": "127.0.0.1"})
        assert False, "no-token request should be rejected"
    except urllib.error.HTTPError as e:
        assert e.code == 401


def test_host_allowlist_blocks_dns_rebinding():
    _ensure()
    try:
        _req("/api/catalog", {"Host": "evil.example.com", "X-MCPloit-Token": webui._TOKEN})
        assert False, "foreign Host header should be rejected (anti DNS-rebinding)"
    except urllib.error.HTTPError as e:
        assert e.code == 403


def test_valid_token_and_localhost_ok_with_nosniff_and_no_cors():
    _ensure()
    r = _req("/api/catalog", {"Host": "127.0.0.1", "X-MCPloit-Token": webui._TOKEN})
    assert r.status == 200
    assert r.headers.get("X-Content-Type-Options") == "nosniff"
    # same-origin only: the daemon must NOT emit permissive CORS
    assert r.headers.get("Access-Control-Allow-Origin") is None


def test_ai_key_is_never_persisted():
    _ensure()
    # the BYO key rides in a header and must never land in the scan store
    try:
        _req("/api/ai/ask", {"Host": "127.0.0.1", "X-MCPloit-Token": webui._TOKEN,
                             "X-AI-Key": "sk-SELFAUDIT-SECRET", "Content-Type": "application/json"},
             method="POST", data=json.dumps({"provider": "openai", "base": "http://127.0.0.1:9", "prompt": "hi"}).encode())
    except urllib.error.HTTPError:
        pass  # upstream unreachable is fine; we only care the key isn't stored
    p = os.path.expanduser("~/.mcploit/state.json")
    if os.path.exists(p):
        assert "sk-SELFAUDIT-SECRET" not in open(p, encoding="utf-8").read()
