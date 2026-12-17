"""AI-assisted triage overlay (advisory; never changes detection).

Pure parsing robustness, triage_one with a fake model, and a live /api/triage
round-trip through the daemon against a fake provider (no real LLM needed).
"""
import json
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from conftest import free_port, wait_ready
import mcploit.engine  # noqa: F401  (register modules)
from mcploit import triage_ai, webui

_FAKE_PORT = free_port()
_WEB_PORT = free_port()


def test_parse_is_robust():
    assert triage_ai._parse("")["verdict"] == "uncertain"
    assert triage_ai._parse("no json at all")["verdict"] == "uncertain"
    assert triage_ai._parse('{"verdict":"nonsense"}')["verdict"] == "uncertain"
    ok = triage_ai._parse('prefix {"verdict":"likely_false_positive","confidence":"high","rationale":"x"} suffix')
    assert ok["verdict"] == "likely_false_positive" and ok["confidence"] == "high"


def test_triage_one_with_fake_model():
    r = triage_ai.triage_one({"module": "unauth.invoke", "title": "Exec reachable"},
                             lambda s, p: '{"verdict":"likely_true_positive","confidence":"high","rationale":"r"}')
    assert r["verdict"] == "likely_true_positive" and r["module"] == "unauth.invoke"


class _Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(ln)
        out = {"choices": [{"message": {"content": '{"verdict":"likely_false_positive","confidence":"low","rationale":"noise"}'}}]}
        b = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


_state = [False]


def _ensure():
    if _state[0]:
        return
    threading.Thread(target=lambda: ThreadingHTTPServer(("127.0.0.1", _FAKE_PORT), _Fake).serve_forever(), daemon=True).start()
    threading.Thread(target=lambda: webui.serve(host="127.0.0.1", port=_WEB_PORT, open_browser=False), daemon=True).start()
    wait_ready(_FAKE_PORT, _WEB_PORT)
    _state[0] = True


def _call(path, body, extra=None):
    h = {"X-MCPloit-Token": webui._TOKEN, "Content-Type": "application/json", "Host": "127.0.0.1"}
    if extra:
        h.update(extra)
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (_WEB_PORT, path), data=json.dumps(body).encode(), method="POST", headers=h)
    with urllib.request.urlopen(req, timeout=30) as x:
        return json.loads(x.read().decode())


def test_triage_endpoint_with_fake_provider():
    _ensure()
    scan = _call("/api/scans", {"target": "python3 lab/mini_mcp_server.py", "stdio": True, "profile": "quick"})
    res = _call("/api/triage", {"id": scan["id"], "provider": "openai", "base": "http://127.0.0.1:%d" % _FAKE_PORT, "model": "x"},
                {"X-AI-Key": "sk-test"})
    assert res.get("triage"), res
    assert all(r["verdict"] in ("likely_true_positive", "likely_false_positive", "uncertain") for r in res["triage"])
    assert sum(res["counts"].values()) == len(res["triage"])
