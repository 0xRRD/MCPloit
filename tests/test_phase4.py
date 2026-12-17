"""BYO-key AI proxy (_ai_call provider abstraction).

Uses a local fake upstream so no real provider / network is needed. Verifies the
right endpoint + auth header per provider, correct text extraction, the no-key
local path, and that the key is never persisted to the scan store.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from conftest import free_port, wait_ready
from mcploit import webui

_SEEN = {}


class _Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        ln = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(ln) or b"{}")
        _SEEN["auth"] = self.headers.get("Authorization")
        _SEEN["xapikey"] = self.headers.get("x-api-key")
        _SEEN["apikey"] = self.headers.get("api-key")
        _SEEN["path"] = self.path
        prompt = ""
        for msg in body.get("messages", []):
            if msg.get("role") == "user":
                prompt = msg.get("content", "")
        if self.path.startswith("/api/chat"):
            out = {"message": {"content": "OLLAMA_OK"}}
        elif self.path.startswith("/v1/messages"):
            out = {"content": [{"type": "text", "text": "ANTHROPIC_OK"}]}
        else:
            out = {"choices": [{"message": {"content": "ECHO:" + prompt[:20]}}]}
        b = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


_PORT = free_port()
_BASE = "http://127.0.0.1:%d" % _PORT
_started = [False]


def _ensure():
    if _started[0]:
        return
    httpd = ThreadingHTTPServer(("127.0.0.1", _PORT), _Fake)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    wait_ready(_PORT)
    _started[0] = True


def test_openai_forwards_bearer_and_returns_text():
    _ensure()
    out = webui._ai_call("openai", _BASE, "gpt-x", "sk-secret", "sys", "hello world")
    assert out.startswith("ECHO:")
    assert _SEEN["auth"] == "Bearer sk-secret"
    assert _SEEN["path"].endswith("/v1/chat/completions")


def test_anthropic_uses_x_api_key():
    _ensure()
    out = webui._ai_call("anthropic", _BASE, "claude-x", "k-anthropic", "sys", "hi")
    assert out == "ANTHROPIC_OK"
    assert _SEEN["xapikey"] == "k-anthropic"
    assert _SEEN["path"].endswith("/v1/messages")


def test_ollama_needs_no_key():
    _ensure()
    out = webui._ai_call("ollama", _BASE, "llama3", "", "sys", "hi")
    assert out == "OLLAMA_OK"


def test_key_never_persisted_to_state():
    _ensure()
    webui._ai_call("openai", _BASE, "gpt-x", "sk-DO-NOT-LOG", "sys", "hi")
    import os
    p = os.path.expanduser("~/.mcploit/state.json")
    if os.path.exists(p):
        assert "sk-DO-NOT-LOG" not in open(p, encoding="utf-8").read()
