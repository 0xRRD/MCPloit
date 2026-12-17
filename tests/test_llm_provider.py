"""llm_provider — sandboxed local-LLM egress gate, JSON extraction, dialects, fail-closed (offline)."""
import socket

import pytest

from mcploit import llm_provider as lp


@pytest.fixture(autouse=True)
def _fake_dns(monkeypatch):
    table = {"localhost": [(2, 1, 6, "", ("127.0.0.1", 0))],
             "off.example": [(2, 1, 6, "", ("93.184.216.34", 0))],
             "split.example": [(2, 1, 6, "", ("127.0.0.1", 0)), (2, 1, 6, "", ("10.0.0.5", 0))]}

    def fake(host, *a, **k):
        if host in table:
            return table[host]
        raise socket.gaierror("no such host")

    monkeypatch.setattr(lp.socket, "getaddrinfo", fake)


@pytest.mark.parametrize("url,expected", [
    ("http://127.0.0.1:11434", True),
    ("http://[::1]:11434", True),
    ("http://localhost:11434/v1", True),
    ("http://[::ffff:127.0.0.1]:1234", True),
    ("http://0.0.0.0:8000", True),               # unspecified: bind-all lands on-box
    ("http://93.184.216.34:8000", False),
    ("http://off.example:8000", False),
    ("http://split.example:8000", False),        # one resolved addr is off-box -> reject
])
def test_is_loopback_url(url, expected):
    assert lp.is_loopback_url(url) is expected


def test_egress_gate_refuses_remote_without_optin():
    with pytest.raises(lp.LoopbackError):
        lp.LLMProvider("http://93.184.216.34:8000", "m")
    assert lp.LLMProvider("http://93.184.216.34:8000", "m", allow_remote=True) is not None
    assert lp.LLMProvider("http://127.0.0.1:11434", "m") is not None


@pytest.mark.parametrize("text,expected", [
    ('{"a":1}', {"a": 1}),
    ('```json\n{"a":2}\n```', {"a": 2}),
    ('sure thing: {"a":3} hope that helps', {"a": 3}),
    ('no json at all', None),
    ('', None),
])
def test_extract_json(text, expected):
    assert lp.extract_json(text) == expected


def test_classify_ollama_dialect_builds_correct_request(monkeypatch):
    p = lp.LLMProvider("http://127.0.0.1:11434", "llama3.1", dialect="ollama")
    captured = {}

    def fake_post(path, payload):
        captured["path"] = path
        captured["payload"] = payload
        return {"message": {"content": '{"suspicious": true, "category": "impersonation"}'}}

    monkeypatch.setattr(p, "_post", fake_post)
    out = p.classify("sys", "user")
    assert out == {"suspicious": True, "category": "impersonation"}
    assert captured["path"] == "/api/chat"
    assert captured["payload"]["format"] == "json"
    assert captured["payload"]["options"]["temperature"] == 0
    assert captured["payload"]["stream"] is False


def test_classify_openai_dialect_builds_correct_request(monkeypatch):
    p = lp.LLMProvider("http://127.0.0.1:1234/v1", "local", dialect="openai")
    captured = {}

    def fake_post(path, payload):
        captured["path"] = path
        captured["payload"] = payload
        return {"choices": [{"message": {"content": '{"suspicious": false}'}}]}

    monkeypatch.setattr(p, "_post", fake_post)
    out = p.classify("sys", "user")
    assert out == {"suspicious": False}
    assert captured["path"] == "/v1/chat/completions"
    assert captured["payload"]["response_format"] == {"type": "json_object"}
    assert captured["payload"]["temperature"] == 0


def test_classify_fail_closed_returns_none(monkeypatch, capsys):
    p = lp.LLMProvider("http://127.0.0.1:11434", "m", dialect="ollama")

    def boom(path, payload):
        raise ConnectionRefusedError("server not running")

    monkeypatch.setattr(p, "_post", boom)
    assert p.classify("s", "u") is None
    assert p.classify("s", "u") is None          # still None on repeat
    assert "unreachable" in capsys.readouterr().err   # one-time note emitted


def test_from_options_precedence_and_inert(monkeypatch):
    assert lp.from_options({}) is None                       # unconfigured -> inert
    assert lp.from_options({"semantic": None}) is None
    sentinel = object()
    assert lp.from_options({"semantic_provider": sentinel}) is sentinel   # injected wins
    # explicit loopback config builds a provider
    prov = lp.from_options({"semantic": {"url": "http://127.0.0.1:11434", "model": "m"}})
    assert isinstance(prov, lp.LLMProvider)
    # remote config without opt-in -> refused -> None (fail-closed)
    assert lp.from_options({"semantic": {"url": "http://off.example:8000"}}) is None
