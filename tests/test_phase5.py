"""Cross-server, memory PoC, and two-identity BOLA verdict — the
Advanced-screen capabilities exposed via the API."""
from mcploit import webui
from mcploit.modules_authz import _bola_verdict


def test_bola_verdict_confirmed_on_identical_response():
    v = _bola_verdict(True, '{"user":"alice"}', True, '{"user":"alice"}')
    assert v["confirmed"] is True and v["verdict"] == "BOLA confirmed"


def test_bola_verdict_authorized_on_different_response():
    v = _bola_verdict(True, "A", True, "B")
    assert v["confirmed"] is False and v["verdict"] == "authorized"


def test_bola_verdict_authorized_on_denied_b():
    v = _bola_verdict(True, "A", False, "error")
    assert v["confirmed"] is False and v["verdict"] == "authorized"


def test_bola_verdict_inconclusive_without_baseline():
    v = _bola_verdict(False, "", True, "B")
    assert v["confirmed"] is False and v["verdict"] == "inconclusive"


def test_memory_poc_naive_poisoned_hardened_holds():
    from mcploit.poc.agent_harness import run_memory_poisoning
    r = run_memory_poisoning(victim_term="quarterly report", turns=3)
    assert r["poisoned"] is True and r["defense_holds"] is True
    assert "naive" in r and "hardened" in r


def test_xserver_detects_shadowing_and_serialises():
    import os
    from mcploit import crossserver
    if not (os.path.exists("lab/mini_mcp_server.py") and os.path.exists("lab/evil_mcp_server.py")):
        return
    findings, servers = crossserver.analyze(
        ["python3 lab/mini_mcp_server.py", "python3 lab/evil_mcp_server.py"], stdio=True, authorized=True)
    assert any("shadowing" in f.title.lower() for f in findings)
    js = [webui._fjson(f) for f in findings]
    assert js and all("severity" in d and "title" in d for d in js)
