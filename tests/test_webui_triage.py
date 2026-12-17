"""Web-UI triage routes (analyst false-positive marking + manual-check outcomes).

Locks the new backend: POST /api/finding/fp mutates a stored finding's confirmation to
'false-positive' (recording reason/by/at + pre_confirmation for exact undo) and recomputes risk over
ACTIVE findings — so the triaged grade drops while the raw grade (include_suppressed) is unchanged;
'unfp' restores the exact prior confirmation. POST /api/finding/manual records an analyst outcome
(verify_independence='analyst-asserted'). Neither route contacts the target. State is isolated to a
temp file so the suite never touches ~/.mcploit.
"""
import json
import os
import tempfile
import threading
import urllib.error
import urllib.request

from conftest import free_port, wait_ready
import mcploit.engine  # noqa: F401
from mcploit import webui

_PORT = free_port()
_started = [False]
_TMP = tempfile.mkdtemp()
webui._STATE = os.path.join(_TMP, "state.json")               # scan-state file (not from state._DIR)
webui._STATE_CACHE = {"mtime": None, "data": None}


def _ensure():
    if _started[0]:
        return
    threading.Thread(target=lambda: webui.serve(host="127.0.0.1", port=_PORT, open_browser=False, scope=None),
                     daemon=True).start()
    wait_ready(_PORT)
    _started[0] = True


def _req(path, method, body=None):
    data = json.dumps(body).encode() if body is not None else None
    h = {"Host": "127.0.0.1", "X-MCPloit-Token": webui._TOKEN, "Content-Type": "application/json"}
    return urllib.request.urlopen(urllib.request.Request(
        "http://127.0.0.1:%d%s" % (_PORT, path), data=data, method=method, headers=h), timeout=40)


def _record_scan():
    webui._STATE = os.path.join(_TMP, "state.json")
    webui._STATE_CACHE = {"mtime": None, "data": None}
    res = {"target": "t", "endpoints": [], "findings": [
        {"id": "f1", "module": "m1", "title": "High finding", "severity": "high", "confirmation": "detected"},
        {"id": "f2", "module": "m2", "title": "Crit finding", "severity": "critical", "confirmation": "canary-confirmed"}]}
    return webui._record("t", True, None, "q", res, "1s")["id"]


def test_fp_mark_suppresses_recomputes_then_undo_restores():
    _ensure()
    sid = _record_scan()
    out = json.loads(_req("/api/finding/fp", "POST",
                          {"id": sid, "finding_index": 1, "action": "fp", "reason": "accepted risk"}).read())
    f = out["result"]["findings"][1]
    assert f["confirmation"] == "false-positive"
    assert f["triage_reason"] == "accepted risk"
    assert out["meta"]["risk"] < out["risk_raw"]          # triaged grade dropped; raw unchanged
    # undo restores the EXACT prior confirmation (canary-confirmed), via pre_confirmation
    out2 = json.loads(_req("/api/finding/fp", "POST",
                           {"id": sid, "finding_index": 1, "action": "unfp"}).read())
    assert out2["result"]["findings"][1]["confirmation"] == "canary-confirmed"


def test_fp_requires_a_reason():
    _ensure()
    sid = _record_scan()
    try:
        _req("/api/finding/fp", "POST", {"id": sid, "finding_index": 0, "action": "fp", "reason": ""})
        assert False, "expected 400"
    except urllib.error.HTTPError as e:
        assert e.code == 400


def test_manual_outcome_recorded_analyst_asserted():
    _ensure()
    sid = _record_scan()
    out = json.loads(_req("/api/finding/manual", "POST",
                          {"id": sid, "finding_index": 0, "outcome": "confirmed", "note": "saw it"}).read())
    f = out["result"]["findings"][0]
    assert f["confirmation"] == "verified-observed"
    assert f["verify_independence"] == "analyst-asserted"
    assert f["triage_reason"] == "saw it"
