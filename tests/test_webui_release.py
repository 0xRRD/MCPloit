"""Web UI behaviour that must hold for a release: an empty scan is refused and never saved as a clean
one, a saved scan remembers what was chosen, proven exploits stay on the attack map, reports show only
what the scan found, and a second server on a busy port fails loudly."""
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request

import pytest

from conftest import free_port, wait_ready
import mcploit.engine  # noqa: F401
from mcploit import attackpath2, paths, report, webui
from mcploit.models import Finding, ScanResult, Severity
from mcploit.scope import Scope

_PORT = free_port()
_started = [False]
_LAB = os.path.join(os.path.dirname(__file__), "..", "lab")
_PAGE = os.path.join(os.path.dirname(webui.__file__), "ui", "index.html")


def _lab(name):
    return '"%s" "%s"' % (sys.executable, os.path.abspath(os.path.join(_LAB, name)))


MINI, VULN = _lab("mini_mcp_server.py"), _lab("exploitable_mcp_server.py")


@pytest.fixture(autouse=True)
def _server():
    if not _started[0]:
        threading.Thread(target=lambda: webui.serve(host="127.0.0.1", port=_PORT, open_browser=False),
                         daemon=True).start()
        wait_ready(_PORT)
        _started[0] = True


def _req(path, method="GET", body=None):
    """(status, text) of a real HTTP call."""
    r = urllib.request.Request("http://127.0.0.1:%d%s" % (_PORT, path), method=method,
                               data=None if body is None else json.dumps(body).encode(),
                               headers={"X-MCPloit-Token": webui._TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(r, timeout=90) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def _scans():
    return json.loads(_req("/api/scans")[1])


def _scan(**body):
    code, text = _req("/api/scans", "POST", dict({"target": MINI, "stdio": True}, **body))
    assert code == 200, text
    return json.loads(text)["meta"]


def _stream(**q):
    return _req("/api/scans/stream?" + urllib.parse.urlencode(dict({"target": MINI, "stdio": 1, "token": webui._TOKEN}, **q)))


# ---- nothing to run -------------------------------------------------------------------------------

@pytest.mark.parametrize("choice, says", [
    ({"modules": []}, "no modules selected"),
    ({"modules": ["", " "]}, "no modules selected"),
    ({"profile": "quikc"}, "unknown profile 'quikc'"),
    ({"modules": ["exploit.cmdinjection"]}, "exploit.cmdinjection needs the exploit tier"),
    ({"modules": ["exploit.ai"], "exploit": True}, "exploit.ai needs the AI-adaptive tier"),
    ({"modules": ["no.such.module"]}, "no.such.module is not a known module"),
    ({"profile": 5}, "unknown profile '5'"),
    ({"modules": ["exploit.cmdinjection"], "exploit": True, "dry_run": True}, "cannot run in a dry run"),
])
def test_a_scan_with_nothing_to_run_is_refused_and_not_saved(choice, says):
    before = [s["id"] for s in _scans()]
    code, text = _req("/api/scans", "POST", dict({"target": MINI, "stdio": True}, **choice))
    assert code == 400 and says in json.loads(text)["error"]

    q = {k: (",".join(v) if isinstance(v, list) else int(v) if isinstance(v, bool) else v) for k, v in choice.items()}
    code, text = _stream(**q)
    assert code == 400 and says in json.loads(text)["error"]        # refused before the stream starts
    assert [s["id"] for s in _scans()] == before


# ---- what a saved scan remembers ------------------------------------------------------------------

def test_skipped_modules_are_named_with_the_reason():
    code, text = _stream(modules="toolpoison.detect,exploit.cmdinjection")
    assert code == 200
    start = json.loads(re.search(r"event: start\ndata: (.*)", text).group(1))
    assert [s["module"] for s in start["skipped"]] == ["exploit.cmdinjection"]
    assert "needs the exploit tier" in start["skipped"][0]["reason"]
    saved = _scans()[0]
    assert saved["opts"]["skipped"] == start["skipped"]
    assert saved["profile"] == "Custom · 1 module"                  # counts what ran, not what was ticked


@pytest.mark.parametrize("choice, label, opts", [
    ({"modules": ["toolpoison.detect", "metadata.spoof"]}, "Custom · 2 modules",
     {"profile": None, "modules": ["toolpoison.detect", "metadata.spoof"], "exploit": False}),
    ({"profile": "quick", "exploit": True}, "quick · exploit",
     {"profile": "quick", "modules": None, "exploit": True, "ai_exploit": False}),
    ({"profile": "quick", "ai_exploit": True}, "quick · AI exploit",
     {"profile": "quick", "exploit": False, "ai_exploit": True}),
    ({"profile": "quick", "exploit": True, "dry_run": True}, "quick",
     {"exploit": True, "dry_run": True, "skipped": []}),
])
def test_choices_are_saved_for_a_rerun(choice, label, opts):
    meta = _scan(**choice)
    assert meta["profile"] == label
    assert {k: meta["opts"][k] for k in opts} == opts
    again = next(s for s in _scans() if s["id"] == meta["id"])
    assert again["opts"] == meta["opts"]


def test_scans_saved_without_options_still_open():
    meta = _scan(profile="quick")
    with webui._STATE_LOCK:
        st = webui._load()
        old = {k: v for k, v in st["scans"][0].items() if k != "opts"}
        old["id"] = "s0old"
        st["scans"].append(old)
        webui._save(st)
    row = next(s for s in _scans() if s["id"] == "s0old")
    assert row["opts"] is None and row["n"] == meta["n"]
    assert _req("/api/scans/s0old")[0] == 200 and _req("/api/scans/s0old/graph")[0] == 200


def test_catalog_gives_the_tier_of_every_module():
    tiers = json.loads(_req("/api/catalog")[1])["tiers"]
    assert tiers["exploit.ai"] == "ai-exploit"
    assert list(tiers.values()).count("exploit") == 14
    assert tiers["exploit.dangerous"] != "exploit"                  # runs without the exploit switch


# ---- attack map -----------------------------------------------------------------------------------

def _f(module, title, confirmation="detected", severity="critical"):
    return {"module": module, "title": title, "severity": severity, "target": "t", "confirmation": confirmation}


def test_quick_scan_with_exploits_shows_every_proven_tool_on_the_map():
    meta = _scan(target=VULN, profile="quick", exploit=True)
    g = json.loads(_req("/api/scans/%s/graph" % meta["id"])[1])
    proven = {o["tool"] for o in g["objectives"] if o["proven"]}
    assert {"evaluate_expression", "execute_command", "read_file"} <= proven


@pytest.mark.parametrize("confirmation, objectives", [("canary-confirmed", 1), ("false-positive", 0), ("refuted", 0)])
def test_dismissed_findings_leave_the_map(confirmation, objectives):
    model = attackpath2.graph_model("t", [_f("unauth.invoke", "Unauthenticated tool invocation succeeded: run", severity="high"),
                                          _f("exploit.codeeval", "Code evaluation (RCE) in tool run", confirmation)])
    assert len(model["objectives"]) == objectives
    assert len(model["nonchaining"]) == 1 - objectives         # still listed, never dropped


def test_direct_route_is_added_only_when_nothing_else_explains_the_access():
    rce = _f("exploit.cmdinjection", "OS command execution/injection in tool 'run'", "canary-confirmed")
    kinds = lambda fs: {n["kind"] for n in attackpath2.build(fs)["nodes"].values()}
    assert "direct-call" in kinds([rce])
    assert "direct-call" not in kinds([rce, _f("unauth.invoke", "Unauthenticated tool-catalog exposure", severity="high")])
    assert "direct-call" not in kinds([dict(rce, confirmation="suspected")])     # an unproven hit is no proof of access
    g = attackpath2.build([rce])
    assert all(s["kind"] != "direct-call" for s in attackpath2.chokepoints(g)["single"])


@pytest.mark.parametrize("stem, kind", [
    ("OS command execution/injection", "rce"), ("Code execution via expression evaluation (eval)", "rce"),
    ("Server-side template injection", "rce"), ("Server-side request forgery", "ssrf"),
    ("Path traversal / arbitrary file read", "path-traversal"), ("XML external entity injection (XXE)", "xxe"),
    ("SQL injection", "sqli"), ("NoSQL injection", "nosqli"),
])
def test_ai_tier_findings_map_to_what_they_proved(stem, kind):
    assert attackpath2.classify(_f("exploit.ai", "%s in tool 'x' (AI-targeted, canary-confirmed)" % stem))["kind"] == kind


# ---- reports --------------------------------------------------------------------------------------

def test_html_report_lists_only_the_categories_this_scan_found():
    res = ScanResult(target="stdio:x")
    assert "Framework" not in report.to_html(res)
    res.findings.append(Finding(id="f1", module="m", title="t", severity=Severity.HIGH,
                                taxonomy={"owasp_asi": "ASI05", "ms": "Only this one"}))
    html = report.to_html(res)
    card = html[html.index("Framework categories in these findings"):].split("</div>")[0]
    assert "ASI05" in card and "Only this one" in card
    assert "ASI01" not in card and "MITRE ATLAS" not in card


# ---- server ---------------------------------------------------------------------------------------

def test_second_server_on_the_same_port_fails_with_a_clear_message(capsys):
    token = webui._TOKEN
    with pytest.raises(SystemExit) as stop:
        webui.serve(host="127.0.0.1", port=_PORT, open_browser=False)
    assert stop.value.code == 2
    assert "port %d is already in use" % _PORT in capsys.readouterr().err
    assert webui._TOKEN == token and _req("/api/scans")[0] == 200   # the running server is untouched


def test_refused_hunt_request_always_gets_its_answer():
    for route in ("/api/hunt/probe", "/api/hunt/rediff"):
        code, text = _req(route, "POST", {"query": "x" * 200000})
        assert code == 403 and "allowlist" in text


def test_page_gets_the_bind_address_and_no_sample_rows():
    html = _req("/")[1]
    assert 'window.MCPLOIT_BIND="127.0.0.1"' in html
    boot = html[html.index("const APION="):]
    assert "TARGETS.length=0;SCANS.length=0" in boot                # the live page drops the samples first


def test_page_never_prints_outside_text_as_markup():
    """Tool names, finding titles, URLs and discovered addresses are chosen by the scanned side, and the
    page holds the session token, so none of them may reach the page unescaped."""
    with open(_PAGE, encoding="utf-8") as fh:
        page = fh.read()
    raw = [r"\$\{(?:tt?\?)?tt?\.name\b", r"\$\{f\.(?:t|m)\b", r"\$\{f\.tax\.", r"\+f\.module\+", r"\+\(f\.title\|\|''\)\.slice",
           r"\$\{why\}</div>", r"\$\{p\.(?:name|d)\}", r"\$\{profLabel\(", r"\$\{t\.note", r"\+\(?c\.(?:provider|model)\b(?!\?)"]
    live = page[page.index("function vRunLive("):page.index("const CMPCACHE")]     # the live log takes plain text only
    assert "textContent=x" in live and "insertAdjacentHTML" not in live
    assert [p for p in raw if re.search(p, page.replace(live, ""))] == []
    # text inside an onclick is decoded again before it runs, so escaping is not enough there
    assert not re.search(r"onclick=\"[^\"]*esc\((?!s\.name)", page)


def test_html_report_escapes_text_from_the_scanned_server():
    bad = "<img src=x onerror=alert(1)>"
    f = Finding(id="f1", module="m", title="Tool " + bad, severity=Severity.HIGH, description=bad, evidence=bad,
                remediation=bad, detection=bad, target=bad, impact=bad, repro=[bad], refs=[bad])
    html = report.to_html(ScanResult(target="stdio:" + bad, findings=[f], engagement={"operator": bad}))
    assert "&lt;img" in html and "<img" not in html


def test_a_dismissed_finding_does_not_choose_the_fix():
    def finding(title, severity, confirmation, fix):
        return {"module": "exploit.cmdinjection", "title": title, "severity": severity, "target": "t",
                "confirmation": confirmation, "remediation": fix}
    g = attackpath2.graph_model("t", [
        finding("Command injection in tool 'run' confirmed", "critical", "false-positive", "DISMISSED FIX"),
        finding("Command injection in tool 'run' confirmed again", "high", "canary-confirmed", "ACTIVE FIX")])
    assert "ACTIVE FIX" in json.dumps(g) and "DISMISSED FIX" not in json.dumps(g)


def _triage(route, sid, **body):
    code, text = _req("/api/finding/" + route, "POST", dict({"id": sid, "finding_index": 0}, **body))
    assert code == 200, text
    out = json.loads(text)
    graph = json.loads(_req("/api/scans/%s/graph" % sid)[1])
    return out["result"]["findings"][0]["confirmation"], out["meta"]["risk"], len(graph["objectives"])


def test_triage_never_loses_what_the_scan_proved():
    sid = _scan(target=VULN, modules=["exploit.cmdinjection"], exploit=True)["id"]
    proven = _triage("fp", sid, action="unfp")                      # nothing to undo: nothing may change
    assert proven[0] == "canary-confirmed" and proven[1] == 10.0 and proven[2] == 1
    for outcome in ("confirmed", "inconclusive"):                   # weaker than the proof
        assert _triage("manual", sid, outcome=outcome, note="n") == proven
    assert _triage("manual", sid, outcome="refuted", note="n")[0] == "refuted"
    assert _triage("manual", sid, outcome="reset") == proven
    for _ in range(2):
        assert _triage("manual", sid, outcome="refuted", note="n")[1] < proven[1]
        assert _triage("fp", sid, action="fp", reason="r")[2] == 0
        assert _triage("fp", sid, action="unfp") == proven
        assert _triage("fp", sid, action="unfp") == proven          # clicked twice


def test_a_manual_check_is_undone_to_the_scan_result():
    sid = _scan(modules=["toolpoison.detect"])["id"]
    found = _triage("manual", sid, outcome="reset")
    assert found[0] == "detected"
    assert _triage("manual", sid, outcome="confirmed", note="n")[0] == "verified-observed"
    assert _triage("manual", sid, outcome="confirmed", note="n")[1] >= found[1]
    assert _triage("manual", sid, outcome="reset") == found


def test_discover_says_when_it_could_not_connect():
    code, text = _req("/api/discover", "POST", {"target": "no-such-command-mcploit --x", "stdio": True})
    assert code == 200 and json.loads(text)["error"].startswith("could not connect: ")
    assert json.loads(_req("/api/discover", "POST", {"target": MINI, "stdio": True})[1])["n_tools"] > 0


def test_one_damaged_saved_scan_does_not_hide_the_others(monkeypatch, capsys):
    good = {"id": "s00000001", "target": "t", "transport": "stdio", "profile": "quick", "started": "x", "dur": "1s",
            "result": {"risk_score": "9.0", "findings": []}}
    damaged = [{"id": "s00000002"}, {**good, "id": "x');pwn('"}, {**good, "result": {"risk_score": "high"}}, "text"]
    monkeypatch.setattr(webui, "_load", lambda: {"scans": [*damaged, good]})
    assert [(s["id"], s["risk"]) for s in _scans()] == [("s00000001", 9.0)]
    assert "damaged saved scan" in capsys.readouterr().err


def test_a_malformed_profile_file_does_not_break_the_catalog(monkeypatch, tmp_path):
    for n, data in enumerate(([1], {"id": "a", "modules": "x"}, {"id": "b", "modules": [{"x": 1}]}, {"id": ["c"], "modules": ["linejump"]})):
        (tmp_path / ("%d.json" % n)).write_text(json.dumps(data))
    monkeypatch.setattr(paths, "local", lambda kind: [str(tmp_path)])
    ids = [p["id"] for p in webui.catalog.build()["profiles"]]
    assert "quick" in ids and "['c']" in ids and not {"a", "b"} & set(ids)


def test_a_malformed_request_gets_an_answer():
    for route in ("/api/scans", "/api/discover", "/api/finding/fp"):
        assert _req(route, "POST", [1, 2])[0] == 400
    code, text = _req("/api/scans", "POST", {"target": MINI, "stdio": True, "modules": 5})
    assert code == 400 and "'modules' must be a list" in text


# ---- page script (needs Node.js) ------------------------------------------------------------------

@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_page_script_parses_and_reads_saved_labels(tmp_path):
    with open(_PAGE, encoding="utf-8") as fh:
        script = max(re.findall(r"<script>(.*?)</script>", fh.read(), re.S), key=len)
    js = tmp_path / "page.js"
    js.write_text(script, encoding="utf-8")
    done = subprocess.run(["node", "--check", str(js)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr

    js.write_text(re.search(r"^function scanProf.*$", script, re.M).group(0) + """
      console.log(JSON.stringify(["quick", "quick \u00b7 exploit", "quick \u00b7 AI exploit",
        "full \u00b7 exploit \u00b7 AI exploit"].map(prof => scanProf({prof}))))""", encoding="utf-8")
    out = subprocess.run(["node", str(js)], capture_output=True, text=True, check=True).stdout
    assert json.loads(out) == [
        {"id": "quick", "exploit": False, "ai": False}, {"id": "quick", "exploit": True, "ai": False},
        {"id": "quick", "exploit": False, "ai": True}, {"id": "full", "exploit": True, "ai": True}]


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_page_reads_scope_entries_like_the_server(tmp_path):
    with open(_PAGE, encoding="utf-8") as fh:
        page = fh.read()
    start = page.index("function scopeHost(")
    js = tmp_path / "scope.js"
    cases = [("http://h.example:9000/a", "http://h.example:1/b", True), ("h.example", "http://api.h.example/x", True),
             ("h.example", "http://nth.example/x", False), ("10.0.0.0/8", "http://10.1.2.3/mcp", True),
             ("10.0.0.0/8", "http://11.1.2.3/mcp", False)]
    js.write_text("let SCOPE;" + page[start:page.index("function loadScope(", start)] + "console.log(JSON.stringify("
                  + json.dumps(cases) + ".map(c=>{SCOPE={entries:[{value:c[0]}]};return scopeContains(c[1]);})))",
                  encoding="utf-8")
    out = subprocess.run(["node", str(js)], capture_output=True, text=True, check=True).stdout
    assert json.loads(out) == [c[2] for c in cases]
    assert [Scope(authorized=True, allow=[c[0]]).contains(c[1]) for c in cases] == [c[2] for c in cases]


_DOM = """
const vm=require('vm'),fs=require('fs');const els={};let markup='';
function node(id){return new Proxy({id,style:{},dataset:{},classList:{add(){},remove(){},toggle(){},contains(){return false;}},children:[],text:''},{
  get(o,k){if(k in o)return o[k];if(['appendChild','addEventListener','setAttribute','removeAttribute','focus','remove','scrollTo','insertAdjacentHTML'].includes(k))
    return (...a)=>{if(k==='appendChild')o.text+=a[0].textContent||'';if(k==='insertAdjacentHTML')markup+=a[1];};
    if(k==='querySelectorAll')return()=>[];if(k==='querySelector'||k==='closest')return()=>null;return undefined;},
  set(o,k,v){o[k]=v;if(k==='innerHTML')markup+=v;return true;}});}
const document={getElementById:id=>els[id]=els[id]||node(id),createElement:()=>node('new'),addEventListener(){},querySelector:()=>null,
  querySelectorAll:()=>[],documentElement:node('html'),body:node('body')};
const ctx={document,console,URLSearchParams,URL,Promise,setTimeout(){},clearTimeout(){},setInterval(){},addEventListener(){},
  localStorage:{getItem:k=>ctx.store[k]||null,setItem(){},removeItem(){}},store:{},location:{protocol:'file:',hash:'',search:'',host:'x',href:'file:///x'},
  history:{replaceState(){},pushState(){}},navigator:{clipboard:{}},matchMedia:()=>({matches:false,addEventListener(){}}),
  fetch:()=>Promise.resolve({ok:true,json:()=>Promise.resolve({error:BAD})}),EventSource:function(){ctx.es=this;this.addEventListener=(k,f)=>{this[k]=f;};this.close=()=>{};}};
const BAD='<img src=x onerror=pwn()>';ctx.BAD=BAD;ctx.window=ctx;vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv[2],'utf8'),ctx);
const run=code=>{markup='';vm.runInContext(code,ctx);return markup;};
"""


def _page_run(tmp_path, body):
    """Run the real page script in Node.js with a minimal document, then `body`. Returns what it logs."""
    with open(_PAGE, encoding="utf-8") as fh:
        script = max(re.findall(r"<script>(.*?)</script>", fh.read(), re.S), key=len)
    (tmp_path / "page.js").write_text(script, encoding="utf-8")
    (tmp_path / "run.js").write_text(_DOM + body, encoding="utf-8")
    done = subprocess.run(["node", str(tmp_path / "run.js"), str(tmp_path / "page.js")], capture_output=True,
                          text=True, encoding="utf-8", timeout=60)
    assert done.returncode == 0, done.stderr
    return json.loads(done.stdout)


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_live_run_shows_a_refused_target_as_text(tmp_path):
    out = _page_run(tmp_path, """
      run("S.runParams={target:BAD,stdio:false};vRunLive(el('m'));");
      run("es.start({data:JSON.stringify({target:BAD,skipped:[{module:BAD,reason:BAD}]})});"
        + "es.finding({data:JSON.stringify({severity:'high',module:BAD,title:BAD})});es.error({data:JSON.stringify({error:BAD})});es.onerror({});");
      setImmediate(()=>console.log(JSON.stringify({markup,log:els.rl.text})));""")
    assert "<img" not in out["markup"]
    assert out["log"].count("<img src=x onerror=pwn()>") == 7        # target, skipped x2, finding x2, two errors


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_profile_text_is_escaped_and_any_id_can_be_picked(tmp_path):
    out = _page_run(tmp_path, """
      run(`for(const k in PROFILES)delete PROFILES[k];PROFILES["it's "+BAD]={name:BAD,d:BAD,mods:1,modules:[BAD]};pickProf(0);expandProf(0);
        SCANS.unshift({id:'s1',tid:TARGETS[0].id,prof:"it's "+BAD,started:'',dur:'1s',risk:0,n:0});TARGETS[0].note=BAD;S.target=TARGETS[0].id;`);
      const pages={};for(const v of ['newscan','dashboard','targets','scans'])pages[v]=run("S.view='"+v+"';render();");
      console.log(JSON.stringify({pages,picked:vm.runInContext("[S.profile,S.profExpand]",ctx)}));""")
    assert out["picked"] == ["it's <img src=x onerror=pwn()>"] * 2
    assert all("<img" not in html and "&lt;img" in html for html in out["pages"].values()), \
        {k: ("<img" in v, "&lt;img" in v) for k, v in out["pages"].items()}


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_a_scan_that_cannot_be_loaded_is_never_called_clean(tmp_path):
    out = _page_run(tmp_path, """
      const pages={};
      run("const _t=TARGETS[0];_t.live=true;S.target=_t.id;delete FX[_t.id];FXERR[_t.id]=BAD;");
      for(const v of ['dashboard','findings','matrix'])pages[v]=run("S.view='"+v+"';render();");
      run("TARGETS.length=0;S.target=null;BOOTERR=BAD;");pages.boot=run("S.view='dashboard';render();");
      console.log(JSON.stringify(pages));""")
    for name, html in out.items():
        assert "could not be loaded" in html and "<img" not in html, name
        assert "No findings" not in html and "no actionable findings" not in html and "No scans yet" not in html, name


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_every_finding_opens_its_manual_check(tmp_path):
    out = _page_run(tmp_path, """
      const t=vm.runInContext("Object.keys(FX).find(k=>FX[k].length)",ctx);
      const n=vm.runInContext("FX['"+t+"'].length",ctx);
      ctx.store['mcploit-ai']=JSON.stringify({key:'k',provider:BAD,model:BAD});
      const manual=[],detail=[];for(let i=0;i<n;i++){manual.push(run("openManual('"+t+"',"+i+")"));detail.push(run("openFinding('"+t+"',"+i+")"));}
      console.log(JSON.stringify({manual,detail}));""")
    assert out["manual"] and all("Record outcome" in html for html in out["manual"])
    assert all("&lt;img" in html and "<img" not in html for html in out["detail"])      # the saved AI model name
