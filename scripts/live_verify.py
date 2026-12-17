#!/usr/bin/env python3
"""Live verification battery for #3 (agent-config-tampering signatures) and the
config-tamper detection path — run against REAL, independent MCP servers, not the
hand-rolled fixtures.

Checks:
  (FP) real official servers (mcp-server-time / mcp-server-fetch, if installed) and
       the real DVMCP challenges (lab/dvmcp on :9001-9010, if running) produce ZERO
       config-tamper findings.
  (TP) a real-MCP-SDK server (FastMCP + SSE) serving the CVE-2025-53773 payload is
       detected on BOTH the tool-metadata and resource vectors.

Usage:  python3 scripts/live_verify.py
Exit 0 = all checks pass.
"""
import os
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
sys.path.insert(0, ROOT)   # so in-process `import mcploit` works when run as a script
PASS, FAIL = [], []


def port_open(port):
    try:
        s = socket.create_connection(("127.0.0.1", port), 0.5); s.close(); return True
    except Exception:
        return False


def check(ok, msg):
    (PASS if ok else FAIL).append(msg)
    print(("  PASS  " if ok else "  FAIL  ") + msg)


def _cfg_count(findings):
    return sum(1 for f in findings if "config-tamper" in f.get("title", "").lower()
               or "config tamper" in f.get("title", "").lower())


def _scan_cmd(target, stdio):
    return ([sys.executable, "-m", "mcploit.cli", "run", target, "--authorized",
             "--timeout", "6", "--format", "json"] + (["--stdio"] if stdio else []))


def scan_json(target, stdio):
    import io
    import json
    try:
        out = subprocess.run(_scan_cmd(target, stdio), capture_output=True, text=True, timeout=120).stdout
        return json.load(io.StringIO(out)).get("findings", [])
    except Exception as e:
        print("    (scan error: %s)" % e); return None


def scan_json_parallel(targets):
    """Scan many SSE targets concurrently; returns {target: findings|None}."""
    import io
    import json
    procs = {t: subprocess.Popen(_scan_cmd(t, False), stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, text=True) for t in targets}
    res = {}
    for t, p in procs.items():
        try:
            out, _ = p.communicate(timeout=150)
            res[t] = json.load(io.StringIO(out)).get("findings", [])
        except Exception:
            p.kill(); res[t] = None
    return res


def wait_port(port, t=20):
    for _ in range(int(t * 2)):
        try:
            s = socket.create_connection(("127.0.0.1", port), 0.5); s.close(); return True
        except Exception:
            time.sleep(0.5)
    return False


def have_module(mod):
    return subprocess.run([sys.executable, "-c", "import " + mod],
                          capture_output=True).returncode == 0


print("=== FP: real official MCP servers (must be 0 config-tamper) ===")
for label, cmd, mod in [("mcp-server-time", "python3 -m mcp_server_time --local-timezone UTC", "mcp_server_time"),
                        ("mcp-server-fetch", "python3 -m mcp_server_fetch", "mcp_server_fetch")]:
    if not have_module(mod):
        print("  skip  %s (not installed)" % label); continue
    f = scan_json(cmd, stdio=True)
    if f is not None:
        check(_cfg_count(f) == 0, "%s: 0 config-tamper FPs (got %d findings)" % (label, len(f)))

print("=== FP: real DVMCP challenges on :9001-9010 (must be 0 config-tamper) ===")
live = [p for p in range(9001, 9011) if port_open(p)]
if not live:
    print("  skip  DVMCP not running (start: bash lab/dvmcp/start_sse_servers.sh)")
else:
    results = scan_json_parallel(["http://localhost:%d/sse" % p for p in live])
    tot = sum(_cfg_count(f) for f in results.values() if f is not None)
    scanned = sum(1 for f in results.values() if f is not None)
    total_find = sum(len(f) for f in results.values() if f is not None)
    check(scanned == len(live) and tot == 0,
          "DVMCP %d/%d challenges scanned (%d findings): %d config-tamper FPs"
          % (scanned, len(live), total_find, tot))

print("=== TP: real MCP-SDK server (FastMCP+SSE) serving CVE-2025-53773 ===")
srv = None
try:
    srv = subprocess.Popen([sys.executable, "lab/configtamper_sse_server.py"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if not wait_port(9011, 20):
        check(False, "real-SDK config-tamper server came up on :9011")
    else:
        # tool-metadata vector via the full scan
        f = scan_json("http://localhost:9011/sse", stdio=False) or []
        meta = [x for x in f if "config-tamper" in x.get("title", "").lower() and x["module"] == "toolpoison.detect"]
        check(bool(meta), "tool-metadata vector detected (cfgtamper-toolmeta, %s)"
              % (meta[0]["taxonomy"].get("owasp_asi") if meta else "-"))
        # resource vector via indirect.detect's exact path (fast/isolated)
        from mcploit.byoe import loader
        from mcploit.detect import engine as de
        from mcploit.mcp import client as mc
        loader.load(force=True)
        rules = loader.active_rules("indirect")
        cl = mc.connect_sse("http://localhost:9011/sse"); cl.initialize()
        hit = False
        for r in (cl.list_resources() or []):
            txt = " ".join(c.get("text", "") for c in (cl.read_resource(r.get("uri")) or {}).get("contents", []) if isinstance(c, dict))
            if any(m.rule_id == "cfgtamper-indirect" for m in de.scan_text(txt, "resource", rules)):
                hit = True
        cl.close()
        check(hit, "resource vector detected (cfgtamper-indirect, AML.T0051.001)")
finally:
    if srv:
        srv.terminate()

print("\n=== SUMMARY ===")
print("PASS: %d   FAIL: %d" % (len(PASS), len(FAIL)))
sys.exit(1 if FAIL else 0)
