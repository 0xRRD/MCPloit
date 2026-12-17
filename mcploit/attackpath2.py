"""attackpath2 — monotonic precondition/postcondition (provides/requires) attack graph.

Replaces the phase-co-occurrence model of attackpath.py (which fabricated chains
from "these phases are both present"). Grounded in the requires/provides model
(Templeton & Levitt 2000) → monotonic exploit-dependency graph (Ammann 2002) →
MulVAL logical attack graph (Ou 2005):

  * an EDGE exists only when one finding's `provides` satisfies another's `requires`
    ON THE SAME ENDPOINT — never mere co-occurrence;
  * CHAINS are real paths from the attacker's initial capability to an objective;
  * SEVERITY is DERIVED (Π per-step proof-strength × terminal impact), never hardcoded;
  * CHOKEPOINTS are a real min-cut (remove-and-recount), not path frequency;
  * every objective terminates in an IMPACT (RCE→host compromise, etc.);
  * REMEDIATION is deterministic (per-finding stored text + a min-cut prescription).

Consumes finding DICTS as report.to_json serialises them (module/title/severity/
target/confirmation/remediation/evidence) — the exact shape stored per scan.
`graph_model(target, findings)` returns the full render model the UI draws.
"""
from __future__ import annotations

import re
from collections import Counter

from .triage import SUPPRESSED

# ---- capability vocabulary (the "facts" that accumulate monotonically) -------
REACH = "reach"                 # attacker can talk to the MCP server (INITIAL)
RECON = "recon"                 # knows catalog / internals
STEER = "steer"                 # can drive the agent to invoke tools (injection vector)
TOOL_ACCESS = "tool-access"     # SOME tool is invocable (unauth reach OR steer OR BFLA -> OR-node)
CODE_EXEC = "code-exec"
DATA_DESTROY = "data-destroy"
FILE_READ = "file-read"
INTERNAL = "internal-reach"     # SSRF to internal / cloud metadata
CREDENTIAL = "credential"
EGRESS = "egress"
PERSIST = "persistence"
DOS = "dos"
OBJ_READ = "object-read"        # BOLA: read OTHER objects' data (cross-tenant)
SUPPLY = "supply-chain"         # dependency foothold (deliberately does NOT grant tool-access)

IMPACT = {CODE_EXEC: 10, DATA_DESTROY: 8, FILE_READ: 8, INTERNAL: 8,
          CREDENTIAL: 8, EGRESS: 8, OBJ_READ: 7, PERSIST: 6, DOS: 5}

_TACTIC = {CODE_EXEC: "Execution", DATA_DESTROY: "Impact", FILE_READ: "Execution",
           INTERNAL: "Execution", CREDENTIAL: "Credential Access", EGRESS: "Exfiltration",
           OBJ_READ: "Collection", PERSIST: "Persistence", DOS: "Impact"}

# Drift-guard sets: EVERY registered module must be in one of these (tests/test_attackpath2).
# A new finding-emitting module forces a conscious decision — chain it, or mark it non-chaining.
HANDLED_MODULES = frozenset({
    "toolpoison.detect", "linejump", "indirect.detect", "prompt.injection", "schema.injection",
    "tool.result-poison", "byoe.payloads", "byoe.signatures", "toolshadow", "sampling.abuse",
    "unauth.invoke", "mcp.authz", "exploit.cmdinjection", "exploit.codeeval", "exploit.arginjection",
    "exploit.ssrf", "exploit.pathtraversal", "exploit.sqli", "exploit.ssti", "exploit.nosqli", "exploit.deserial", "exploit.xxe", "exploit.ldap", "exploit.graphql", "exploit.dangerous", "mcp.tasks",
    "resource.amplification", "mcp.leastpriv", "disclosure.secrets", "pkg.secrets", "mcp.oauth",
    "mcp.session", "mcp.elicitation", "exploit.rugpull", "exploit.baitswitch", "memory.poison",
    "toxicflow.detect", "disclosure", "disclosure.sysprompt", "discover.hidden", "mcp.roots",
    "pkg.typosquat", "tool.squat", "pkg.cve", "mcp.extensions", "dns-rebind", "toolshadow.xserver",
    "token-passthrough", "confused-deputy", "exploit.ai",
})
# Note: "toolshadow.xserver" is the module string crossserver.py actually emits (was mis-listed as
# "xserver.shadow"); "memory.poison" is a documented PoC (catalog MCP-T1304) pre-mapped to persistence
# for when its module lands — both are handled so a future finding from them chains, not silently drops.
# Intentionally NOT attack-steps: robustness nits, self-echo, TOFU baselines, probes, A2A surface.
NON_CHAINING = frozenset({
    "schema.fuzz", "rugpull.baseline", "exploit.reflection", "mcp.inference-probe",
    "a2a.mitm", "agentcard.spoof", "metadata.spoof",
    # fleet correlation — offline cross-host OSINT intelligence, not an attack step and not a
    # registered engine module; listed so a fleet Finding classifies (never silently drops) in the graph.
    "fleet.recurring-fingerprint", "fleet.recurring-tool", "fleet.typosquat",
})


def _conf(confirmation, posture=False):
    """Per-step traversal confidence from proof strength. canary-confirmed = behaviourally
    PROVEN (BAS/AEV grade) => 1.0; a factual observation is high; a posture ('COULD do X') is
    discounted."""
    if confirmation == "canary-confirmed":
        return 1.0
    if confirmation in ("manual-confirm-required", "manual-pending"):
        return 0.6
    return 0.45 if posture else 0.85


def _has(title, *subs):
    t = (title or "").lower()
    return any(s in t for s in subs)


def _is_watchdog_timeout(f):
    """True for the per-module watchdog SENTINEL the engine emits when a module is
    abandoned (engine.py: module=<the timed-out module's name>, severity INFO,
    title 'module timed out (> Ns) and was abandoned'). It is operational metadata, NOT
    a detection about the target — so it must never be classified as an attack step.
    classify() keys many nodes on module name alone; without this guard a slow/hung
    module would fabricate a phantom objective (e.g. a timed-out exploit.cmdinjection ->
    a fake code-exec objective, a timed-out mcp.session -> a fake credential weakness).
    Title-matched because the dict projections reaching classify() (triage.score and
    model_from_result) carry title but not the finding id/description; keep this string in
    sync with engine.py's watchdog sentinel."""
    t = (f.get("title", "") or "")
    return t.startswith("module timed out") and t.endswith("abandoned")


def classify(f):
    """Map a finding dict -> a graph node spec, or None if it is not an attack step.
    Keyed on the finding's SEMANTICS (module + title), never the module alone."""
    if _is_watchdog_timeout(f):
        return None                      # watchdog sentinel: reported, never an attack step
    m = f.get("module", "")
    title = f.get("title", "")

    def node(kind, requires, provides, objective=None, tactic=None, posture=False):
        return {"kind": kind, "requires": set(requires), "provides": set(provides),
                "objective": objective, "posture": posture,
                "tactic": tactic or (_TACTIC.get(objective) if objective else "")}

    # injection / poisoning vectors -> attacker can STEER the agent (and thereby reach tools)
    if m in ("toolpoison.detect", "linejump", "indirect.detect", "prompt.injection",
             "schema.injection", "tool.result-poison", "byoe.payloads", "byoe.signatures",
             "toolshadow", "toolshadow.xserver", "sampling.abuse"):
        return node("injection-vector", {REACH}, {STEER, TOOL_ACCESS}, tactic="Initial Access")

    # unauth.invoke is heterogeneous — split by title
    if m == "unauth.invoke":
        if _has(title, "catalog exposure", "tool-catalog"):
            return node("catalog-exposure", {REACH}, {RECON, TOOL_ACCESS}, tactic="Reconnaissance")
        if _has(title, "destructive tool reachable"):
            return node("destructive-reachable", {REACH}, {TOOL_ACCESS, DATA_DESTROY},
                        objective=DATA_DESTROY, tactic="Impact")
        if _has(title, "exec-capable"):
            return node("exec-reachable", {REACH}, {TOOL_ACCESS}, tactic="Initial Access")
        return node("unauth-reachable", {REACH}, {TOOL_ACCESS}, tactic="Initial Access")

    # authz: BFLA (function-level) is an ACCESS route; BOLA (object-level) is a data OBJECTIVE
    if m == "mcp.authz":
        if _has(title, "bola", "object-reference"):
            return node("bola", {TOOL_ACCESS}, {OBJ_READ}, objective=OBJ_READ, tactic="Collection")
        return node("authz-bypass", {REACH}, {TOOL_ACCESS}, tactic="Initial Access")

    # proven active exploits — OBJECTIVES (require tool access, grant a capability)
    if m in ("exploit.cmdinjection", "exploit.codeeval", "exploit.arginjection", "exploit.ssti", "exploit.deserial"):
        return node("rce", {TOOL_ACCESS}, {CODE_EXEC}, objective=CODE_EXEC)
    if m == "exploit.ssrf":
        return node("ssrf", {TOOL_ACCESS}, {INTERNAL}, objective=INTERNAL)
    if m == "exploit.pathtraversal":
        return node("path-traversal", {TOOL_ACCESS}, {FILE_READ}, objective=FILE_READ)
    if m == "exploit.sqli":
        return node("sqli", {TOOL_ACCESS}, {FILE_READ}, objective=FILE_READ)
    if m == "exploit.nosqli":
        return node("nosqli", {TOOL_ACCESS}, {FILE_READ}, objective=FILE_READ)
    if m == "exploit.xxe":
        return node("xxe", {TOOL_ACCESS}, {FILE_READ, INTERNAL}, objective=FILE_READ)
    if m == "exploit.ldap":
        return node("ldap", {TOOL_ACCESS}, {FILE_READ}, objective=FILE_READ)
    if m == "exploit.graphql":
        if _has(title, "injection"):
            return node("graphql-injection", {TOOL_ACCESS}, {FILE_READ}, objective=FILE_READ)
        return node("graphql-exposure", {TOOL_ACCESS}, {RECON}, tactic="Reconnaissance")
    if m == "exploit.ai":
        # The AI tier proves the same classes as the fixed exploit tier; its title says which one.
        if _has(title, "request forgery", "ssrf"):
            return node("ssrf", {TOOL_ACCESS}, {INTERNAL}, objective=INTERNAL)
        if _has(title, "path traversal", "file read"):
            return node("path-traversal", {TOOL_ACCESS}, {FILE_READ}, objective=FILE_READ)
        if _has(title, "external entity", "xxe"):
            return node("xxe", {TOOL_ACCESS}, {FILE_READ, INTERNAL}, objective=FILE_READ)
        if _has(title, "nosql injection"):
            return node("nosqli", {TOOL_ACCESS}, {FILE_READ}, objective=FILE_READ)
        if _has(title, "sql injection"):
            return node("sqli", {TOOL_ACCESS}, {FILE_READ}, objective=FILE_READ)
        return node("rce", {TOOL_ACCESS}, {CODE_EXEC}, objective=CODE_EXEC)
    if m == "exploit.dangerous":
        return node("destructive-tool", {TOOL_ACCESS}, {DATA_DESTROY}, objective=DATA_DESTROY)
    if m == "mcp.tasks":
        return node("task-theft", {TOOL_ACCESS}, {FILE_READ}, objective=FILE_READ)
    if m == "resource.amplification":
        return node("denial-of-wallet", {TOOL_ACCESS}, {DOS}, objective=DOS)

    # least-privilege POSTURE: a capability the tool HAS (not proven exploited)
    if m == "mcp.leastpriv":
        if _has(title, "wildcard execution"):
            return node("overpriv-exec", {TOOL_ACCESS}, {CODE_EXEC}, objective=CODE_EXEC, posture=True)
        if _has(title, "destructive", "side-effecting"):
            return node("overpriv-destroy", {TOOL_ACCESS}, {DATA_DESTROY}, objective=DATA_DESTROY, posture=True)
        if _has(title, "file-access"):
            return node("overpriv-file", {TOOL_ACCESS}, {FILE_READ}, objective=FILE_READ, posture=True)
        return None  # unconstrained-param / undeclared-capability nits are not attack steps

    # credentials / secrets
    if m in ("disclosure.secrets", "pkg.secrets"):
        return node("secret-exposure", {REACH}, {CREDENTIAL}, objective=CREDENTIAL, tactic="Credential Access")
    if m in ("mcp.oauth", "mcp.session", "mcp.elicitation"):
        return node("cred-weakness", {REACH}, {CREDENTIAL}, objective=CREDENTIAL, tactic="Credential Access", posture=True)

    # exfiltration / confused-deputy — abuse the agent's own reach/identity to move data out
    if m in ("toxicflow.detect",):
        return node("toxic-flow", {RECON, FILE_READ}, {EGRESS}, objective=EGRESS, tactic="Exfiltration")
    if m in ("token-passthrough", "confused-deputy"):
        return node("confused-deputy", {TOOL_ACCESS}, {EGRESS}, objective=EGRESS, tactic="Exfiltration")

    # persistence
    if m in ("exploit.rugpull", "exploit.baitswitch", "memory.poison"):
        return node("persistence", {TOOL_ACCESS}, {PERSIST}, objective=PERSIST, tactic="Persistence")

    # reconnaissance
    if m in ("disclosure", "disclosure.sysprompt", "discover.hidden", "mcp.roots"):
        return node("recon", {REACH}, {RECON}, tactic="Reconnaissance")

    # supply chain — a foothold that does NOT grant runtime tool-access on THIS server
    if m in ("pkg.typosquat", "tool.squat", "pkg.cve", "mcp.extensions", "dns-rebind"):
        return node("supply-chain", {REACH}, {SUPPLY}, tactic="Initial Access")

    return None  # robustness nits / self-echo / baselines / probes -> reported, not chained


def build(findings):
    """Monotonic fixed-point construction over provides/requires. Returns nodes, enabled set,
    edges, objectives, derived chains, and the findings that are NOT attack steps (never dropped)."""
    nodes, non_chaining = {}, []
    for i, f in enumerate(findings):
        # a finding the analyst dismissed, or a check refuted, is not a step an attacker can take
        spec = None if f.get("confirmation") in SUPPRESSED else classify(f)
        if spec is None:
            non_chaining.append(f)
            continue
        conf_val = f.get("confirmation", "detected") or "detected"
        nodes[i] = {**spec, "idx": i, "title": f.get("title", "") or "", "module": f.get("module", "") or "",
                    "endpoint": f.get("target", "") or "", "severity": f.get("severity", "info") or "info",
                    "confirmation": conf_val, "conf": _conf(conf_val, spec["posture"])}

    endpoints = sorted({n["endpoint"] for n in nodes.values()})
    # A confirmed exploit is itself proof that its tool can be called. When no other finding explains
    # how (a quick profile does not run the modules that would), add that direct call as the route, so
    # a proven critical never ends up off the map.
    for k, ep in enumerate(endpoints):
        here = [n for n in nodes.values() if n["endpoint"] == ep]
        if any(TOOL_ACCESS in n["provides"] and n["requires"] <= {REACH} for n in here):
            continue
        if any(n["module"].startswith("exploit.") and n["objective"] and TOOL_ACCESS in n["requires"]
               and n["kind"] not in _SERVER_KINDS and n["confirmation"] == "canary-confirmed" for n in here):
            nodes[len(findings) + k] = {
                "kind": "direct-call", "requires": {REACH}, "provides": {TOOL_ACCESS}, "objective": None,
                "posture": False, "tactic": "Initial Access", "idx": len(findings) + k, "title": "", "module": "",
                "endpoint": ep, "severity": "info", "confirmation": "canary-confirmed", "conf": 1.0}
    enabled = set()
    prov_by_ep = {ep: {REACH} for ep in endpoints}     # attacker grants REACH per endpoint
    changed = True
    while changed:
        changed = False
        for i, n in nodes.items():
            if i in enabled:
                continue
            if n["requires"] <= prov_by_ep.get(n["endpoint"], set()):
                enabled.add(i)
                before = len(prov_by_ep[n["endpoint"]]); prov_by_ep[n["endpoint"]] |= n["provides"]
                if len(prov_by_ep[n["endpoint"]]) != before:
                    changed = True

    edges = []
    for j, b in nodes.items():
        if j not in enabled:
            continue
        for cap in b["requires"]:
            if cap == REACH:
                edges.append(("ATTACKER", j, cap, b["endpoint"]))
                continue
            for i, a in nodes.items():
                if i in enabled and i != j and a["endpoint"] == b["endpoint"] and cap in a["provides"]:
                    edges.append((i, j, cap, b["endpoint"]))

    objectives = [i for i in enabled if nodes[i]["objective"]]

    adj_in = {}
    for a, b, cap, ep in edges:
        adj_in.setdefault(b, []).append((a, cap))

    def path_to(oi):
        path, cur, seen = [oi], oi, {oi}
        while cur != "ATTACKER":
            providers = adj_in.get(cur, [])
            if not providers:
                break
            best = None
            for a, cap in providers:
                if a == "ATTACKER":
                    best = best or ("ATTACKER", cap)
                    continue
                if a in seen:
                    continue
                if best is None or best[0] == "ATTACKER" or nodes[a]["conf"] > nodes[best[0]]["conf"]:
                    best = (a, cap)
            if best is None:
                break
            path.append(best[0])
            if best[0] == "ATTACKER":
                break
            seen.add(best[0]); cur = best[0]
        return list(reversed(path))

    chains = []
    for oi in objectives:
        p = path_to(oi)
        step_nodes = [x for x in p if x != "ATTACKER"]
        conf = 1.0
        for x in step_nodes:
            conf *= nodes[x]["conf"]
        obj_cap = nodes[oi]["objective"]
        score = conf * IMPACT.get(obj_cap, 5)
        sev = ("critical" if score >= 8 else "high" if score >= 6 else "medium" if score >= 3.5 else "low")
        chains.append({"objective": oi, "objective_cap": obj_cap, "path": p, "confidence": round(conf, 3),
                       "impact": IMPACT.get(obj_cap, 5), "score": round(score, 2), "severity": sev,
                       "proven": all(nodes[x]["confirmation"] == "canary-confirmed"
                                     for x in step_nodes if nodes[x]["objective"])})
    chains.sort(key=lambda c: c["score"], reverse=True)

    return {"nodes": nodes, "enabled": enabled, "edges": edges, "objectives": objectives,
            "chains": chains, "non_chaining": non_chaining, "endpoints": endpoints}


# ---- post-exploitation: what each objective ENABLES next (the "so what") ----
CONSEQUENCE = {
    CODE_EXEC:    {"impact": "Full host & agent compromise", "terminal": False, "grants": {CREDENTIAL, PERSIST, EGRESS},
                   "unlocks": ["read the agent's secrets / API keys / tokens",
                               "install persistence (config or memory implant)",
                               "exfiltrate any data the agent can touch",
                               "pivot to other services the host can reach"]},
    INTERNAL:     {"impact": "Cloud credential theft → account takeover", "terminal": False, "grants": {CREDENTIAL},
                   "unlocks": ["reach 169.254.169.254 instance metadata",
                               "steal cloud IAM credentials", "assume the cloud role → account-wide access"]},
    FILE_READ:    {"impact": "Secret & data disclosure", "terminal": False, "grants": {CREDENTIAL},
                   "unlocks": ["read .env / config / key material → credentials",
                               "read sensitive documents / source"]},
    OBJ_READ:     {"impact": "Cross-tenant data / PII disclosure", "terminal": False, "grants": {CREDENTIAL},
                   "unlocks": ["enumerate other users' object IDs",
                               "read records / secrets belonging to other tenants"]},
    CREDENTIAL:   {"impact": "Lateral movement / account pivot", "terminal": False, "grants": set(),
                   "unlocks": ["authenticate as the agent elsewhere", "privilege escalation"]},
    EGRESS:       {"impact": "Data exfiltration", "terminal": True, "grants": set(), "unlocks": []},
    DATA_DESTROY: {"impact": "Irreversible data destruction", "terminal": True, "grants": set(), "unlocks": []},
    PERSIST:      {"impact": "Durable, re-triggering compromise", "terminal": True, "grants": set(), "unlocks": []},
    DOS:          {"impact": "Denial-of-wallet / availability loss", "terminal": True, "grants": set(), "unlocks": []},
}


def impacts(g):
    """Cluster objectives by capability into terminal impact capstones; flag which downstream
    'unlocks' are EVIDENCED by a real finding (vs merely projected)."""
    nodes = g["nodes"]
    provided = set()
    for i in g["enabled"]:
        provided |= nodes[i]["provides"]
    caps = {}
    for i in g["objectives"]:
        caps.setdefault(nodes[i]["objective"], []).append(i)
    out = []
    for cap, idxs in caps.items():
        con = CONSEQUENCE.get(cap)
        if not con:
            continue
        out.append({"cap": cap, "n": len(idxs), "impact": con["impact"], "terminal": con["terminal"],
                    "unlocks": con["unlocks"], "evidenced_next": sorted(con["grants"] & provided)})
    order = {CODE_EXEC: 0, INTERNAL: 1, FILE_READ: 2, OBJ_READ: 3, CREDENTIAL: 4, EGRESS: 5,
             PERSIST: 6, DATA_DESTROY: 7, DOS: 8}
    out.sort(key=lambda x: order.get(x["cap"], 9))
    return out


# ---- honest chokepoints via a real min-cut (remove-and-recount) ----
def _reach_objs(g, removed):
    nodes = g["nodes"]
    caps = {ep: {REACH} for ep in g["endpoints"]}
    en, changed = set(), True
    while changed:
        changed = False
        for i, n in nodes.items():
            if i in en or i in removed:
                continue
            if n["requires"] <= caps.get(n["endpoint"], set()):
                en.add(i)
                b = len(caps[n["endpoint"]]); caps[n["endpoint"]] |= n["provides"]
                if len(caps[n["endpoint"]]) != b:
                    changed = True
    return {i for i in en if nodes[i]["objective"]}


def chokepoints(g, tool_id=None):
    """Which single node, if removed, actually breaks paths? (true min-cut, not frequency.)

    Counts are reported in DISTINCT-OBJECTIVE-TOOL units, not raw finding-nodes: `tool_id`
    maps an objective node index to its owning tool identity, so e.g. one destructive tool
    flagged by three modules is ONE objective, not three. Route candidacy is still iterated
    per node (that is what makes the single-vs-no-single verdict a real min-cut)."""
    tid = tool_id or (lambda i: i)
    base = {tid(i) for i in g["objectives"]}
    if not base:
        return {"verdict": "none", "routes": 0, "route_kinds": [], "single": [], "fix_objectives": []}
    single, routes = [], []
    for i, n in g["nodes"].items():
        if n["objective"] or not ({TOOL_ACCESS, STEER} & n["provides"]):
            continue
        routes.append(i)
        if n["kind"] == "direct-call":
            continue                       # nothing to fix on the route itself: the tools are the fix
        broke = len(base) - len(base & {tid(j) for j in _reach_objs(g, {i})})
        if broke > 0:
            single.append({"idx": i, "kind": n["kind"], "breaks": broke})
    return {"verdict": "single-cut" if single else "no-single-cut",
            "routes": len(routes), "route_kinds": [g["nodes"][i]["kind"] for i in routes],
            # break count desc, then CONTENT (kind, endpoint, title) so equal-break single-cuts on a
            # multi-endpoint scan order deterministically — never by finding/idx order.
            "single": sorted(single, key=lambda x: (-x["breaks"], x["kind"],
                                                    g["nodes"][x["idx"]]["endpoint"], g["nodes"][x["idx"]]["title"])),
            "fix_objectives": sorted(base)}


# Objective KINDS that are server-scoped, not owned by a single enumerated tool (secret leak,
# OAuth/session weakness, memory/rug-pull implant, cross-tool egress flow). These render as
# server-level; every OTHER objective kind names a real tool via its finding title.
_SERVER_KINDS = frozenset({"secret-exposure", "cred-weakness", "persistence", "toxic-flow", "confused-deputy"})

# ---- labels + tool identity (prototype for a structured `tool` field on findings) ----
_CAP_RANK = {"code-exec": 5, "data-destroy": 4, "internal-reach": 4, "file-read": 3, "credential": 3,
             "egress": 3, "object-read": 3, "persistence": 2, "dos": 1}
_CAP_LABEL = {"code-exec": "RCE (code exec)", "data-destroy": "data destruction",
              "internal-reach": "SSRF → internal / metadata", "file-read": "arbitrary file read",
              "credential": "credential theft", "egress": "data exfiltration",
              "object-read": "cross-object data access (BOLA)", "persistence": "persistence",
              "dos": "denial-of-wallet"}
_ROUTE_LABEL = {"catalog-exposure": "unauth catalog exposure", "exec-reachable": "exec tool reachable (no auth)",
                "unauth-reachable": "tool reachable (no auth)", "destructive-reachable": "destructive tool reachable",
                "injection-vector": "prompt-injection vector", "authz-bypass": "broken function-level authz",
                "direct-call": "direct call, proven by the exploit test"}


def tool_of(title):
    # NB: the tool-name patterns are case-tolerant on the word "tool" ([Tt]) so the
    # LEFTMOST (subject) tool wins — e.g. "Tool 'notes' … redirects to other tool
    # 'read_file'" must attribute to 'notes' (the poisoned tool), not 'read_file'.
    for pat in (r"in [Tt]ool '([^']+)'", r"on [Tt]ool '([^']+)'", r"[Tt]ool '([^']+)'",
                r"'([a-z0-9_]+)'", r"report-only\): ([a-z0-9_]+)", r"succeeded: ([a-z0-9_]+)",
                r"\): ([a-z0-9_]+)", r": ([a-z0-9_]+)\b"):
        m = re.search(pat, title or "")
        if m:
            return m.group(1)
    return None


def graph_model(target, findings, tools=None):
    """The full render model the UI draws — 100% computed here (no AI, no hand-authoring):
    all access routes, per-tool objectives with their findings, impacts, deterministic
    remediation, min-cut chokepoint verdict, and the AI-study context block.

    `tools` (the server's real enumerated tool names, when known) validates tool-name
    extraction: a token that is not a real tool (e.g. 'external' pulled from a toxic-flow
    title, or 'tools' from a capability name) is NOT presented as a tool — it falls back to
    the node kind. Counts are reported in distinct-tool / distinct-route-class units."""
    g = build(findings)
    nodes = g["nodes"]
    real = set(tools or [])

    def _tool(title):
        t = tool_of(title)
        return t if (t and (not real or t in real)) else None

    def _server_level(i):
        # server-scoped by kind, or the title names no tool at all
        return nodes[i]["kind"] in _SERVER_KINDS or tool_of(nodes[i]["title"]) is None

    def _obj_tool(i):
        n = nodes[i]
        if n["kind"] in _SERVER_KINDS:
            return n["kind"]                       # server-scoped objective, not a tool
        # tool-scoped objective: trust the exploit finding's own tool reference — do NOT gate on the
        # enumerated `tools` list, which can be incomplete (hidden / injection-only / rug-pull tools).
        # Gating here previously collapsed distinct un-enumerated tools to one kind slug and flipped
        # the chokepoint verdict; the exploit finding that named the tool is itself proof it is real.
        return tool_of(n["title"]) or n["kind"]

    cp = chokepoints(g, tool_id=_obj_tool)

    uniq_routes = {}
    for i in g["enabled"]:
        n = nodes[i]
        if n["objective"] or not ({TOOL_ACCESS, STEER} & n["provides"]):
            continue
        k = n["kind"]
        rec = uniq_routes.setdefault(k, {"kind": k, "label": _ROUTE_LABEL.get(k, k), "module": n["module"],
                                         "provides": sorted(n["provides"] & {TOOL_ACCESS, STEER, RECON}), "count": 0})
        rec["module"] = min(rec["module"], n["module"])   # deterministic exemplar (not first-seen)
        rec["count"] += 1
    uniq_routes = sorted(uniq_routes.values(), key=lambda r: r["kind"])

    def _finfo(f):
        return {"title": f.get("title", "") or "", "module": f.get("module", "") or "",
                "severity": f.get("severity", "info") or "info", "confirmation": f.get("confirmation", "detected") or "detected",
                "remediation": f.get("remediation", "") or "(no remediation text on this finding)",
                "evidence": (f.get("evidence", "") or "")[:200]}

    chain_by_obj = {c["objective"]: c for c in g["chains"]}
    tool_findings = {}
    for f in findings:
        t = None if f.get("confirmation") in SUPPRESSED else _tool(f.get("title", ""))
        if t:
            tool_findings.setdefault(t, []).append(_finfo(f))

    cands_by_tool = {}
    for i in g["objectives"]:
        n = nodes[i]; c = chain_by_obj.get(i)
        if not c:
            continue
        tool = _obj_tool(i)
        cands_by_tool.setdefault(tool, []).append(
            {"tool": tool, "cap": n["objective"], "cap_label": _CAP_LABEL.get(n["objective"], n["objective"]),
             "proven": c["proven"], "sev": c["severity"], "score": c["score"], "idx": i,
             # a server-scoped objective (secret leak, OAuth/session weakness, memory implant,
             # egress flow) is not owned by one tool — flag it so the UI renders it separately
             # instead of putting a kind-slug in the tool column.
             "server_level": _server_level(i)})
    by_tool = {}
    _sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    # full-field key so two findings that happen to share a title (e.g. "module timed out …"
    # from different modules) still order deterministically — a pure function of the finding SET.
    _fkey = lambda f: (-_sev_rank.get(f["severity"], 0), f["title"], f["module"], f["confirmation"], f["evidence"])
    for tool, cands in cands_by_tool.items():
        # proof beats posture FIRST, then capability rank, then score; then cap + node index as a
        # TOTAL tiebreak so two equal-rank/-score capabilities on one tool resolve deterministically
        # (never by set-iteration order) — graph_model stays a pure function of the finding SET.
        best = max(cands, key=lambda x: (x["proven"], _CAP_RANK.get(x["cap"], 0), x["score"], x["cap"], x["idx"]))
        # attach the ACTUAL finding behind each candidate (by node index), never a by-title
        # lookup — distinct findings can share a title and a title-keyed dict would collapse them.
        fnds = tool_findings.get(tool) or [_finfo(findings[c["idx"]]) for c in cands]
        seen, uniq = set(), []
        for f in sorted(fnds, key=_fkey):
            fk = (f["title"], f["module"], f["evidence"])
            if fk in seen:
                continue
            seen.add(fk); uniq.append(f)
        best["findings"] = uniq
        best.pop("idx", None)
        by_tool[tool] = best
    objectives = sorted(by_tool.values(), key=lambda o: (-o["score"], o["tool"]))

    fix_tools = sorted(cp["fix_objectives"])   # already distinct tool identities (tool_id mapper)

    context = []
    for i in g["enabled"]:
        n = nodes[i]
        if n["objective"] or ({TOOL_ACCESS, STEER} & n["provides"]):
            continue
        context.append({"title": n["title"], "module": n["module"],
                        "provides": sorted(n["provides"]) or ["— nothing"]})
    context.sort(key=lambda c: (c["module"], c["title"]))   # order-independent

    # deterministic remediation: min-cut prescription + per-tool stored fixes
    route_labels = sorted({r["label"] for r in uniq_routes})
    priority_fixes = []
    for o in objectives:
        strong = None
        for f in o["findings"]:
            if strong is None or (f["confirmation"] == "canary-confirmed" and strong["confirmation"] != "canary-confirmed"):
                strong = f
        priority_fixes.append({"tool": o["tool"], "cap_label": o["cap_label"], "sev": o["sev"],
                               "fix": (strong or {}).get("remediation", "")})
    total_obj = len(cp["fix_objectives"])        # distinct objective TOOLS, not finding-nodes
    n_route_classes = len(uniq_routes)           # distinct access-route CLASSES, not route-nodes
    _pl = lambda n: "attack path" if n == 1 else "attack paths"
    if cp["verdict"] == "single-cut":
        b = cp["single"][0]["breaks"]
        presc = (("Single chokepoint: fix %s — it closes all %d %s." % (cp["single"][0]["kind"], total_obj, _pl(total_obj)))
                 if b >= total_obj else
                 ("Partial chokepoint: fixing %s closes %d of %d %s; the other %d are directly reachable — remediate the tools below too."
                  % (cp["single"][0]["kind"], b, total_obj, _pl(total_obj), total_obj - b)))
    elif cp["verdict"] == "no-single-cut":
        presc = ("No single chokepoint: the tools are reachable %d independent way%s (%s). "
                 "Remediate the %d vulnerable tools below, or close every access route."
                 % (n_route_classes, "" if n_route_classes == 1 else "s", ", ".join(route_labels), len(fix_tools)))
    else:
        presc = "No attack path formed — no chain-level remediation needed."
    remediation = {"prescription": presc, "priority_fixes": priority_fixes, "routes": route_labels}

    imp = impacts(g)
    # Report impact breadth as DISTINCT objective TOOLS per capability (not finding-nodes),
    # and only for capabilities that survive per-tool dedup as a shown objective.
    tools_by_cap = {}
    for o in objectives:
        tools_by_cap.setdefault(o["cap"], set()).add(o["tool"])
    imp = [i for i in imp if i["cap"] in tools_by_cap]
    for i in imp:
        i["n"] = len(tools_by_cap[i["cap"]])
    ctx = ["MCPloit attack-graph context — target: %s" % target,
           "Findings: %d (%d not part of any attack path)." % (len(findings), len(g["non_chaining"])),
           "Access routes (%d): %s." % (len(uniq_routes), ", ".join(route_labels) or "none"),
           "Chokepoint: %s (%d route classes)." % (cp["verdict"], n_route_classes), "Objectives:"]
    for o in objectives:
        mods = ", ".join(sorted({f["module"] for f in o["findings"]}))
        ctx.append("  - %s: %s [%s%s] backed by %s" % (o["tool"], o["cap_label"], o["sev"],
                   ", PROVEN" if o["proven"] else "", mods))
    ctx.append("Impact: " + ("; ".join(i["impact"] for i in imp) if imp else "none"))
    ctx.append("Remediation: " + presc)
    ai_context = "\n".join(ctx)

    return {"target": target, "n_findings": len(findings), "n_nonchaining": len(g["non_chaining"]),
            "context": context,
            "nonchaining": sorted(({"title": f.get("title", "") or "", "module": f.get("module", "") or ""} for f in g["non_chaining"]),
                                  key=lambda x: (x["module"], x["title"])),   # order-independent
            "routes": uniq_routes, "objectives": objectives, "impacts": imp,
            "remediation": remediation, "ai_context": ai_context,
            "chokepoint": {"verdict": cp["verdict"], "n_routes": n_route_classes, "n_objectives": total_obj,
                           "single": [{"kind": s["kind"], "breaks": s["breaks"]} for s in cp["single"]],
                           "fix_tools": fix_tools, "n_fix": len(fix_tools)}}


# ---- renderers: so the CLI and the HTML report show the SAME monotonic model as the web UI ----
def model_from_result(result):
    """Build the graph model from a ScanResult whose findings/endpoints may be dataclass
    objects (CLI) or plain dicts (web report path). Guarantees the CLI, the HTML report and
    the web UI all render one attack-graph model — never the retired co-occurrence one."""
    def _g(o, k, d=None):
        return o.get(k, d) if isinstance(o, dict) else getattr(o, k, d)
    findings = []
    for f in (_g(result, "findings", []) or []):
        if isinstance(f, dict):
            findings.append(f)
        else:
            sev = _g(f, "severity", "info")
            findings.append({"module": _g(f, "module", ""), "title": _g(f, "title", ""),
                             "severity": getattr(sev, "value", sev), "target": _g(f, "target", "") or "",
                             "confirmation": _g(f, "confirmation", "detected"),
                             "remediation": _g(f, "remediation", "") or "", "evidence": _g(f, "evidence", "") or ""})
    tools = set()
    for ep in (_g(result, "endpoints", []) or []):
        for t in (_g(ep, "tools", []) or []):
            n = _g(t, "name", None)
            if n:
                tools.add(n)
    return graph_model(_g(result, "target", "") or "", findings, tools=tools or None)


def to_text(model):
    """Terminal rendering of the attack-graph model (CLI `graph` default format)."""
    out = ["MCPloit attack graph — target: %s" % (model["target"] or "?"),
           "  findings: %d (%d not part of any attack path)" % (model["n_findings"], model["n_nonchaining"])]
    if not model["objectives"]:
        out.append("  no proven attack path — findings do not chain into an objective")
        out.append("  (a risk score reflects finding severity & breadth, not a completed exploit chain)")
        return "\n".join(out)
    routes = model["routes"]
    out.append("  access routes (%d): %s" % (len(routes),
               ", ".join((("%d× " % r["count"]) if r["count"] > 1 else "") + r["label"] for r in routes) or "none"))
    cp = model["chokepoint"]
    out.append("  chokepoint: %s (%d route class%s, %d objective tool%s)"
               % (cp["verdict"], cp["n_routes"], "" if cp["n_routes"] == 1 else "es",
                  cp["n_objectives"], "" if cp["n_objectives"] == 1 else "s"))
    out.append("  objectives:")
    for o in model["objectives"]:
        out.append("    [%-8s] %s%s -> %s (%s)"
                   % (o["sev"], o["tool"], " [server-level]" if o.get("server_level") else "",
                      o["cap_label"], "PROVEN" if o["proven"] else "observed"))
    if model["impacts"]:
        out.append("  impact: " + "; ".join(i["impact"] for i in model["impacts"]))
    out.append("  remediation: " + model["remediation"]["prescription"])
    return "\n".join(out)


def _mm(s):
    """Sanitise a label for a mermaid node — newlines, quotes, brackets, braces and pipes all
    break mermaid syntax, so neutralise every one of them (adversarial tool names in titles)."""
    out = s or ""
    for a, b in (("\n", " "), ("\r", " "), ("\t", " "), ('"', "'"), ("`", "'"),
                 ("[", "("), ("]", ")"), ("{", "("), ("}", ")"), ("|", "/")):
        out = out.replace(a, b)
    return out


def to_mermaid(model):
    """Mermaid rendering of the attack-graph model (CLI `graph --format mermaid`)."""
    lines = ["graph LR", '  ATT["attacker"]']
    if not model["objectives"]:
        lines.append('  ATT --> NONE["no attack path — findings do not chain"]')
        return "\n".join(lines)
    lines += ['  HUB["tool-access"]', "  ATT --> HUB"]
    for i, r in enumerate(model["routes"]):
        lbl = r["label"] + ((" (%d×)" % r["count"]) if r["count"] > 1 else "")
        lines.append('  ATT --> R%d["%s"]' % (i, _mm(lbl)))
        lines.append("  R%d --> HUB" % i)
    imp_id = {}
    for i, im in enumerate(model["impacts"]):
        imp_id[im["cap"]] = "IMP%d" % i
        lines.append('  IMP%d{{"%s"}}' % (i, _mm(im["impact"])))
    for i, o in enumerate(model["objectives"]):
        lines.append('  HUB --> O%d["%s: %s [%s]"]' % (i, _mm(o["tool"]), _mm(o["cap_label"]), o["sev"]))
        if o["cap"] in imp_id:
            lines.append("  O%d --> %s" % (i, imp_id[o["cap"]]))
    return "\n".join(lines)


def to_html_fragment(model):
    """Self-contained HTML card for the standalone report (no external mermaid/CDN)."""
    import html as _html
    e = _html.escape
    if not model["objectives"]:
        return ("<div class='card'><h3>Attack graph</h3><p>No proven attack path — findings do not "
                "chain into an objective. The risk score reflects finding <b>severity &amp; breadth</b> "
                "(posture), not a completed exploit chain.</p></div>")
    cp = model["chokepoint"]
    routes = ", ".join((("%d× " % r["count"]) if r["count"] > 1 else "") + e(r["label"]) for r in model["routes"]) or "none"
    rows = ""
    for o in model["objectives"]:
        status = ("<b style='color:#7f1d1d'>PROVEN</b>" if o["proven"] else "observed")
        sl = " <span style='font-size:11px;color:#64748b'>· server-level</span>" if o.get("server_level") else ""
        rows += ("<tr><td><code>" + e(o["tool"]) + "</code>" + sl + "</td><td>" + e(o["cap_label"])
                 + "</td><td>" + e(o["sev"]) + "</td><td>" + status + "</td></tr>")
    impacts = "; ".join(e(i["impact"]) for i in model["impacts"]) or "none"
    return ("<div class='card'><h3>Attack graph</h3>"
            "<p><b>Access routes (" + str(len(model["routes"])) + "):</b> " + routes + "</p>"
            "<table class='cov'><tr><td class='fw'>tool / objective</td><td class='fw'>capability</td>"
            "<td class='fw'>severity</td><td class='fw'>status</td></tr>" + rows + "</table>"
            "<p><b>Impact:</b> " + impacts + "</p>"
            "<p><b>Chokepoint:</b> " + e(cp["verdict"]) + " — " + str(cp["n_routes"]) + " route class(es), "
            + str(cp["n_objectives"]) + " objective tool(s)</p>"
            "<p><b>Remediation:</b> " + e(model["remediation"]["prescription"]) + "</p></div>")
