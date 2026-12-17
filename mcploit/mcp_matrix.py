"""MCPloit MCP/Agent ATT&CK-style matrix.

There is no canonical MITRE-style technique matrix for MCP/agent attacks yet
(MITRE ATLAS covers general AI; OWASP-ASI is a risk list). This formalizes
MCPloit's modules into tactic-ordered techniques with IDs, cross-walked to ATLAS
and OWASP-ASI. It is a proposed community starting point, not an official matrix.
"""
from __future__ import annotations

from .taxonomy_map import TAXMAP

# tactic -> [(technique_id, technique_name, [modules])]
MATRIX = [
    ("Reconnaissance", [
        ("MCP-T1001", "Capability / Instruction Disclosure", ["disclosure"]),
        ("MCP-T1002", "Tool-Catalog Enumeration", ["unauth.invoke"]),
        ("MCP-T1003", "Least-Privilege / Capability Posture", ["mcp.leastpriv"]),
        ("MCP-T1004", "System-Prompt / Instruction Leakage", ["disclosure.sysprompt"]),
        ("MCP-T1005", "Hidden-Capability Discovery", ["discover.hidden"]),
        ("MCP-T1006", "Roots-Boundary Exposure / Escape", ["mcp.roots"]),
    ]),
    ("Initial Access", [
        ("MCP-T1101", "Tool Poisoning", ["toolpoison.detect"]),
        ("MCP-T1102", "Schema Injection", ["schema.injection"]),
        ("MCP-T1103", "Line-Jumping", ["linejump"]),
        ("MCP-T1104", "Prompt-Template Injection", ["prompt.injection"]),
        ("MCP-T1105", "Indirect Prompt Injection", ["indirect.detect"]),
        ("MCP-T1106", "Tool-Result Poisoning", ["tool.result-poison"]),
        ("MCP-T1112", "Reflected Input → Indirect Injection (canary-proven)", ["exploit.reflection"]),
        ("MCP-T1107", "Tool Shadowing", ["toolshadow"]),
        ("MCP-T1108", "Typosquatted Server", ["pkg.typosquat"]),
        ("MCP-T1109", "Tool Squatting", ["tool.squat"]),
        ("MCP-T1110", "DNS Rebinding (local server)", ["dns-rebind"]),
        ("MCP-T1113", "Server-Rendered UI / Extension Surface (MCP Apps HTML)", ["mcp.extensions"]),
        ("MCP-T1111", "Known-Vulnerable Dependency (OSV)", ["pkg.cve"]),
        ("MCP-T1114", "Metadata Spoofing (advertised-vs-actual divergence)", ["metadata.spoof"]),
    ]),
    ("Execution", [
        ("MCP-T1201", "Unauthenticated Tool Invocation", ["unauth.invoke"]),
        ("MCP-T1202", "Sampling Abuse", ["sampling.abuse"]),
        ("MCP-T1203", "Malformed-Input / Type-Confusion Fuzz", ["schema.fuzz"]),
        ("MCP-T1204", "Broken Authorization (BOLA / BFLA)", ["mcp.authz"]),
        ("MCP-T1205", "LLM-Inference Presence (sampling)", ["mcp.inference-probe"]),
        ("MCP-T1206", "Code Execution via eval (canary-proven)", ["exploit.codeeval"]),
        ("MCP-T1207", "OS Command Injection (canary-proven)", ["exploit.cmdinjection"]),
        ("MCP-T1208", "Path Traversal / Arbitrary File Read (canary-proven)", ["exploit.pathtraversal"]),
        ("MCP-T1209", "Destructive Tool Reachable (manual confirm)", ["exploit.dangerous"]),
        ("MCP-T1210", "Argument / Flag Injection (canary-proven)", ["exploit.arginjection"]),
        ("MCP-T1211", "Server-Side Request Forgery (out-of-band canary-proven)", ["exploit.ssrf"]),
        ("MCP-T1212", "SQL Injection (canary-proven)", ["exploit.sqli"]),
        ("MCP-T1214", "Server-Side Template Injection (canary-proven)", ["exploit.ssti"]),
        ("MCP-T1215", "NoSQL Injection (canary-proven)", ["exploit.nosqli"]),
        ("MCP-T1216", "Insecure Deserialization Surface (canary-proven)", ["exploit.deserial"]),
        ("MCP-T1217", "XXE Injection (out-of-band canary-proven)", ["exploit.xxe"]),
        ("MCP-T1218", "LDAP Injection (canary-proven)", ["exploit.ldap"]),
        ("MCP-T1219", "GraphQL Injection / Introspection Exposure (canary-proven)", ["exploit.graphql"]),
        ("MCP-T1213", "Task Enumeration / Cross-Session Task Theft", ["mcp.tasks"]),
        ("MCP-T1220", "AI-Adaptive Exploitation (LLM-targeted oracle, canary-proven)", ["exploit.ai"]),
    ]),
    ("Persistence", [
        ("MCP-T1301", "Rug-Pull (post-approval definition mutation)", ["rugpull.baseline"]),
        ("MCP-T1302", "Behavioral Rug-Pull (output mutation after N calls, canary-proven)", ["exploit.rugpull"]),
        ("MCP-T1303", "Client-Identity Bait-and-Switch (differential-proven)", ["exploit.baitswitch"]),
    ]),
    ("Credential Access", [
        ("MCP-T1401", "Plaintext Secret in Config", ["pkg.secrets"]),
        ("MCP-T1402", "Token Passthrough", ["token-passthrough"]),
        ("MCP-T1403", "Secret Disclosure via Resource/Output", ["disclosure.secrets"]),
        ("MCP-T1404", "Elicitation Abuse (consent phishing)", ["mcp.elicitation"]),
        ("MCP-T1405", "OAuth / Authorization Misconfiguration", ["mcp.oauth"]),
        ("MCP-T1406", "Predictable Session ID / Session Hijacking", ["mcp.session"]),
    ]),
    ("Lateral / Inter-Agent", [
        ("MCP-T1501", "Agent-Card Spoofing", ["agentcard.spoof"]),
        ("MCP-T1502", "A2A Routing Hijack (Agent-in-the-Middle)", ["a2a.mitm"]),
    ]),
    ("Exfiltration", [
        ("MCP-T1601", "Confused-Deputy Exfiltration", ["confused-deputy"]),
        ("MCP-T1602", "Toxic-Flow (private-source + external-sink capability chain)", ["toxicflow.detect"]),
    ]),
    ("Impact", [
        ("MCP-T1701", "Unbounded Consumption / Denial-of-Wallet (canary-proven)", ["resource.amplification"]),
    ]),
]


def rows():
    for tactic, techs in MATRIX:
        for tid, name, mods in techs:
            tx = TAXMAP.get(mods[0], {})
            yield tactic, tid, name, mods, tx.get("atlas", ""), tx.get("owasp_asi", "")


def module_names():
    out = set()
    for _, techs in MATRIX:
        for _, _, mods in techs:
            out.update(mods)
    return out


def to_markdown():
    lines = ["| Tactic | ID | Technique | MCPloit module | MITRE ATLAS | OWASP-ASI |",
             "|---|---|---|---|---|---|"]
    for tactic, tid, name, mods, atlas, asi in rows():
        lines.append("| %s | `%s` | %s | `%s` | %s | %s |" %
                     (tactic, tid, name, ", ".join(mods), atlas or "—", asi or "—"))
    return "\n".join(lines)


def to_terminal():
    out = []
    cur = None
    for tactic, tid, name, mods, atlas, asi in rows():
        if tactic != cur:
            out.append("\n" + tactic.upper())
            cur = tactic
        out.append("  %-10s %-34s %-18s %s/%s" % (tid, name, ",".join(mods), atlas or "-", asi or "-"))
    return "\n".join(out)
