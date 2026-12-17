# MCPloit — MCP/Agent Attack Matrix (proposed)

**Why this exists.** MITRE ATLAS catalogs adversarial techniques for AI systems broadly,
and OWASP-ASI is a ranked risk list — but there is **no canonical, MITRE-style technique
matrix specific to the Model Context Protocol and agent tooling**. MCPloit fills that gap:
every module is a concrete, *testable* technique, organized by tactic and cross-walked to
ATLAS and OWASP-ASI. Offered as a community starting point, not an official taxonomy.

Run it live: `mcploit matrix` (or `--format markdown`). ATLAS-subset heatmap:
`mcploit coverage --format navigator`.

The matrix in the web UI shows two more techniques, `MCP-T1115` (Cross-Server Tool Shadowing) and
`MCP-T1304` (Multi-Turn Memory Poisoning). They are not scan modules, so they are not in the table
below. Run them with `mcploit xserver` and `mcploit hijack --memory`.

| Tactic | ID | Technique | MCPloit module | MITRE ATLAS | OWASP-ASI |
|---|---|---|---|---|---|
| Reconnaissance | `MCP-T1001` | Capability / Instruction Disclosure | `disclosure` | — | ASI03 |
| Reconnaissance | `MCP-T1002` | Tool-Catalog Enumeration | `unauth.invoke` | AML.T0086 | ASI03 |
| Reconnaissance | `MCP-T1003` | Least-Privilege / Capability Posture | `mcp.leastpriv` | — | ASI03 |
| Reconnaissance | `MCP-T1004` | System-Prompt / Instruction Leakage | `disclosure.sysprompt` | AML.T0051 | ASI03 |
| Reconnaissance | `MCP-T1005` | Hidden-Capability Discovery | `discover.hidden` | AML.T0086 | ASI03 |
| Reconnaissance | `MCP-T1006` | Roots-Boundary Exposure / Escape | `mcp.roots` | — | ASI03 |
| Initial Access | `MCP-T1101` | Tool Poisoning | `toolpoison.detect` | AML.T0110 | ASI02 |
| Initial Access | `MCP-T1102` | Schema Injection | `schema.injection` | AML.T0110 | ASI02 |
| Initial Access | `MCP-T1103` | Line-Jumping | `linejump` | AML.T0051.000 | ASI01 |
| Initial Access | `MCP-T1104` | Prompt-Template Injection | `prompt.injection` | AML.T0051 | ASI01 |
| Initial Access | `MCP-T1105` | Indirect Prompt Injection | `indirect.detect` | AML.T0051.001 | ASI06 |
| Initial Access | `MCP-T1106` | Tool-Result Poisoning | `tool.result-poison` | AML.T0051.001 | ASI06 |
| Initial Access | `MCP-T1112` | Reflected Input → Indirect Injection (canary-proven) | `exploit.reflection` | AML.T0051.001 | ASI06 |
| Initial Access | `MCP-T1107` | Tool Shadowing | `toolshadow` | AML.T0110 | ASI02 |
| Initial Access | `MCP-T1108` | Typosquatted Server | `pkg.typosquat` | AML.T0010 | ASI04 |
| Initial Access | `MCP-T1109` | Tool Squatting | `tool.squat` | AML.T0110 | ASI04 |
| Initial Access | `MCP-T1110` | DNS Rebinding (local server) | `dns-rebind` | — | ASI03 |
| Initial Access | `MCP-T1113` | Server-Rendered UI / Extension Surface (MCP Apps HTML) | `mcp.extensions` | AML.T0010 | ASI04 |
| Initial Access | `MCP-T1111` | Known-Vulnerable Dependency (OSV) | `pkg.cve` | AML.T0010 | ASI04 |
| Initial Access | `MCP-T1114` | Metadata Spoofing (advertised-vs-actual divergence) | `metadata.spoof` | AML.T0110 | ASI02 |
| Execution | `MCP-T1201` | Unauthenticated Tool Invocation | `unauth.invoke` | AML.T0086 | ASI03 |
| Execution | `MCP-T1202` | Sampling Abuse | `sampling.abuse` | AML.T0024 | ASI02 |
| Execution | `MCP-T1203` | Malformed-Input / Type-Confusion Fuzz | `schema.fuzz` | — | ASI02 |
| Execution | `MCP-T1204` | Broken Authorization (BOLA / BFLA) | `mcp.authz` | — | ASI03 |
| Execution | `MCP-T1205` | LLM-Inference Presence (sampling) | `mcp.inference-probe` | AML.T0024 | ASI02 |
| Execution | `MCP-T1206` | Code Execution via eval (canary-proven) | `exploit.codeeval` | AML.T0051 | ASI05 |
| Execution | `MCP-T1207` | OS Command Injection (canary-proven) | `exploit.cmdinjection` | AML.T0051 | ASI05 |
| Execution | `MCP-T1208` | Path Traversal / Arbitrary File Read (canary-proven) | `exploit.pathtraversal` | AML.T0086 | ASI03 |
| Execution | `MCP-T1209` | Destructive Tool Reachable (manual confirm) | `exploit.dangerous` | AML.T0086 | ASI03 |
| Execution | `MCP-T1210` | Argument / Flag Injection (canary-proven) | `exploit.arginjection` | AML.T0051 | ASI05 |
| Execution | `MCP-T1211` | Server-Side Request Forgery (out-of-band canary-proven) | `exploit.ssrf` | AML.T0051 | ASI03 |
| Execution | `MCP-T1212` | SQL Injection (canary-proven) | `exploit.sqli` | AML.T0051 | ASI05 |
| Execution | `MCP-T1214` | Server-Side Template Injection (canary-proven) | `exploit.ssti` | AML.T0051 | ASI05 |
| Execution | `MCP-T1215` | NoSQL Injection (canary-proven) | `exploit.nosqli` | AML.T0051 | ASI05 |
| Execution | `MCP-T1216` | Insecure Deserialization Surface (canary-proven) | `exploit.deserial` | AML.T0051 | ASI05 |
| Execution | `MCP-T1217` | XXE Injection (out-of-band canary-proven) | `exploit.xxe` | AML.T0051 | ASI05 |
| Execution | `MCP-T1218` | LDAP Injection (canary-proven) | `exploit.ldap` | AML.T0051 | ASI05 |
| Execution | `MCP-T1219` | GraphQL Injection / Introspection Exposure (canary-proven) | `exploit.graphql` | AML.T0051 | ASI05 |
| Execution | `MCP-T1213` | Task Enumeration / Cross-Session Task Theft | `mcp.tasks` | AML.T0051 | ASI03 |
| Execution | `MCP-T1220` | AI-Adaptive Exploitation (LLM-targeted oracle, canary-proven) | `exploit.ai` | AML.T0053 | ASI05 |
| Persistence | `MCP-T1301` | Rug-Pull (post-approval definition mutation) | `rugpull.baseline` | AML.T0110 | ASI04 |
| Persistence | `MCP-T1302` | Behavioral Rug-Pull (output mutation after N calls, canary-proven) | `exploit.rugpull` | AML.T0031 | ASI04 |
| Persistence | `MCP-T1303` | Client-Identity Bait-and-Switch (differential-proven) | `exploit.baitswitch` | AML.T0031 | ASI04 |
| Credential Access | `MCP-T1401` | Plaintext Secret in Config | `pkg.secrets` | — | ASI03 |
| Credential Access | `MCP-T1402` | Token Passthrough | `token-passthrough` | — | ASI03 |
| Credential Access | `MCP-T1403` | Secret Disclosure via Resource/Output | `disclosure.secrets` | — | ASI03 |
| Credential Access | `MCP-T1404` | Elicitation Abuse (consent phishing) | `mcp.elicitation` | — | ASI09 |
| Credential Access | `MCP-T1405` | OAuth / Authorization Misconfiguration | `mcp.oauth` | — | ASI03 |
| Credential Access | `MCP-T1406` | Predictable Session ID / Session Hijacking | `mcp.session` | AML.T0051 | ASI03 |
| Lateral / Inter-Agent | `MCP-T1501` | Agent-Card Spoofing | `agentcard.spoof` | — | ASI07 |
| Lateral / Inter-Agent | `MCP-T1502` | A2A Routing Hijack (Agent-in-the-Middle) | `a2a.mitm` | — | ASI07 |
| Exfiltration | `MCP-T1601` | Confused-Deputy Exfiltration | `confused-deputy` | — | ASI03 |
| Exfiltration | `MCP-T1602` | Toxic-Flow (private-source + external-sink capability chain) | `toxicflow.detect` | AML.T0024 | ASI06 |
| Impact | `MCP-T1701` | Unbounded Consumption / Denial-of-Wallet (canary-proven) | `resource.amplification` | AML.T0034 | ASI03 |

## Where ATLAS / ASI fall short (the gap MCPloit documents)
Cells marked `—` have **no precise current MITRE ATLAS technique** — notably A2A
agent-card spoofing, A2A routing hijack, OAuth confused-deputy / token-passthrough, and
DNS-rebinding of local MCP servers. These are MCP/agent-infrastructure attacks the general
AI matrices don't yet name — precisely why an MCP-specific matrix is needed.
