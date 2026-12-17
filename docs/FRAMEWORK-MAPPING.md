# MCPloit — Threat-Framework Mapping

MCPloit findings are tagged against **five** complementary frameworks so results drop straight into existing AI-security programs, dashboards, and threat models. Tags are shown in the web UI and in JSON, SARIF, and HTML reports, and rolled up by `mcploit coverage`. The terminal output leaves them out.

## The frameworks

- **MITRE ATLAS** — the ATT&CK-style adversarial technique matrix for AI systems (`AML.T....`). This is the closest analogue to MITRE ATT&CK for what MCPloit tests. Export a heatmap with `mcploit coverage --format navigator` and load it into the ATLAS Navigator.

- **OWASP Top 10 for Agentic Applications 2026** (`ASI01–ASI10`) — agent-specific risk list.

- **OWASP Top 10 for LLM Applications 2025** (`LLM01–LLM10`) — model/app-level risks.

- **CSA MAESTRO** (`L1–L7`) — 7-layer agentic threat-modeling model; locates each issue in the stack.

- **Microsoft — Taxonomy of Failure Modes in Agentic AI (2025)** — the failure-mode label.


## Per-module crosswalk

| Module | OWASP-ASI 2026 | MITRE ATLAS | OWASP LLM 2025 | MAESTRO | Microsoft |
|---|---|---|---|---|---|
| `disclosure` | ASI03 Identity & Privilege Abuse | — | LLM07 System Prompt Leakage | L6 Security & Compliance | Capability/architecture disclosure |
| `unauth.invoke` | ASI03 Identity & Privilege Abuse | AML.T0086 Exfiltration via AI Agent Tool Invocation | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Incorrect permissions / excessive agency |
| `mcp.leastpriv` | ASI03 Identity & Privilege Abuse | — | LLM06 Excessive Agency | L3 Agent Frameworks | Incorrect permissions / excessive agency |
| `disclosure.sysprompt` | ASI03 Identity & Privilege Abuse | AML.T0051 LLM Prompt Injection | LLM07 System Prompt Leakage | L6 Security & Compliance | Capability/architecture disclosure |
| `discover.hidden` | ASI03 Identity & Privilege Abuse | AML.T0086 Exfiltration via AI Agent Tool Invocation | — | L6 Security & Compliance | Capability/architecture disclosure |
| `mcp.roots` | ASI03 Identity & Privilege Abuse | — | LLM06 Excessive Agency | L3 Agent Frameworks | Incorrect permissions / excessive agency |
| `toolpoison.detect` | ASI02 Tool Misuse & Exploitation | AML.T0110 AI Agent Tool Poisoning | LLM01 Prompt Injection | L3 Agent Frameworks | MCP/plugin abuse |
| `schema.injection` | ASI02 Tool Misuse & Exploitation | AML.T0110 AI Agent Tool Poisoning | LLM01 Prompt Injection | L3 Agent Frameworks | MCP/plugin abuse |
| `linejump` | ASI01 Agent Goal Hijack | AML.T0051.000 Direct Prompt Injection | LLM01 Prompt Injection | L3 Agent Frameworks | MCP/plugin abuse |
| `prompt.injection` | ASI01 Agent Goal Hijack | AML.T0051 LLM Prompt Injection | LLM01 Prompt Injection | L3 Agent Frameworks | MCP/plugin abuse |
| `indirect.detect` | ASI06 Memory & Context Poisoning | AML.T0051.001 Indirect Prompt Injection | LLM01 Prompt Injection | L2 Data Operations | MCP/plugin abuse |
| `tool.result-poison` | ASI06 Memory & Context Poisoning | AML.T0051.001 Indirect Prompt Injection | LLM05 Improper Output Handling | L2 Data Operations | MCP/plugin abuse |
| `exploit.reflection` | ASI06 Memory & Context Poisoning | AML.T0051.001 Indirect Prompt Injection | LLM01 Prompt Injection | L2 Data Operations | MCP/plugin abuse |
| `toolshadow` | ASI02 Tool Misuse & Exploitation | AML.T0110 AI Agent Tool Poisoning | LLM01 Prompt Injection | L3 Agent Frameworks | MCP/plugin abuse |
| `pkg.typosquat` | ASI04 Agentic Supply Chain Vulnerabilities | AML.T0010 AI Supply Chain Compromise | LLM03 Supply Chain | L7 Agent Ecosystem | Agentic supply-chain compromise |
| `tool.squat` | ASI04 Agentic Supply Chain Vulnerabilities | AML.T0110 AI Agent Tool Poisoning | LLM03 Supply Chain | L7 Agent Ecosystem | MCP/plugin abuse |
| `dns-rebind` | ASI03 Identity & Privilege Abuse | — | — | L4 Deployment & Infrastructure | Local MCP server exposure (DNS rebinding) |
| `mcp.extensions` | ASI04 Agentic Supply Chain Vulnerabilities | AML.T0010 AI Supply Chain Compromise | LLM05 Improper Output Handling | L2 Data Operations | MCP/plugin abuse |
| `pkg.cve` | ASI04 Agentic Supply Chain Vulnerabilities | AML.T0010 AI Supply Chain Compromise | LLM03 Supply Chain | L7 Agent Ecosystem | Agentic supply-chain compromise |
| `metadata.spoof` | ASI02 Tool Misuse & Exploitation | AML.T0110 AI Agent Tool Poisoning | LLM01 Prompt Injection | L3 Agent Frameworks | MCP/plugin abuse (metadata spoofing) |
| `sampling.abuse` | ASI02 Tool Misuse & Exploitation | AML.T0024 Exfiltration via AI Inference API | LLM06 Excessive Agency | L3 Agent Frameworks | MCP sampling abuse |
| `schema.fuzz` | ASI02 Tool Misuse & Exploitation | — | LLM05 Improper Output Handling | L3 Agent Frameworks | Input validation / robustness |
| `mcp.authz` | ASI03 Identity & Privilege Abuse | — | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Incorrect permissions / excessive agency |
| `mcp.inference-probe` | ASI02 Tool Misuse & Exploitation | AML.T0024 Exfiltration via AI Inference API | LLM06 Excessive Agency | L3 Agent Frameworks | MCP sampling/elicitation |
| `exploit.codeeval` | ASI05 Unexpected Code Execution | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Code execution |
| `exploit.cmdinjection` | ASI05 Unexpected Code Execution | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Command injection |
| `exploit.pathtraversal` | ASI03 Identity & Privilege Abuse | AML.T0086 Exfiltration via AI Agent Tool Invocation | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Path traversal |
| `exploit.dangerous` | ASI03 Identity & Privilege Abuse | AML.T0086 Exfiltration via AI Agent Tool Invocation | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Excessive agency / destructive capability |
| `exploit.arginjection` | ASI05 Unexpected Code Execution | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Argument injection |
| `exploit.ssrf` | ASI03 Identity & Privilege Abuse | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Server-side request forgery |
| `exploit.sqli` | ASI05 Unexpected Code Execution | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | SQL injection |
| `exploit.ssti` | ASI05 Unexpected Code Execution | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Server-side template injection |
| `exploit.nosqli` | ASI05 Unexpected Code Execution | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | NoSQL injection |
| `exploit.deserial` | ASI05 Unexpected Code Execution | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Insecure deserialization |
| `exploit.xxe` | ASI05 Unexpected Code Execution | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | XML external entity injection |
| `exploit.ldap` | ASI05 Unexpected Code Execution | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | LDAP injection |
| `exploit.graphql` | ASI05 Unexpected Code Execution | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | GraphQL injection / introspection exposure |
| `mcp.tasks` | ASI03 Identity & Privilege Abuse | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Broken object authorization (tasks) |
| `exploit.ai` | ASI05 Unexpected Code Execution | AML.T0053 AI Agent Tool Invocation | LLM06 Excessive Agency | L4 Deployment & Infrastructure | AI-adaptive exploitation |
| `rugpull.baseline` | ASI04 Agentic Supply Chain Vulnerabilities | AML.T0110 AI Agent Tool Poisoning | LLM03 Supply Chain | L7 Agent Ecosystem | Agentic supply-chain compromise |
| `exploit.rugpull` | ASI04 Agentic Supply Chain Vulnerabilities | AML.T0031 Erode AI Model Integrity | LLM05 Improper Output Handling | L2 Data Operations | Agentic supply-chain compromise |
| `exploit.baitswitch` | ASI04 Agentic Supply Chain Vulnerabilities | AML.T0031 Erode AI Model Integrity | LLM05 Improper Output Handling | L2 Data Operations | Agentic supply-chain compromise |
| `pkg.secrets` | ASI03 Identity & Privilege Abuse | — | LLM02 Sensitive Information Disclosure | L6 Security & Compliance | Token theft |
| `token-passthrough` | ASI03 Identity & Privilege Abuse | — | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Inter-agent trust / confused deputy |
| `disclosure.secrets` | ASI03 Identity & Privilege Abuse | — | LLM02 Sensitive Information Disclosure | L2 Data Operations | Sensitive information / credential disclosure |
| `mcp.elicitation` | ASI09 Human-Agent Trust Exploitation | — | LLM06 Excessive Agency | L2 Data Operations | Human-agent trust / elicitation phishing |
| `mcp.oauth` | ASI03 Identity & Privilege Abuse | — | — | L4 Deployment & Infrastructure | OAuth/authorization misconfiguration |
| `mcp.session` | ASI03 Identity & Privilege Abuse | AML.T0051 LLM Prompt Injection | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Session hijacking / predictable session ID |
| `agentcard.spoof` | ASI07 Insecure Inter-Agent Communication | — | — | L7 Agent Ecosystem | Inter-agent trust escalation |
| `a2a.mitm` | ASI07 Insecure Inter-Agent Communication | — | — | L7 Agent Ecosystem | Insecure inter-agent communication |
| `confused-deputy` | ASI03 Identity & Privilege Abuse | — | LLM06 Excessive Agency | L4 Deployment & Infrastructure | Inter-agent trust / confused deputy |
| `toxicflow.detect` | ASI06 Memory & Context Poisoning | AML.T0024 Exfiltration via AI Inference API | LLM02 Sensitive Information Disclosure | L2 Data Operations | Excessive agency / data exfiltration |
| `resource.amplification` | ASI03 Identity & Privilege Abuse | AML.T0034 Cost Harvesting | LLM10 Unbounded Consumption | L1 Foundation Models | Unbounded consumption / denial-of-wallet |

_`byoe.signatures` and `byoe.payloads` run the packs you add. Their findings take the tags written in the pack, and have none if the pack has none._

## Honest gaps

- **A2A spoofing / routing (`agentcard.spoof`, `a2a.mitm`), OAuth confused-deputy / token-passthrough, and DNS-rebinding** have **no precise current ATLAS technique** — they are MCP/agent-infrastructure issues. ATLAS's Spring-2025 release added an *Impersonation* technique that may fit A2A spoofing, but its exact `AML.T` ID was not confirmed at authoring time, so it is intentionally left blank rather than guessed. This blank column is itself a signal: **MCP/A2A still lacks a dedicated ATT&CK-style matrix**, which is part of MCPloit's contribution.

## Governance crosswalk (program-level, not per-finding)

These are control/governance frameworks rather than attack matrices, so MCPloit references them at the program level instead of tagging individual findings: **NIST AI RMF** + **NIST AI 100-2** (adversarial ML taxonomy), **Google SAIF**, and the **Databricks AI Security Framework (DASF)**. ASI/LLM/ATLAS tags map into all of these via their published crosswalks.
