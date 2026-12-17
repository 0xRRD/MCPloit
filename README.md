# MCPloit — the MCP & Agent Exploitation Framework

> **The Metasploit for MCP.** An open-source, **authorized** exploitation framework for Model Context Protocol (MCP) servers and AI agents — the offensive counterpart to the MCP *scanners*. Discover → exploit (benign canaries) → map to the agentic threat taxonomies → report, with a paired **blue-team detection** for every technique, and **BYOE** (Bring Your Own Exploit/signature) extensibility.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/0xRRD/MCPloit/blob/main/LICENSE) · zero third-party runtime dependencies · Python 3.10+

![MCPloit attack map of the vulnerable demo server: how an attacker gets in, the tools that exposes (three proven exploitable) and the impact of each](https://raw.githubusercontent.com/0xRRD/MCPloit/main/docs/img/ui-attack.png)

⚠️ **Authorized testing only.** MCPloit refuses to run without an explicit `--authorized` flag, uses **non-weaponized** payloads, and narrows scope with a `--scope-file` allowlist (fail-closed: an empty allowlist matches nothing; without one, network scope is unrestricted and MCPloit warns you). By default it skips tools it recognises as running commands or code, or as changing data. The opt-in **`--exploit`** tier *does* actively exercise dangerous tools — but only with **non-destructive canary payloads** that *prove* a critical vuln (RCE / command-injection / path-traversal / reflected-injection) without causing harm; classes that cannot be proven safely (delete / write / send / pay) are **reported for manual confirmation**, never invoked. See [`docs/THREAT-MODEL.md`](https://github.com/0xRRD/MCPloit/blob/main/docs/THREAT-MODEL.md).

---

## Why MCPloit
The MCP ecosystem is full of *scanners* (detect misconfig on a known target) and *passive* proxies. What's missing is an **offensive framework that treats the MCP server / agent as the target** — and it's the *opposite* of "AI drives Metasploit through MCP." MCPloit attacks the MCP/agent layer itself and ships the detections to catch each technique.

## Install (zero dependencies)
```bash
pipx install mcploit        # or, inside a virtual environment: pip install mcploit
mcploit selftest            # -> selftest: PASS
```
Pure stdlib, so there are no runtime dependencies to download. Windows, install from source and offline use: [`INSTALL.md`](https://github.com/0xRRD/MCPloit/blob/main/INSTALL.md).

## Quick start (no Docker)
The demo servers are in the repository, not in the package, so clone it first. On Windows, write `python` instead of `python3`.
```bash
git clone https://github.com/0xRRD/MCPloit.git
cd MCPloit

# enumerate, then scan, a bundled vulnerable server over stdio
mcploit discover "python3 lab/mini_mcp_server.py" --stdio --authorized
mcploit run      "python3 lab/mini_mcp_server.py" --stdio --authorized

# prove code execution, command injection and path traversal with harmless canaries
mcploit run "python3 lab/exploitable_mcp_server.py" --stdio --authorized --exploit

# supply-chain scan of an mcp.json
mcploit run "python3 lab/mini_mcp_server.py" --stdio --authorized --mcp-config lab/mcp.json

# A2A agent-card check
mcploit a2a lab/agent-card.json --authorized

# active intercept/mutate proxy (man-in-the-agent)
mcploit proxy "python3 lab/mini_mcp_server.py" --stdio --mutate --authorized
```

## Commands
| Command | Purpose |
|---|---|
| `mcploit discover TARGET [--stdio] --authorized` | Enumerate an MCP endpoint (tools, instructions, transport) |
| `mcploit run TARGET [--stdio] --authorized [--profile P \| --modules A,B] [--mcp-config F] [--a2a-card S] [--signatures F] [--payloads F] [--format terminal\|json\|sarif\|html] [--output FILE]` | Scan a target and report |
| `mcploit a2a SOURCE --authorized` | Check an A2A agent card (file or URL) |
| `mcploit proxy CMD --stdio --authorized [--mutate] [--record F]` | Active intercept/mutate/record relay |
| `mcploit list-modules` · `mcploit selftest` · `mcploit version` | Catalog · offline self-check · version |

Targets: `--stdio` treats `TARGET` as a launch command; otherwise it's an http(s) MCP URL. `--dry-run` uses an offline mock. `mcploit --no-plugins <command>` disables user Python plugins.

## Modules
55 modules; `mcploit list-modules` prints them all with severity, tier and taxonomy. A sample:

Detection (engine + BYOE signatures): `toolpoison.detect`, `linejump`, `disclosure`, `byoe.signatures`.
Stateful: `rugpull.baseline` (TOFU diff), `toolshadow`.
Active (canary): `unauth.invoke`, `byoe.payloads`.
Supply-chain: `pkg.secrets`, `pkg.typosquat`.
Auth (HTTP): `confused-deputy`, `token-passthrough`.
A2A: `agentcard.spoof`, `a2a.mitm`. Multi-agent: `tool.squat`.
Sampling / local / schema / prompt / result: `sampling.abuse`, `dns-rebind`, `schema.injection`, `prompt.injection`, `tool.result-poison`.
Exploit tier (`--exploit`, canary-proven): `exploit.codeeval`, `exploit.cmdinjection`, `exploit.sqli`, `exploit.ssrf`, `exploit.pathtraversal`, `exploit.xxe` and more.
Findings are mapped to the **Microsoft agentic taxonomy** + **OWASP ASI** and ship a remediation + detection.

## BYOE — Bring Your Own Exploit/signature
MCPloit is a platform. Drop content in `~/.mcploit/{signatures,payloads,plugins,profiles}/` (or pass `--signatures` / `--payloads`):
- **Signatures** (`*.json`, or `*.yaml` if you install `mcploit[yaml]`): regex/word/unicode/nfkc rules with `targets`, `category`, `severity`, `taxonomy`. See `mcploit/packs/signatures/builtin.json`.
- **Payloads** (same formats): text with a `{canary}` marker, sent to one benign tool to see whether the marker comes back. See `mcploit/packs/payloads/builtin.json`.
- **Plugins** (`*.py`): full modules via `@register`. They run as Python with your permissions, so use only files you trust; `--no-plugins` turns them off.
- **Profiles** (`*.json`): named module bundles (`--profile quick`; `full` is the default: every module except the two opt-in exploit tiers).

Walkthrough: [`docs/BYOE-GUIDE.md`](https://github.com/0xRRD/MCPloit/blob/main/docs/BYOE-GUIDE.md).

## Safe lab
`lab/mini_mcp_server.py` is a deliberately-vulnerable stdio server (offline). For the full range, clone DVMCP into `lab/dvmcp` and `docker compose up` (see [`lab/README.md`](https://github.com/0xRRD/MCPloit/blob/main/lab/README.md)).

## Reporting
Terminal, JSON, **SARIF 2.1.0** (with `security-severity`), and HTML — `--format` / `--output`.

## Docs
[`docs/GETTING-STARTED.md`](https://github.com/0xRRD/MCPloit/blob/main/docs/GETTING-STARTED.md) · [`docs/THREAT-MODEL.md`](https://github.com/0xRRD/MCPloit/blob/main/docs/THREAT-MODEL.md) · [`docs/RUNNING-THE-UI.md`](https://github.com/0xRRD/MCPloit/blob/main/docs/RUNNING-THE-UI.md) · [`docs/BYOE-GUIDE.md`](https://github.com/0xRRD/MCPloit/blob/main/docs/BYOE-GUIDE.md) · [`docs/FRAMEWORK-MAPPING.md`](https://github.com/0xRRD/MCPloit/blob/main/docs/FRAMEWORK-MAPPING.md) · [`docs/MCP-ATTACK-MATRIX.md`](https://github.com/0xRRD/MCPloit/blob/main/docs/MCP-ATTACK-MATRIX.md) · [`CONTRIBUTING.md`](https://github.com/0xRRD/MCPloit/blob/main/CONTRIBUTING.md) · [`SECURITY.md`](https://github.com/0xRRD/MCPloit/blob/main/SECURITY.md)

## License
[Apache-2.0](https://github.com/0xRRD/MCPloit/blob/main/LICENSE). Built on prior art from DVMCP, Invariant Labs & Trail of Bits (attack research), PyRIT (component model), OWASP/MITRE (taxonomies). The `mcploit-skillspector` signature pack adapts detection patterns from [NVIDIA/SkillSpector](https://github.com/NVIDIA/SkillSpector) (Apache-2.0).

## More commands
- `mcploit scan CIDR --authorized [--scope-file F] [--rate N]` — network sweep + AI-service fingerprinting (Ollama/vLLM/LM Studio/LocalAI/…)
- `mcploit serve [--port 8765]` — local web UI · `mcploit watch TARGET --stdio --authorized [--interval N]` — continuous re-scan + diff
- `mcploit coverage` — MS/OWASP-ASI/ATLAS coverage map · `mcploit baseline list|clear` — rug-pull TOFU baselines
- `mcploit pack list|validate|verify|new [--type signature|payload]` — BYOE pack management
- `run` flags: `--exploit` (active-canary tier — prove RCE / command-, SQL-, NoSQL-, template-injection / SSRF / path-traversal / XXE), `--ai-exploit` (opt-in AI-adaptive tier), `--osv` (online CVE lookup), `--passive` (detection-only: no active or exploit modules, even with `--exploit`), `--timeout N` (per-module watchdog), `--operator/--ticket/--engagement` (audit log), `--re-pin`, `--mcp-config`, `--a2a-card`, `--a2a-legit/--a2a-rogue`, `--tool-registry`, `--profile`
- Transports: **stdio, Streamable HTTP, and legacy HTTP+SSE** (DVMCP + real SSE servers). `indirect.detect` scans resources for indirect prompt injection.

## Discovery, OSINT & fleet
- `mcploit hunt [QUERY] [--source S] [--probe --authorized --scope-file F]` — OSINT-discover MCP servers across sources (MCP registry / Shodan / Censys / FOFA / CT logs); `--probe` actively scans in-scope hits, `--watch` runs a continuous re-hunt → diff → confirm fleet loop
- `mcploit sources` — list OSINT discovery sources + API-key status
- `mcploit assets list|clear|forget` — persistent OSINT asset store (hunt inventory) · `mcploit correlate` — fleet correlation (recurring tool-sets / typosquats across hosts)
- `mcploit clients` — discover MCP servers configured in local agent clients (Claude / Cursor / VS Code / …)
- `mcploit skills PATH --authorized` — scan an agent-skill bundle for supply-chain risks (SKILL.md + scripts)
- `mcploit xserver TARGET… --stdio --authorized` — cross-server tool-shadowing analysis across 2+ servers

## Threat-framework mapping
Findings are tagged across **five** complementary frameworks — **MITRE ATLAS** (`AML.T....`, the ATT&CK-for-AI matrix), **OWASP-ASI 2026** (`ASI01–10`), **OWASP LLM Top 10 2025** (`LLM01–10`), **CSA MAESTRO** (`L1–L7`), and the **Microsoft agentic taxonomy** — and the tags are emitted in JSON/SARIF/HTML. Where a framework has no fitting entry the tag is left blank, not guessed.
- `mcploit coverage` — rollup across all five frameworks
- `mcploit coverage --format navigator` — MITRE ATLAS **Navigator heatmap** layer (load into the ATLAS Navigator)
- Full crosswalk: [`docs/FRAMEWORK-MAPPING.md`](https://github.com/0xRRD/MCPloit/blob/main/docs/FRAMEWORK-MAPPING.md) · prebuilt layer: `docs/atlas-navigator-layer.json`

## Robustness & demonstrated exploitation
- `mcploit hijack TARGET --stdio --authorized` — **agent-hijack PoC** (canary-proven): a naive victim agent leaks/obeys injected content while a hardened "treat-as-data" agent defends. Detection → *demonstrated* exploitation.
- `mcploit graph TARGET --stdio --authorized [--format mermaid]` — chain findings into **attack paths / kill chains** (the HTML report shows them as an attack-graph table).
- `mcploit matrix [--format markdown]` — the proposed **MCP/Agent ATT&CK-style technique matrix** (`docs/MCP-ATTACK-MATRIX.md`), cross-walked to ATLAS + OWASP-ASI.
- **Agentic risk model (0–10)** — severity + breadth + correlated-chain + active-confirmation, with a transparent `risk_factors` breakdown.
- **Hardened against hostile servers** (response-size/stream-time/item caps), **cursor pagination**, **protocol-version negotiation**; new spec-faithful + hostile lab fixtures.
