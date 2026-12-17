# Getting started

This walks you from install to scanning your own MCP server and reading the results. It assumes you can run `mcploit` (see [`INSTALL.md`](../INSTALL.md)).

> **Authorized testing only.** Only scan servers you own or have written permission to test. Every command that scans a target requires `--authorized`; the local web UI also lets you scan `stdio` servers you launch yourself.

## 1. Verify the install

```bash
mcploit selftest      # -> selftest: PASS (modules, rules, ...)
mcploit version
```

## 2. Your first scan

If you don't have a target handy, use the deliberately-vulnerable servers in the repository's `lab/` folder and scan one:

```bash
git clone https://github.com/0xRRD/MCPloit.git
cd MCPloit
mcploit run "python3 lab/mini_mcp_server.py" --stdio --authorized --summary
```

You'll get a risk report card: a grade, a 0–10 score, severity counts, and the top findings.

## 3. Scan your own server

MCPloit scans whatever target you give it. There are two transports:

**A stdio server** — give the launch command and add `--stdio`:

```bash
mcploit run "python3 my_server.py" --stdio --authorized --summary
mcploit run "node build/index.js" --stdio --authorized --summary
```

**An HTTP / SSE server** — give the URL (no `--stdio`):

```bash
mcploit run "https://my-mcp-server.example.com/sse" --authorized --scope-file scope.txt --summary
```

`--scope-file` is an allowlist for network targets, with one host, CIDR or URL per line. A host or URL entry allows that whole host: every port and path, and its subdomains. Without the file any host is allowed, and MCPloit warns you. Stdio targets don't need it. On Windows, network (HTTP/SSE) scans can take a few minutes — some active modules wait out per-connection TCP timeouts, so it hasn't hung. Use `discover` if you just want to enumerate.

If a path in a launch command contains spaces, wrap it in single quotes inside the command: `mcploit run "python3 '/srv/my servers/server.py'" --stdio --authorized`. This works in bash, cmd.exe and PowerShell.

Useful flags:

- `--profile quick` — a small, fast, passive module set. `passive` runs every read-only check. Leave the flag out (or use `full`) to run everything except the exploit tiers.
- `--modules linejump,unauth.invoke` — run only the modules you name (`mcploit list-modules` shows them). An unknown name stops the run with an error. So does a list in which every module is switched off, because an empty scan would look like a clean target.
- `--passive` — detection only. Active and exploit modules never run, even with `--exploit`. The same is true of `--dry-run`, which scans a built-in mock instead of your target.
- `--exploit` — turn on the active-canary tier that *proves* critical vulns (RCE, command/argument injection, SQL/NoSQL/LDAP/GraphQL/template injection, SSRF, path traversal, XXE, unsafe deserialization). Off by default; non-destructive. See [`THREAT-MODEL.md`](THREAT-MODEL.md).
- `--format json|sarif|html --output report.ext` — export a report (SARIF is for code-scanning dashboards and CI).
- `--fail-on high` — exit non-zero if anything at or above `high` is found (for CI). A target that can't be reached also exits non-zero: it is reported as **not tested**, never as clean.

## 4. Read the results

Each finding has four parts:

| Part | Example | Meaning |
|---|---|---|
| **Severity** | `high` | info · low · medium · high · critical |
| **Module** | `disclosure` | which detector fired |
| **Title** | `Sensitive credential-file path referenced` | what it found |
| **Frameworks** | `ASI03` `LLM02` | the threat-framework tags, shown in the web UI and in exported reports (see [`FRAMEWORK-MAPPING.md`](FRAMEWORK-MAPPING.md)) |

In the web UI, the same findings are a filterable table:

![Findings list with severity, module, and framework columns](img/ui-findings.png)

Click any finding to open its full detail: why it's vulnerable, the proof-of-concept evidence, how it was detected, the remediation, the attack-class write-up, and the framework mapping.

![Finding detail drawer: a canary-confirmed critical (eval RCE) with evidence, remediation, and five-framework mapping](img/ui-finding-detail.png)

### The risk score and grade

MCPloit rolls the findings into a single 0–10 risk score (severity + how many tools are affected + whether findings chain together + whether anything was actively confirmed), then maps it to a letter grade:

| Risk score | Grade | Read as |
|---|---|---|
| ≥ 9.0 | **F** | Critical exposure (e.g. leaked credentials, proven RCE) |
| 7.0–8.9 | **D** | High risk |
| 4.0–6.9 | **C** | Moderate |
| 1.0–3.9 | **B** | Low |
| < 1.0 | **A** | Clean |

So a server that leaks an API key and exposes an unauthenticated shell tool lands at F; a well-scoped read-only server lands at A or B.

### Every finding ships a fix and a detection

A finding isn't just a flag. Findings from the built-in checks carry a `remediation` (how to fix it) and a `detection` (how the blue team can catch the technique). Findings from your own packs carry the text you put in the pack.

## 5. The web UI

For a visual view — posture dashboard, findings, attack map, ATT&CK matrix:

```bash
mcploit serve
```

It prints a `http://127.0.0.1:8765/?token=...` URL. Open it and enter your target under **New scan**. To scan an `http(s)://` target from the UI, start it with `mcploit serve --authorized --scope-file <file>`. Network scans need `--authorized`; without a scope file any host is allowed and the UI shows a warning. Details: [`RUNNING-THE-UI.md`](RUNNING-THE-UI.md).

## Next steps

- [`THREAT-MODEL.md`](THREAT-MODEL.md) — what the tool will and won't do, and why it's safe to run.
- [`FRAMEWORK-MAPPING.md`](FRAMEWORK-MAPPING.md) — how findings map to MITRE ATLAS, OWASP-ASI, OWASP LLM Top 10, CSA MAESTRO, and the Microsoft agentic taxonomy.
- [`BYOE-GUIDE.md`](BYOE-GUIDE.md) — extend detection with your own signatures and payloads.
