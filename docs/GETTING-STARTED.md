# Getting started

This walks you from install to scanning your own MCP server and reading the results. It assumes you can run `mcploit` (see [`INSTALL.md`](../INSTALL.md)).

> **Authorized testing only.** Only scan servers you own or have written permission to test. Every command that scans a target requires `--authorized`; the local web UI also lets you scan `stdio` servers you launch yourself.

## 1. Verify the install

```bash
mcploit selftest      # -> selftest: PASS (modules, rules, ...)
mcploit version
```

## 2. Your first scan

If you don't have a target handy, use the deliberately-vulnerable servers bundled under `lab/` and scan one:

```bash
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

`--scope-file` is an allowlist (one host, CIDR, or URL per line) authorizing network targets; stdio targets don't need it. On Windows, network (HTTP/SSE) scans can take a few minutes — some active modules wait out per-connection TCP timeouts, so it hasn't hung. Use `discover` if you just want to enumerate.

Useful flags:

- `--profile quick` — a small, fast, passive module set. Leave it out (or use `full`) to run every module.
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
| **Frameworks** | `ASI03` `LLM02` | the threat-framework tags (see [`FRAMEWORK-MAPPING.md`](FRAMEWORK-MAPPING.md)) |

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

A finding isn't just a flag. Each carries a `remediation` (how to fix it) and a `detection` (a blue-team rule to catch the technique in the wild) — MCPloit is built to hand defenders both halves.

## 5. The web UI

For a visual view — posture dashboard, findings, attack map, ATT&CK matrix:

```bash
mcploit serve
```

It prints a `http://127.0.0.1:8765/?token=...` URL. Open it and enter your target under **New scan**. To scan an `http(s)://` target from the UI, start it with `mcploit serve --authorized --scope-file <file>` (network scans are gated for safety). Details: [`RUNNING-THE-UI.md`](RUNNING-THE-UI.md).

## Next steps

- [`THREAT-MODEL.md`](THREAT-MODEL.md) — what the tool will and won't do, and why it's safe to run.
- [`FRAMEWORK-MAPPING.md`](FRAMEWORK-MAPPING.md) — how findings map to MITRE ATLAS, OWASP-ASI, OWASP LLM Top 10, CSA MAESTRO, and the Microsoft agentic taxonomy.
- [`BYOE-GUIDE.md`](BYOE-GUIDE.md) — extend detection with your own signatures and payloads.
