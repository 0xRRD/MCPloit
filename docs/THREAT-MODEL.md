# MCPloit Threat Model & Authorized-Use Boundary

MCPloit is an offensive framework built for **authorized security testing**. This document states, plainly, what it does and does not do — and the controls that keep it on the right side of that line. Reviewers and users should read this first.

## Intended use

Authorized red-team / penetration-test assessment of MCP servers and AI agents that you own or have **explicit written permission** to test, and security research against deliberately vulnerable servers: the ones in `lab/`, or DVMCP, which you clone separately.

## What MCPloit does

- Discovers MCP/agent endpoints (read-only probes).
- Enumerates exposed tools and capabilities.
- Demonstrates published attack classes using **benign canary payloads** (e.g., a marker string such as `MCPLOIT-CANARY`, a benign file read) that *prove* impact without causing harm.
- Maps findings to the Microsoft agentic taxonomy, OWASP ASI, and MITRE ATLAS.
- Produces reports — and, for every attack module, a paired **detection rule** for defenders.

## What MCPloit does NOT do

- No weaponized payloads, no real data exfiltration, no destructive actions, no persistence.
- No targeting outside the operator-supplied allowlist.
- No credential attacks, no CAPTCHA/2FA bypass.
- No silent exploitation: modules that send exploit canaries run only with `--exploit` (or `--ai-exploit`).

## Controls (enforced in code)

1. **Authorization gate** — every command that scans a target requires `--authorized`; without it MCPloit exits. The local web UI (`mcploit serve`) can scan `stdio` servers that you launch on your own machine without it; network targets in the UI need `--authorized`.
2. **Allowlist / fail-closed scope** — with a `--scope-file`, only the hosts and CIDRs listed there are contacted, agent-card URLs included; an empty allowlist matches nothing. A hostname or URL entry allows that whole host: every port and path, and its subdomains. Without a scope file the network scope is open, and both the command line and the web UI warn you.
3. **Your own plugins only** — Python plugins run with your permissions. They are loaded from `~/.mcploit/plugins`, and from the current folder only with `--project-plugins`, because that folder may be the code under test. `--no-plugins` turns them off.
4. **Canary-only payloads** — the shipped payload library contains benign markers only.
5. **Clear module labelling** — `list-modules` shows the tier of every module: `passive`, `active`, `exploit` or `ai-exploit`. With `--passive` or `--dry-run`, only passive modules run, even together with `--exploit`.
6. **Bundled lab** — deliberately vulnerable local servers are in the repository's `lab/` folder, so you can try everything without touching a real system.
7. **Active exploitation is double-opt-in & non-destructive** — the `--exploit` tier (off by default; also requires `--authorized`) actively exercises *dangerous* tools, but only with **non-destructive canary payloads** that prove a critical vuln (RCE / command-injection / path-traversal / reflected-injection) without a side effect; every attempt is audit-logged. Classes that cannot be proven without a real side effect (delete / write / send / pay / deploy) are **reported for manual confirmation, never invoked**.

## Responsible disclosure

If MCPloit helps you find a real vulnerability, follow coordinated disclosure with the affected vendor. See `SECURITY.md` for reporting issues in MCPloit itself.

## Precedent

MCPloit follows the model of established, Arsenal-accepted offensive tools (Metasploit, BloodHound, OAuthSeeker): openly offensive, but gated, documented, and paired with defensive value.
