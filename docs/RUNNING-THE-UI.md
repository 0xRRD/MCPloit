# Running the MCPloit UI

The web UI runs the same engine as the command line, behind a local JSON API.

## Launch

```bash
cd mcploit               # the cloned folder, so the default target 'python3 lab/mini_mcp_server.py' resolves
mcploit serve            # or, without installing: python3 -m mcploit.cli serve
```

It prints (and opens) a URL like `http://127.0.0.1:8765/?token=<random>`. Open that.

Then: **New scan** → enter a target (default `python3 lab/mini_mcp_server.py`, stdio on) → pick a
**Profile** or **Custom modules** → **Run scan**. Findings, dashboard, attack map and ATT&CK matrix
all populate from the real scan. Scans persist (history, re-run, delete) to `~/.mcploit/state.json`.

Try a clean reference server (`pip install mcp-server-time`, then target `python3 -m mcp_server_time --local-timezone UTC`) → risk 0.0, and a
vulnerable lab (`python3 lab/mini_mcp_server.py`) → real findings.

## Security model (the UI is attack surface)

Hardened the way MCPloit's own `dns-rebind` module recommends, and the way MCP Inspector's
CVE-2025-49596 should have been:

- **Bound to `127.0.0.1`** by default.
- **Per-session token** required on every `/api/*` call (injected into the page at serve time).
- **Host-header allow-list** (`127.0.0.1` / `localhost` only) — defeats DNS-rebinding / the `0.0.0.0` vector.
- **Same-origin only** — no CORS headers, so a malicious page can't read API responses.

A request without the token gets **401**, and a spoofed `Host` header gets **403**.

## API (for scripting / integrations)

The main routes (the docstring in `mcploit/webui.py` lists the rest):

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/modules` | module catalog + taxonomy |
| GET | `/api/scans` | scan history (summaries) |
| POST | `/api/scans` | run a scan `{target, stdio, profile|modules}` → `{id, meta, result}` |
| GET | `/api/scans/{id}` | full stored result |
| DELETE | `/api/scans/{id}` | delete a scan |
| GET | `/api/scans/{id}/report` | export |

All require header `X-MCPloit-Token: <token>`.

## Offline / demo mode

Opening `ui/index.html` directly as a file (no daemon) falls back to **embedded demo data** so the
design is still browsable — but to run real scans, launch via `mcploit serve`.
