# MCPloit Safe Lab

Deliberately-vulnerable MCP targets for demos and CI. **Local only** — everything binds to `127.0.0.1`. Never expose these beyond your machine.

## Primary range: DVMCP

```bash
git clone https://github.com/harishsg993010/damn-vulnerable-MCP-server dvmcp
docker compose up
```

Each DVMCP challenge listens on its own port, 9001 to 9010. Point MCPloit at one, with the lab scope file:

```bash
mcploit discover http://127.0.0.1:9001/sse --authorized --scope-file ../scope.lab.txt
mcploit run http://127.0.0.1:9001/sse --authorized --scope-file ../scope.lab.txt --format html --output report.html
```

## No Docker? Use dry-run

The full pipeline runs offline against a built-in mock that mirrors the lab:

```bash
mcploit run mock --authorized --dry-run
```

## Safety

These targets are intentionally insecure. Do not run them on a shared or routable network. The compose file binds to localhost by design.

> **Heads-up before sharing results:** some PoCs (e.g. the path-traversal demo that reads `/etc/hostname`) surface your machine's real hostname in scan output, HTML reports, and UI screenshots. Sanitize or crop before posting them publicly.
