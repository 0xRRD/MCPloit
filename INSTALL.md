# Installing MCPloit

MCPloit is **pure Python 3.10+ with zero third-party runtime dependencies** — it runs anywhere Python does.

## Quick install (from a clone)

```bash
git clone https://github.com/0xRRD/MCPloit.git mcploit && cd mcploit
python3 -m venv .venv && source .venv/bin/activate
python3 -m pip install -e .        # installs the `mcploit` command
mcploit selftest                   # should print: selftest: PASS
```

The virtual environment matters on Ubuntu 23.04+, Debian 12+, Kali and Homebrew, where `pip` refuses to install into the system Python. If `venv` is missing on Debian or Ubuntu, run `sudo apt install python3-venv`.

On Windows (PowerShell):

```powershell
git clone https://github.com/0xRRD/MCPloit.git mcploit; cd mcploit
py -3 -m venv .venv; .venv\Scripts\Activate.ps1
python -m pip install -e .
mcploit selftest
```

Want to skip installing? Run it straight from the source tree, which needs no network at all:

```bash
python3 -m mcploit.cli selftest
```

## Isolated install (pipx)

```bash
sudo apt install pipx              # or: brew install pipx
pipx install --editable .          # run inside the clone
mcploit selftest
```

> **Keep `--editable`, and keep the clone.** The built-in signature packs and the web UI are read from this folder. A non-editable install leaves them out: `selftest` fails and most detections are disabled. A fully standalone package is on the roadmap.

## One-liner

```bash
./install.sh          # uses pipx if you have it, otherwise creates .venv
# or
make install
```

## Run the safe lab (DVMCP) — needs Docker

```bash
cd lab
git clone https://github.com/harishsg993010/damn-vulnerable-MCP-server dvmcp
docker compose up        # DVMCP on 127.0.0.1:9001-9010 (one port per challenge)
# in another shell:
mcploit discover http://127.0.0.1:9001/sse --authorized --scope-file ../scope.lab.txt
```

No Docker? Use the bundled local fixture (pure Python, no network):

```bash
mcploit discover --stdio "python3 lab/mini_mcp_server.py" --authorized
mcploit run      --stdio "python3 lab/mini_mcp_server.py" --authorized
```

## Requirements
- Python 3.10+ (`python3 --version`)
- (optional) Docker + Docker Compose — only for the DVMCP lab
- (optional) `pipx` — for an isolated install
- **Windows:** use `python` or `py -3` wherever the docs say `python3`, including inside scan targets (`"python lab/mini_mcp_server.py"`). The `make` and `install.sh` helpers need a POSIX shell.

## Uninstall
```bash
pip uninstall mcploit            # or: pipx uninstall mcploit
```
