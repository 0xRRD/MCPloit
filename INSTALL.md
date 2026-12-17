# Installing MCPloit

MCPloit is **pure Python 3.10+ with zero third-party runtime dependencies** — it runs anywhere Python does.

## Install from PyPI

```bash
pipx install mcploit
mcploit selftest                   # should print: selftest: PASS
```

No `pipx`? Get it with `sudo apt install pipx` or `brew install pipx`, or use a virtual environment:

```bash
python3 -m venv .venv && source .venv/bin/activate      # Windows: py -3 -m venv .venv; .venv\Scripts\Activate.ps1
python -m pip install mcploit
```

One of the two is required on Ubuntu 23.04+, Debian 12+, Kali and Homebrew, where `pip` refuses to install into the system Python. If `venv` is missing on Debian or Ubuntu, run `sudo apt install python3-venv`.

The signature packs and the web UI are part of the package. The demo servers under `lab/` are not, so clone the repository if you want to practise on them.

## Install from source

```bash
git clone https://github.com/0xRRD/MCPloit.git
cd MCPloit
./install.sh          # uses pipx if you have it, otherwise creates .venv (same as: make install)
```

On Windows, run `python -m pip install .` inside a virtual environment instead of `./install.sh`.

To work on the code, use an editable install as described in [`CONTRIBUTING.md`](CONTRIBUTING.md). To skip installing altogether, run it straight from the source tree, which needs no network at all:

```bash
python3 -m mcploit.cli selftest
```

## Run the safe lab (DVMCP) — needs Docker

```bash
cd lab
git clone https://github.com/harishsg993010/damn-vulnerable-MCP-server dvmcp
docker compose up        # DVMCP on 127.0.0.1:9001-9010 (one port per challenge)
# in another shell:
mcploit discover http://127.0.0.1:9001/sse --authorized --scope-file ../scope.lab.txt
```

No Docker? Use the local fixture in the repository (pure Python, no network):

```bash
mcploit discover --stdio "python3 lab/mini_mcp_server.py" --authorized
mcploit run      --stdio "python3 lab/mini_mcp_server.py" --authorized
```

## Requirements
- Python 3.10+ (`python3 --version`)
- (optional) Docker + Docker Compose — only for the DVMCP lab
- (optional) `pipx` — for an isolated install
- **Windows:** use `python` or `py -3` wherever the docs say `python3`, including inside scan targets (`"python lab/mini_mcp_server.py"`). The `make` and `install.sh` helpers need a POSIX shell.

## Upgrade and uninstall
```bash
pipx upgrade mcploit             # or: pip install --upgrade mcploit
pipx uninstall mcploit           # or: pip uninstall mcploit
```

Installed from GitHub before the PyPI release? That copy is also numbered 1.0.0, so the upgrade command does
not replace it, and it lacks a security fix for the web UI. Reinstall with `pipx install --force mcploit` or
`pip install --force-reinstall mcploit`. To stay on a clone, run `git pull` and then `./install.sh` again
(Windows: `python -m pip install --force-reinstall .`).

Uninstalling leaves the `.mcploit` folder in your home folder. It holds your own packs, the saved scans and the audit log. Saved scans can quote secrets that a target leaked, so delete the folder if you no longer need it.
