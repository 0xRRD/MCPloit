#!/usr/bin/env bash
# MCPloit installer. Zero runtime deps. Uses pipx if you have it, otherwise a virtual environment.
# Both are editable installs: the signature packs and web UI are read from this folder, so keep it.
set -euo pipefail
cd "$(dirname "$0")"

if command -v pipx >/dev/null 2>&1; then
  echo "[*] Installing MCPloit with pipx..."
  pipx install --editable . --force
  mcploit="$(pipx environment --value PIPX_BIN_DIR 2>/dev/null || echo "$HOME/.local/bin")/mcploit"
  next="pipx ensurepath   # once, if 'mcploit' is not found"
elif python3 -c 'import sys; sys.exit(sys.prefix == sys.base_prefix)'; then
  echo "[*] Installing MCPloit into the active virtual environment..."
  python3 -m pip install -e .
  mcploit="mcploit"
  next="mcploit --help"
else
  echo "[*] Installing MCPloit into .venv..."
  python3 -m venv .venv
  if [ -d .venv/bin ]; then bin=.venv/bin; else bin=.venv/Scripts; fi
  "$bin/python" -m pip install -e .
  mcploit="$bin/mcploit"
  next="source $bin/activate && mcploit --help"
fi

echo "[*] Verifying..."
"$mcploit" selftest
echo "[+] Done. Next: $next"
