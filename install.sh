#!/usr/bin/env bash
# Install MCPloit from this folder. Zero runtime deps. Uses pipx if you have it, otherwise a virtual environment.
set -euo pipefail
cd "$(dirname "$0")"

if command -v pipx >/dev/null 2>&1; then
  echo "[*] Installing MCPloit with pipx..."
  pipx install . --force
  mcploit="$(pipx environment --value PIPX_BIN_DIR 2>/dev/null || echo "$HOME/.local/bin")/mcploit"
  next="pipx ensurepath   # once, if 'mcploit' is not found"
elif python3 -c 'import sys; sys.exit(sys.prefix == sys.base_prefix)'; then
  echo "[*] Installing MCPloit into the active virtual environment..."
  python3 -m pip install .
  mcploit="mcploit"
  next="mcploit --help"
else
  echo "[*] Installing MCPloit into .venv..."
  python3 -m venv .venv
  if [ -d .venv/bin ]; then bin=.venv/bin; else bin=.venv/Scripts; fi
  "$bin/python" -m pip install .
  mcploit="$bin/mcploit"
  next="source $bin/activate && mcploit --help"
fi

echo "[*] Verifying..."
"$mcploit" selftest
echo "[+] Done. Next: $next"
