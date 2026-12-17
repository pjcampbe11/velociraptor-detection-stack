#!/usr/bin/env bash
# Create .venv and install build/test deps (add --publish for stack.py / respond.py). Linux / macOS.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
req="$root/requirements.txt"; [[ "${1:-}" == "--publish" ]] && req="$root/requirements-publish.txt"
[[ -d "$root/.venv" ]] || python3 -m venv "$root/.venv"
"$root/.venv/bin/python" -m pip install --upgrade pip >/dev/null
"$root/.venv/bin/python" -m pip install -r "$req"
"$root/.venv/bin/python" -m pytest -q "$root/tests"
echo "Ready. Use $root/.venv/bin/python for scripts/build.py, stack.py and respond.py."
