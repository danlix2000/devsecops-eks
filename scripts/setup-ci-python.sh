#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
# Validate with the standard library before allowing pip to read the file.
python3 -I scripts/python_locks.py
venv="$(mktemp -d "${RUNNER_TEMP:?}/devsecops-python.XXXXXXXX")"
python3 -I -m venv "$venv"
"$venv/bin/python" -I -m pip --isolated --require-virtualenv --disable-pip-version-check install \
  --require-hashes --only-binary=:all: -r requirements-dev.txt
"$venv/bin/python" -I -m pip --isolated --disable-pip-version-check check
"$venv/bin/python" -I scripts/python_locks.py --check-installed
printf '%s/bin\n' "$venv" >> "${GITHUB_PATH:?}"
