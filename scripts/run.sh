#!/usr/bin/env bash
# Start the NTA dashboard. Creates the virtual environment on first run.
# Live capture needs privileges:  sudo ./scripts/run.sh
set -euo pipefail
cd "$(dirname "$0")/.."
if [ ! -x .venv/bin/python ]; then
  python3 -m venv .venv
  .venv/bin/pip install -r requirements.txt
fi
exec .venv/bin/python app.py
