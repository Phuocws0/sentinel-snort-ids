#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ! -x .venv/bin/python ]]; then printf 'Run bash scripts/setup.sh first.\n' >&2; exit 1; fi
exec .venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port "${SENTINEL_PORT:-8765}"
