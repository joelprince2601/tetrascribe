#!/usr/bin/env bash
# Container entry point for the TetraScribe live Space.
# boot.py fetches the model files, checks their sha256, then runs llama-server on 127.0.0.1 (in the background).
# The app answers on port 7860 straight away and reports the boot progress at /api/health.
set -euo pipefail
cd "$(dirname "$0")"
python boot.py &
exec python -m uvicorn app:app --host 0.0.0.0 --port "${PORT:-7860}" --no-access-log --timeout-graceful-shutdown 5
