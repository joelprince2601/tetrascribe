#!/usr/bin/env bash
# After the v2 CI eval finishes: pull its merged outputs and rebuild every derived file from them.
#   bash scripts/finalize_v2.sh <run-id>
set -euo pipefail
cd "$(dirname "$0")/.."
PY=./.venv/Scripts/python; [ -x "$PY" ] || PY=python
rid="$1"
tmp=$(mktemp -d)
gh run download "$rid" -n eval-merged -D "$tmp"
cat "$tmp/SUMMARY.txt" || true
mkdir -p outputs/qwen3.5-4b/tuned_v2
cp "$tmp"/qwen3.5-4b/tuned_v2/* outputs/qwen3.5-4b/tuned_v2/
ls outputs/qwen3.5-4b/tuned_v2
PYTHONIOENCODING=utf-8 $PY -m tetrascribe.eval.report
PYTHONIOENCODING=utf-8 $PY scripts/fill_readme.py
$PY scripts/build_hero_chart.py
PYTHONIOENCODING=utf-8 $PY scripts/build_explorer.py | head -1
sed -n '/Pre-registered decision/,$p' release/eval_qwen3.5-4b.md | head -12
