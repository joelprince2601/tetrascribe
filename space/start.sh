#!/usr/bin/env bash
set -euo pipefail
MODELS="$HOME/models"; mkdir -p "$MODELS"
python - <<'PY'
import os
from huggingface_hub import hf_hub_download
d = os.path.expanduser("~/models")
for repo, fn in [(os.environ.get("BASE_REPO", "bartowski/Qwen_Qwen3.5-4B-GGUF"), os.environ.get("BASE_FILE", "Qwen_Qwen3.5-4B-Q4_K_M.gguf")),
                 (os.environ.get("LORA_REPO", "JoelPrince26/tetrascribe-qwen3.5-4b"), os.environ.get("LORA_FILE", "gguf/tetrascribe-lora-f16.gguf"))]:
    p = hf_hub_download(repo, fn, local_dir=d)
    print("downloaded", p, flush=True)
PY
BASE="$MODELS/${BASE_FILE:-Qwen_Qwen3.5-4B-Q4_K_M.gguf}"
LORA="$MODELS/${LORA_FILE:-gguf/tetrascribe-lora-f16.gguf}"
/opt/llama/bin/llama-server -m "$BASE" --lora "$LORA" -c 4096 -np 1 -t "$(nproc)" --port 8081 \
    --reasoning off --no-webui --temp 0 --top-k 1 &
until curl -sf http://127.0.0.1:8081/health >/dev/null; do sleep 2; done
echo "llama-server ready"
exec python app.py
