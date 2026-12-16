"""Put the iteration-2 adapter on the `v2` branch of the model repo, so CI can evaluate it by revision.

The released model on `main` is not touched. Whether v2 later replaces v1 on `main` is decided by the rule in
release/v2_preregistration.md, after evaluation.

  python scripts/publish_v2_branch.py --checkpoint checkpoints/autoscientist_v2 --gguf D:/.../tetrascribe-qwen3.5-4b-v2-lora-f16.gguf
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from publish import HF_MODEL, hf_api, stage  # noqa: E402

KEEP = ("adapter_config.json", "adapter_model.safetensors", "tokenizer.json", "tokenizer_config.json", "chat_template.jinja",
        "special_tokens_map.json", "trainer_state.json")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--checkpoint", required=True)
    ap.add_argument("--gguf", required=True)
    ap.add_argument("--branch", default="v2")
    args = ap.parse_args()
    ck = Path(args.checkpoint)
    adapter = next(p.parent for p in ck.rglob("adapter_config.json"))
    files = {f: adapter / f for f in KEEP if (adapter / f).exists()}
    files["gguf/tetrascribe-lora-f16.gguf"] = Path(args.gguf)
    files["README.md"] = ROOT / "release" / "v2_preregistration.md"
    api = hf_api()
    repo = HF_MODEL
    api.create_branch(repo, branch=args.branch, exist_ok=True)
    d = stage(files)
    info = api.upload_folder(repo_id=repo, folder_path=str(d), revision=args.branch,
                             commit_message="Iteration 2 adapter (not released; see release/v2_preregistration.md)")
    print(f"uploaded {sorted(files)} to {repo}@{args.branch}: {getattr(info, 'oid', info)}")


if __name__ == "__main__":
    main()
