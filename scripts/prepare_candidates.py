"""Turn finished iteration-3 AutoScientist runs into evaluable GGUF LoRAs on a Hugging Face branch.

  python scripts/prepare_candidates.py autoscientist_v3 autoscientist_v3_mini [--upload]

For each tag: download and extract the checkpoint (run.py --stage download), convert the PEFT LoRA to a GGUF adapter
with llama.cpp's convert_lora_to_gguf.py (f16), and record size and sha256 in release/v3_candidates.json. With
--upload the GGUF files go to the branch `v3-candidates` of the model repo, never to main: main keeps serving the
released model until the pre-registered rule (release/v3_preregistration.md) has been applied. The eval workflow then
takes them as v3_lora / mini_lora / big_lora = gguf/v3/<file>@v3-candidates.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = Path(os.environ.get("TETRASCRIBE_TOOLS", "D:/hackathon/tools"))
CONVERT = TOOLS / "llama.cpp" / "src" / "convert_lora_to_gguf.py"
CONV_PY = TOOLS / "convenv" / "Scripts" / "python.exe"
REPO = "JoelPrince26/tetrascribe-qwen3.5-4b"
BRANCH = "v3-candidates"
NAMES = {"autoscientist_v3": ("tuned_v3", "tetrascribe-v3-4b-lora-f16.gguf", "Qwen/Qwen3.5-4B"),
         "autoscientist_v3_mini": ("tuned_mini", "tetrascribe-v3-2b-lora-f16.gguf", "Qwen/Qwen3.5-2B"),
         "autoscientist_v3b": ("tuned_v3b", "tetrascribe-v3b-4b-lora-f16.gguf", "Qwen/Qwen3.5-4B"),
         "autoscientist_v3b_mini": ("tuned_mini_b", "tetrascribe-v3b-2b-lora-f16.gguf", "Qwen/Qwen3.5-2B"),
         "autoscientist_v3_9b": ("tuned_9b", "tetrascribe-v3-9b-lora-f16.gguf", "Qwen/Qwen3.5-9B")}
OUT = ROOT / "release" / "v3_candidates.json"


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def prepare(tag: str) -> dict:
    arm, fname, base = NAMES[tag]
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    subprocess.check_call([sys.executable, "-m", "tetrascribe.adaption_pipeline.run", "--stage", "download", "--tag", tag],
                          cwd=ROOT, env=env)
    st = json.loads((ROOT / "data" / "adaption_state.json").read_text(encoding="utf-8"))[tag]
    dirs = st.get("adapter_dirs") or []
    if len(dirs) != 1:
        raise SystemExit(f"{tag}: expected one adapter folder, found {dirs}")
    adir = ROOT / dirs[0]
    out = TOOLS / "models" / fname
    subprocess.check_call([str(CONV_PY), str(CONVERT), "--base", str(adir), "--outtype", "f16", "--outfile", str(out),
                           str(adir)], env=env)
    return {"tag": tag, "arm": arm, "base_model": base, "run_id": st.get("run_id"), "best_win_rate": st.get("best_win_rate"),
            "wall_clock_minutes": st.get("wall_clock_minutes"), "adapter_dir": dirs[0], "gguf": str(out),
            "hf_path": f"gguf/v3/{fname}", "bytes": out.stat().st_size, "sha256": sha256(out)}


def upload(recs: list[dict]) -> str:
    from dotenv import load_dotenv
    from huggingface_hub import HfApi

    load_dotenv(ROOT / ".env")
    api = HfApi(token=os.environ["HF_TOKEN"])
    api.create_branch(REPO, branch=BRANCH, exist_ok=True)
    for r in recs:
        api.upload_file(path_or_fileobj=r["gguf"], path_in_repo=r["hf_path"], repo_id=REPO, revision=BRANCH,
                        commit_message=f"iteration-3 candidate {r['arm']} ({r['tag']}), not the release")
    return next(b.target_commit for b in api.list_repo_refs(REPO).branches if b.name == BRANCH)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("tags", nargs="+", choices=sorted(NAMES))
    ap.add_argument("--upload", action="store_true")
    a = ap.parse_args()
    recs = [prepare(t) for t in a.tags]
    data = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    if a.upload:
        commit = upload(recs)
        for r in recs:
            r["hf_branch"], r["hf_commit"] = BRANCH, commit
    for r in recs:
        data[r["tag"]] = {k: v for k, v in r.items() if k != "gguf"}
    OUT.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(data, indent=2))


if __name__ == "__main__":
    main()
