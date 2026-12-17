"""Publish TetraScribe: Hugging Face dataset, model and Space, and Kaggle dataset and model.

  python scripts/publish.py hf-dataset
  python scripts/publish.py hf-model --checkpoint checkpoints/autoscientist --gguf <lora.gguf>
  python scripts/publish.py hf-space
  python scripts/publish.py kaggle-dataset
  python scripts/publish.py kaggle-model --checkpoint checkpoints/autoscientist --gguf <lora.gguf>

Tokens come from .env (HF_TOKEN, KAGGLE_USERNAME, KAGGLE_API_TOKEN) and are never printed.
Every upload goes through a staging folder that is checked for secrets first.
"""
from __future__ import annotations

import argparse
import io
import tarfile
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[1]
load_dotenv(ROOT / ".env")
HF_USER = "JoelPrince26"
HF_DATASET = f"{HF_USER}/tetrascribe-data"
HF_MODEL = f"{HF_USER}/tetrascribe-qwen3.5-4b"
HF_SPACE = f"{HF_USER}/tetrascribe"
KAGGLE_SLUG = "tetrascribe"

SECRET_PATTERNS = [re.compile(p) for p in (r"hf_[A-Za-z0-9]{30,}", r"KAGGLE_API_TOKEN\s*=", r"ADAPTION_API_KEY\s*=",
                                           r"sk-[A-Za-z0-9]{20,}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----")]


def secret_scan(folder: Path) -> None:
    secrets = {v for k, v in os.environ.items() if k in ("HF_TOKEN", "ADAPTION_API_KEY", "KAGGLE_API_TOKEN") and v and len(v) > 8}
    for p in folder.rglob("*"):
        if not p.is_file() or p.stat().st_size > 50_000_000 or p.suffix in (".safetensors", ".gguf", ".parquet", ".png"):
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        if any(s in text for s in secrets) or any(r.search(text) for r in SECRET_PATTERNS):
            raise SystemExit(f"refusing to publish: possible secret in {p.relative_to(folder)}")


def stage(files: dict[str, Path]) -> Path:
    d = Path(tempfile.mkdtemp(prefix="tetrascribe_pub_"))
    for rel, src in files.items():
        dst = d / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst)
        else:
            shutil.copy2(src, dst)
    secret_scan(d)
    return d


def hf_api():
    from huggingface_hub import HfApi

    return HfApi(token=os.environ["HF_TOKEN"])


def dataset_files() -> dict[str, Path]:
    files = {"README.md": ROOT / "release" / "dataset_card.md"}
    for f in ("train.parquet", "train.jsonl", "val.jsonl", "train_freeze.json", "train_report.json"):
        files[f"data/{f}"] = ROOT / "data" / f
    for f in sorted((ROOT / "eval_sets").iterdir()):
        if f.suffix in (".jsonl", ".json", ".txt") and f.stat().st_size > 0:
            files[f"eval_sets/{f.name}"] = f
    files["decontamination_report.json"] = ROOT / "release" / "decontamination_report.json"
    for f in ("train_v2.parquet", "train_v2.jsonl", "train_v2_freeze.json", "train_v2_report.json",
              "train_v3.parquet", "train_v3.jsonl", "train_v3_freeze.json", "train_v3_report.json"):
        if (ROOT / "data" / f).exists():
            files[f"data/{f}"] = ROOT / "data" / f
    for f in ("decontamination_report_v2.json", "decontamination_report_v3.json", "t5_event_overlap.json"):
        if (ROOT / "release" / f).exists():
            files[f] = ROOT / "release" / f
    return files


def model_files(checkpoint: Path, gguf: Path | None) -> dict[str, Path]:
    keep = ("adapter_config.json", "adapter_model.safetensors", "tokenizer.json", "tokenizer_config.json", "chat_template.jinja",
            "special_tokens_map.json", "trainer_state.json")
    files = {f: checkpoint / f for f in keep if (checkpoint / f).exists()}
    files["README.md"] = ROOT / "release" / "model_card_qwen3.5-4b.md"
    if gguf:
        files["gguf/tetrascribe-lora-f16.gguf"] = gguf
    j = ROOT / "release" / "eval_qwen3.5-4b.json"
    has_tuned = j.exists() and "tuned" in json.loads(j.read_text())
    for f in ("eval_qwen3.5-4b.md", "eval_qwen3.5-4b.json"):
        if has_tuned and (ROOT / "release" / f).exists():
            files[f"eval/{f}"] = ROOT / "release" / f
    for f in (ROOT / "release" / "assets").glob("*qwen3.5-4b*.png"):
        if has_tuned:
            files[f"eval/{f.name}"] = f
    return files


def hf_upload(repo: str, repo_type: str, files: dict[str, Path], message: str, **create_kw) -> None:
    api = hf_api()
    api.create_repo(repo, repo_type=repo_type, exist_ok=True, private=False, **create_kw)
    d = stage(files)
    try:
        api.upload_folder(repo_id=repo, repo_type=repo_type, folder_path=str(d), commit_message=message)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    prefix = {"dataset": "datasets/", "space": "spaces/"}.get(repo_type, "")
    print(f"https://huggingface.co/{prefix}{repo}")


def kaggle_env() -> dict[str, str]:
    env = dict(os.environ)
    env.setdefault("KAGGLE_USERNAME", os.environ.get("KAGGLE_USERNAME", ""))
    if os.environ.get("KAGGLE_API_TOKEN"):
        env["KAGGLE_KEY"] = os.environ["KAGGLE_API_TOKEN"]
    return env


def kaggle(*args: str, cwd: Path | None = None) -> int:
    exe = [sys.executable, "-m", "kaggle"]
    r = subprocess.run(exe + list(args), env={**kaggle_env(), "PYTHONIOENCODING": "utf-8"}, cwd=cwd, capture_output=True,
                       text=True, encoding="utf-8", errors="replace")
    # the CLI draws progress bars on stderr: drop them, so the result message (on stdout) is what gets printed
    err = "\n".join(ln for ln in (r.stderr or "").replace("\r", "\n").splitlines() if "%|" not in ln and ln.strip())
    out = ((r.stdout or "") + "\n" + err).strip()
    print(out[-2000:].encode(sys.stdout.encoding or "utf-8", "replace").decode(sys.stdout.encoding or "utf-8"))
    if r.returncode == 0 and re.search(r"(?i)\berror\b|denied|forbidden", out):
        return 1  # the CLI prints some failures and still exits 0
    return r.returncode


def kaggle_dataset(model: dict[str, Path] | None = None) -> None:
    user = os.environ["KAGGLE_USERNAME"]
    files = dataset_files()
    if model:  # the adapter also ships inside the dataset, so the offline Kaggle notebook can load it
        files.update({f"model/{k}": v for k, v in model.items() if k != "README.md"})
        files["model/MODEL_CARD.md"] = model["README.md"]
    # Kaggle notebooks run without internet unless the account is phone-verified: ship what the public notebook needs
    # (code, every raw output, the published report) so it can re-score every number offline.
    # The code is the committed HEAD (git archive), never a working tree with edits in progress.
    head = Path(tempfile.mkdtemp(prefix="ts-head-"))
    tar = subprocess.run(["git", "archive", "--format=tar", "HEAD", "src/tetrascribe", "pyproject.toml"], cwd=ROOT,
                         capture_output=True, check=True).stdout
    with tarfile.open(fileobj=io.BytesIO(tar)) as t:
        t.extractall(head, filter="data")
    for f in sorted((head / "src" / "tetrascribe").rglob("*")):
        if f.is_file() and f.suffix in (".py", ".yaml", ".json"):
            files[f"code/{f.relative_to(head).as_posix()}"] = f
    files["code/pyproject.toml"] = head / "pyproject.toml"
    for f in sorted((ROOT / "outputs" / "qwen3.5-4b").rglob("t*.jsonl")):
        if not f.name.endswith(".partial.jsonl"):
            files[f"outputs/{f.relative_to(ROOT / 'outputs').as_posix()}"] = f
    for f in ("eval_qwen3.5-4b.json", "t5_event_overlap.json"):
        if (ROOT / "release" / f).exists():
            files[f"release/{f}"] = ROOT / "release" / f
    d = stage(files)
    meta = {"title": "TetraScribe: intent to Tetragon policy", "id": f"{user}/{KAGGLE_SLUG}-data", "licenses": [{"name": "CC-BY-4.0"}],
            "subtitle": "Verified Tetragon policy pairs, 9 frozen test sets, every raw output",
            "description": (ROOT / "release" / "dataset_card.md").read_text(encoding="utf-8").split("---", 2)[-1].strip(),
            "keywords": ["nlp", "multilingual", "computer science", "text generation"]}
    (d / "dataset-metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    rc = kaggle("datasets", "create", "-p", str(d), "-r", "zip", "-q", "-u")
    if rc != 0:
        rc = kaggle("datasets", "version", "-p", str(d), "-m", "update", "-r", "zip", "-q")
    shutil.rmtree(d, ignore_errors=True)
    print(f"https://www.kaggle.com/datasets/{user}/{KAGGLE_SLUG}-data" if rc == 0 else "kaggle dataset upload failed")


def kaggle_model(checkpoint: Path, gguf: Path | None) -> None:
    user = os.environ["KAGGLE_USERNAME"]
    card = (ROOT / "release" / "model_card_qwen3.5-4b.md").read_text(encoding="utf-8").split("---", 2)[-1].strip()
    with tempfile.TemporaryDirectory() as td:
        m = Path(td)
        (m / "model-metadata.json").write_text(json.dumps({
            "ownerSlug": user, "title": "TetraScribe", "slug": KAGGLE_SLUG, "isPrivate": False,
            "description": card, "subtitle": "Security intent to verified Tetragon TracingPolicy (Qwen3.5-4B LoRA)"}, indent=2))
        kaggle("models", "create", "-p", str(m))
    d = stage(model_files(checkpoint, gguf))
    (d / "model-instance-metadata.json").write_text(json.dumps({
        "ownerSlug": user, "modelSlug": KAGGLE_SLUG, "instanceSlug": "qwen3.5-4b-lora", "framework": "transformers",
        "licenseName": "Apache 2.0",
        "overview": "LoRA adapter (PEFT) for Qwen/Qwen3.5-4B, plus the same adapter as a llama.cpp GGUF (gguf/tetrascribe-lora-f16.gguf).",
        "usage": "See README.md. Greedy decoding, thinking off. Load the adapter with peft on Qwen/Qwen3.5-4B, or pass the GGUF "
                 "to llama.cpp with --lora on a Qwen3.5-4B GGUF.",
        "fineTunable": False, "trainingData": [f"https://huggingface.co/datasets/{HF_DATASET}"],
        # this CLI (2.2.5) knows Unspecified, BaseModel, KaggleVariant and ExternalVariant, not Adapter
        "modelInstanceType": "ExternalVariant", "externalBaseModelUrl": "https://huggingface.co/Qwen/Qwen3.5-4B"}, indent=2))
    # "-r zip" keeps gguf/ and eval/ (Kaggle unpacks them; "skip" drops folders), and a relative -p path, because the
    # CLI's resume-state file name breaks on absolute Windows paths
    rc = kaggle("models", "instances", "create", "-p", d.name, "-r", "zip", cwd=d.parent)
    if rc != 0:
        rc = kaggle("models", "instances", "versions", "create", f"{user}/{KAGGLE_SLUG}/transformers/qwen3.5-4b-lora", "-p", d.name,
                    "-n", "update", "-r", "zip", cwd=d.parent)
    shutil.rmtree(d, ignore_errors=True)
    print(f"https://www.kaggle.com/models/{user}/{KAGGLE_SLUG}" if rc == 0 else "kaggle model upload failed")


SITE_README = """---
title: TetraScribe
emoji: 🛡️
colorFrom: red
colorTo: gray
sdk: static
app_file: index.html
pinned: true
license: apache-2.0
short_description: Plain-language requests to verified Tetragon policies
tags: [security, kubernetes, ebpf, tetragon, text-generation, adaption]
models: [JoelPrince26/tetrascribe-qwen3.5-4b]
datasets: [JoelPrince26/tetrascribe-data]
---

# TetraScribe

Static pages, no server:

- `index.html` (opens first): what TetraScribe is, one real request answered and checked, the numbers with their caveats.
- `studio.html`: write, check and explain a TracingPolicy. The project's verifier, read-back, request guard, policy diff
  and simulator run in Python inside the page (Pyodide). Nothing is uploaded.
- `verify.html`: the simpler checker: paste a policy, get each layer's verdict.
- `explorer.html`: the results explorer. Every test item, every arm's raw output side by side, the verifier's verdict on each.
- `simulator.html`: four attacks played against real model outputs; edit a policy and replay the timeline.
- `game.html`: ten rounds of "apply or reject" on real policies for real requests.
- `cookbook.html`: 36 detection recipes mapped to MITRE ATT&CK, each checked by the same verifier.

Try the model itself on a free Colab GPU:
https://colab.research.google.com/github/joelprince2601/tetrascribe/blob/main/notebooks/tetrascribe_colab.ipynb

Code, data and the full evaluation: https://github.com/joelprince2601/tetrascribe
"""


def site_files() -> dict[str, Path]:
    docs = ROOT / "docs"
    files = {f: docs / f for f in ("index.html", "explorer.html", "studio.html", "run.html", "verify.html", "data.json",
                                  "simulator.html", "simulator-scenarios.json", "game.html", "game-rounds.json",
                                  "cookbook.html", "run-sw.js") if (docs / f).exists()}  # run-sw.js: run.html's isolation service worker
    files.update({f"py/{p.name}": p for p in (docs / "py").iterdir() if p.is_file()})
    for sub in ("studio", "run", "assets/landing", "assets/demo"):  # page assets; model files are never in docs/
        if (docs / sub).is_dir():
            files.update({f"{sub}/{q.relative_to(docs / sub).as_posix()}": q for q in (docs / sub).rglob("*")
                          if q.is_file() and q.suffix != ".gguf"})
    readme = Path(tempfile.mkdtemp(prefix="tetrascribe_site_")) / "README.md"
    readme.write_text(SITE_README, encoding="utf-8")
    files["README.md"] = readme
    return files


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["hf-dataset", "hf-model", "hf-space", "hf-site", "kaggle-dataset", "kaggle-model"])
    ap.add_argument("--checkpoint", default=str(ROOT / "checkpoints" / "autoscientist"))
    ap.add_argument("--gguf", default=None)
    ap.add_argument("--with-model", action="store_true", help="kaggle-dataset: also ship the adapter under model/")
    a = ap.parse_args()
    gguf = Path(a.gguf) if a.gguf else None
    if a.what == "hf-dataset":
        hf_upload(HF_DATASET, "dataset", dataset_files(), "TetraScribe dataset and frozen test sets")
    elif a.what == "hf-model":
        hf_upload(HF_MODEL, "model", model_files(Path(a.checkpoint), gguf), "TetraScribe LoRA (Qwen3.5-4B) and GGUF adapter")
    elif a.what == "hf-site":
        hf_upload(HF_SPACE, "space", site_files(), "TetraScribe explorer and in-browser policy checker", space_sdk="static")
    elif a.what == "hf-space":
        # the live demo (model + verifier over HTTP), a separate Space from the static site above
        subprocess.check_call([sys.executable, str(ROOT / "scripts" / "build_live_space.py"), "--ref", "HEAD", "--push"])
    elif a.what == "kaggle-dataset":
        kaggle_dataset(model_files(Path(a.checkpoint), gguf) if a.with_model else None)
    elif a.what == "kaggle-model":
        kaggle_model(Path(a.checkpoint), gguf)


if __name__ == "__main__":
    main()
