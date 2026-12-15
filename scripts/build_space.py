"""Assemble the Hugging Face Space folder (space/) with a copy of the tetrascribe package, then optionally upload it.

  python scripts/build_space.py                 # assemble only
  python scripts/build_space.py --push JoelPrince26/tetrascribe-demo
"""
from __future__ import annotations

import argparse
import os
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPACE = ROOT / "space"
SKIP = {"adaption_pipeline", "eval", "__pycache__"}

PYPROJECT = """[build-system]
requires = ["setuptools>=68"]
build-backend = "setuptools.build_meta"

[project]
name = "tetrascribe"
version = "0.1.0"
requires-python = ">=3.11"
dependencies = ["pyyaml>=6.0", "jsonschema>=4.20"]

[tool.setuptools.packages.find]
where = ["."]
include = ["tetrascribe*"]

[tool.setuptools.package-data]
tetrascribe = ["schemas/*.yaml"]
"""

HEADER = """---
title: TetraScribe
emoji: 🛡️
colorFrom: indigo
colorTo: green
sdk: docker
app_port: 7860
license: apache-2.0
short_description: Security intent to verified Tetragon policy, on CPU
---

# TetraScribe live demo

Type a runtime-security request (English, Hindi, Tamil, Bengali or Spanish) or paste a JSON event log. A 4B model
(Qwen3.5-4B + TetraScribe LoRA, trained with Adaption AutoScientist) writes a Tetragon `TracingPolicy` on this Space's
CPU through llama.cpp. The answer is then checked by the TetraScribe verifier (syntax, pinned Tetragon CRD schema, hook
catalog, blast-radius lint), read back in plain English, and replayed on sample events.

The Space runs the Q4_K_M base GGUF for speed; the published evaluation used Q8_0. Generation takes about a minute on
the free CPU tier. Audit-first, review before applying, not for unattended production enforcement.

Code, data and evaluation: https://github.com/joelprince2601/tetrascribe
"""


def assemble() -> None:
    pkg = SPACE / "pkg"
    if pkg.exists():
        shutil.rmtree(pkg)
    dst = pkg / "tetrascribe"

    def ignore(d: str, names: list[str]) -> set[str]:
        return {n for n in names if n in SKIP or n.endswith(".pyc")}

    shutil.copytree(ROOT / "src" / "tetrascribe", dst, ignore=ignore)
    for f in ("cli.py", "release.py", "check_keys.py", "freeze.py", "t3_blind.py"):
        (dst / f).unlink(missing_ok=True)
    (pkg / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
    (SPACE / "README.md").write_text(HEADER, encoding="utf-8")
    print("assembled", SPACE)


def push(repo: str) -> None:
    from dotenv import load_dotenv
    from huggingface_hub import HfApi

    load_dotenv(ROOT / ".env")
    api = HfApi(token=os.environ["HF_TOKEN"])
    api.create_repo(repo, repo_type="space", space_sdk="docker", exist_ok=True)
    api.upload_folder(repo_id=repo, repo_type="space", folder_path=str(SPACE),
                      ignore_patterns=["**/__pycache__/**", "*.pyc"], commit_message="TetraScribe demo")
    print(f"https://huggingface.co/spaces/{repo}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--push", default=None)
    a = ap.parse_args()
    assemble()
    if a.push:
        push(a.push)
