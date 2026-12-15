"""Freeze the eval sets: write eval_sets/MANIFEST.json with a sha256 per file.

Training refuses to start unless the manifest exists, every listed file still matches it,
and T3 includes Joel's hand-written intents (t3.jsonl items with source "joel").

  python -m tetrascribe.freeze            # write the manifest
  python -m tetrascribe.freeze --check    # verify only
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time

from .build import EVAL, read_jsonl

FROZEN = ["t1.jsonl", "t2.jsonl", "t3.jsonl", "t4.jsonl", "t5.jsonl", "t6.jsonl"]
MANIFEST = EVAL / "MANIFEST.json"


def sha256(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def problems() -> list[str]:
    out = []
    if not MANIFEST.exists():
        return ["eval_sets/MANIFEST.json missing: run `python -m tetrascribe.freeze` after T3 and T6 are final"]
    man = json.loads(MANIFEST.read_text())
    for name, h in man["files"].items():
        p = EVAL / name
        if not p.exists():
            out.append(f"{name} listed in manifest but missing")
        elif sha256(p) != h:
            out.append(f"{name} changed after freeze")
    if not man.get("joel_t3_items"):
        out.append("T3 has no hand-written items from Joel")
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--allow-missing", action="store_true", help="freeze even if T6 or Joel's T3 items are missing")
    args = ap.parse_args()
    if args.check:
        p = problems()
        print("frozen and intact" if not p else "\n".join(p))
        raise SystemExit(1 if p else 0)
    missing = [n for n in FROZEN if not (EVAL / n).exists()]
    joel = sum(1 for x in read_jsonl(EVAL / "t3.jsonl") if x["meta"].get("source") == "joel")
    if (missing or not joel) and not args.allow_missing:
        raise SystemExit(f"not ready to freeze: missing={missing} joel_t3_items={joel}")
    files = {n: sha256(EVAL / n) for n in FROZEN if (EVAL / n).exists()}
    MANIFEST.write_text(json.dumps({"frozen_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "files": files,
                                    "joel_t3_items": joel, "missing": missing}, indent=2))
    print(f"froze {len(files)} eval sets ({joel} hand-written T3 items)")


if __name__ == "__main__":
    main()
