"""Freeze the eval sets: write eval_sets/MANIFEST.json with a sha256 per file.

Training refuses to start unless the manifest exists, every listed file still matches it, and T3 has an
independently written part: Joel's hand-written intents (t3.jsonl items with source "joel") or, since Joel handed
that task off on 2026-12-15, eval_sets/t3_blind_intents.txt, written by a separate model instance that never saw
the repo, the templates or the training data. Its text is hashed into the manifest before any training starts;
gold labels for it are added afterwards and frozen again (t3.jsonl) before any evaluation is run.

  python -m tetrascribe.freeze            # write the manifest
  python -m tetrascribe.freeze --check    # verify only
"""
from __future__ import annotations

import argparse
import hashlib
import json
import time

from .build import EVAL, read_jsonl

FROZEN = ["t1.jsonl", "t2.jsonl", "t3.jsonl", "t4.jsonl", "t5.jsonl", "t6.jsonl", "t3_blind_intents.txt"]
# T7 (iteration 2): its blind lines are hashed as soon as they exist, its labels once written; both before v2 data is merged
LATER = ["t7_blind_intents.txt", "t7.jsonl", "t8_blind_intents.txt", "t8.jsonl", "t9.jsonl"]
# T8 and T9 (iteration 3): same rule as T7, see release/v3_preregistration.md
BLIND = EVAL / "t3_blind_intents.txt"


def blind_lines() -> list[str]:
    return [l.strip() for l in BLIND.read_text(encoding="utf-8").splitlines() if l.strip()] if BLIND.exists() else []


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
    if not man.get("joel_t3_items") and man.get("t3_blind_intents", 0) < 50:
        out.append("T3 has no independently written part (Joel's items or t3_blind_intents.txt)")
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
    blind = len(blind_lines())
    labeled = sum(1 for x in read_jsonl(EVAL / "t3.jsonl") if x["meta"].get("source") == "blind_independent")
    if (missing or not (joel or blind >= 50)) and not args.allow_missing:
        raise SystemExit(f"not ready to freeze: missing={missing} joel_t3_items={joel} t3_blind_intents={blind}")
    files = {n: sha256(EVAL / n) for n in FROZEN + LATER if (EVAL / n).exists()}
    prev = json.loads(MANIFEST.read_text()) if MANIFEST.exists() else {}
    history = prev.get("history", []) + ([{k: prev[k] for k in ("frozen_at", "files")}] if prev else [])
    MANIFEST.write_text(json.dumps({"frozen_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "files": files,
                                    "joel_t3_items": joel, "t3_blind_intents": blind, "t3_blind_labeled": labeled,
                                    "missing": missing, "history": history}, indent=2))
    print(f"froze {len(files)} files ({joel} Joel T3 items, {blind} blind T3 intents, {labeled} of them labeled)")


if __name__ == "__main__":
    main()
