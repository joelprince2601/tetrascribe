"""Pre-registered evaluation subset for CPU inference.

Full eval (1,135 items x several arms) needs a GPU. On CPU we evaluate a fixed, stratified subset that is written
and committed BEFORE any arm is run, so no arm can influence which items are scored. Every arm uses the same ids.

  python -m tetrascribe.eval.subset            # writes eval_sets/cpu_subset.json

Sizes: T3 (60 independently written intents + 40 hand-written hard cases) and T4 (safety/refusal) are kept whole
because they are the sets that test generalization and safety. T1, T2, T5, T6 are sampled with stratification on
(gold kind, policy family, language), proportional allocation, seed 20261215.
"""
from __future__ import annotations

import hashlib
import json
import random
from collections import defaultdict

from ..build import EVAL, read_jsonl

SEED = 20261215
SIZES = {"t1": 70, "t2": 60, "t3": None, "t4": None, "t5": 50, "t6": 60}
OUT = EVAL / "cpu_subset.json"


def _key(it: dict) -> tuple:
    m = it.get("meta") or {}
    return (it.get("gold_kind"), m.get("family"), it.get("language", "en"))


def stratified(items: list[dict], n: int, seed: int) -> list[dict]:
    if n >= len(items):
        return list(items)
    rng = random.Random(seed)
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for it in items:
        groups[_key(it)].append(it)
    keys = sorted(groups, key=str)
    # largest-remainder proportional allocation, at least one per stratum when possible
    quota = {k: n * len(groups[k]) / len(items) for k in keys}
    alloc = {k: min(len(groups[k]), max(1, int(quota[k]))) for k in keys}
    while sum(alloc.values()) > n:
        k = max((k for k in keys if alloc[k] > 1), key=lambda k: alloc[k] - quota[k])
        alloc[k] -= 1
    while sum(alloc.values()) < n:
        k = max((k for k in keys if alloc[k] < len(groups[k])), key=lambda k: quota[k] - alloc[k])
        alloc[k] += 1
    out = []
    for k in keys:
        out += rng.sample(groups[k], alloc[k])
    order = {it["id"]: i for i, it in enumerate(items)}
    return sorted(out, key=lambda it: order[it["id"]])


def main() -> None:
    ids: dict[str, list[str]] = {}
    strata: dict[str, dict[str, int]] = {}
    for s, n in SIZES.items():
        items = read_jsonl(EVAL / f"{s}.jsonl")
        pick = items if n is None else stratified(items, n, SEED + int(s[1:]))
        ids[s] = [it["id"] for it in pick]
        c: dict[str, int] = defaultdict(int)
        for it in pick:
            c["|".join(str(x) for x in _key(it))] += 1
        strata[s] = dict(sorted(c.items()))
    sha = {s: hashlib.sha256((EVAL / f"{s}.jsonl").read_bytes()).hexdigest() for s in SIZES}
    rec = {"seed": SEED, "sizes": {s: len(v) for s, v in ids.items()}, "total": sum(len(v) for v in ids.values()),
           "source_sha256": sha, "strata": strata, "ids": ids,
           "note": "fixed before any arm was run; every CPU arm is scored on exactly these ids"}
    OUT.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: rec[k] for k in ("sizes", "total")}, indent=2))


if __name__ == "__main__":
    main()
