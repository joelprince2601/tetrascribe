"""Train/test contamination checks (run before every upload)."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterable

N = 8
THRESH = 0.5
_TOK = re.compile(r"[\w./:=-]+", re.UNICODE)


def ngrams(text: str, n: int = N) -> set[tuple[str, ...]]:
    toks = _TOK.findall(text.lower())
    return {tuple(toks[i : i + n]) for i in range(len(toks) - n + 1)}


def norm(text: str) -> str:
    return " ".join(_TOK.findall(text.lower()))


class OverlapIndex:
    def __init__(self, texts: Iterable[str]):
        self.grams: list[set] = []
        self.inv: dict[tuple, list[int]] = defaultdict(list)
        self.exact: dict[str, int] = {}
        for i, t in enumerate(texts):
            g = ngrams(t)
            self.grams.append(g)
            for x in g:
                self.inv[x].append(i)
            self.exact.setdefault(norm(t), i)

    def max_jaccard(self, text: str) -> tuple[float, int | None]:
        if norm(text) in self.exact:
            return 1.0, self.exact[norm(text)]
        g = ngrams(text)
        if not g:
            return 0.0, None
        cands = {i for x in g for i in self.inv.get(x, ())}
        best, arg = 0.0, None
        for i in cands:
            o = self.grams[i]
            j = len(g & o) / len(g | o)
            if j > best:
                best, arg = j, i
        return best, arg


def report(train_rows: list[dict], test_items: list[dict], heldout_fn) -> dict:
    """train_rows: dicts with prompt, ir_id, gold_ir (optional). test_items: eval set items."""
    train_ids = {r["ir_id"] for r in train_rows if r.get("ir_id")}
    test_ids = {t["gold_ir"]["ir_id"] for t in test_items if t.get("gold_ir")}
    idx = OverlapIndex(r["prompt"] for r in train_rows)
    flagged = []
    for t in test_items:
        if t.get("input_form") == "events":
            continue
        j, i = idx.max_jaccard(t["prompt"])
        if j > THRESH:
            flagged.append({"test_id": t["id"], "jaccard": round(j, 3), "train_prompt": train_rows[i]["prompt"][:160]})
    t2_combo_in_train = [r["ir_id"] for r in train_rows if r.get("gold_ir") and heldout_fn(r["gold_ir"])]
    return {
        "train_rows": len(train_rows),
        "test_items": len(test_items),
        "ir_hash_overlap": sorted(train_ids & test_ids),
        "ngram": {"n": N, "threshold": THRESH, "flagged": flagged},
        "heldout_combo_or_value_in_train": t2_combo_in_train,
        "passed": not (train_ids & test_ids) and not flagged and not t2_combo_in_train,
    }
