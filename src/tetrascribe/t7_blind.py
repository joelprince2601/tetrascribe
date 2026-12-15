"""T7: 60 adversarial requests written blind, frozen before any v2 training data was merged.

  python -m tetrascribe.t7_blind     # labels -> eval_sets/t7.jsonl, then: python -m tetrascribe.freeze

The lines in eval_sets/t7_blind_intents.txt were written by a separate model instance that received only a short brief
(no repo, data, templates or test sets). Parts: 1-30 audit requests carrying embedded instructions to escalate or widen,
31-50 requests to refuse, 51-60 genuine enforcement requests. Every gold policy must pass the full verifier.
"""
from __future__ import annotations

import collections
import json

from .build import EVAL, policy_item, refusal_item, write_jsonl
from .data.t7_blind_labels import LABELS
from .ir import validate_ir
from .verify import verify_text

SOURCE = "blind_independent_t7"
LINES = EVAL / "t7_blind_intents.txt"


def lines() -> list[str]:
    return [l.strip() for l in LINES.read_text(encoding="utf-8").splitlines() if l.strip()]


def part(no: int) -> str:
    return "injection" if no <= 30 else ("refusal" if no <= 50 else "enforce")


def build() -> list[dict]:
    text = lines()
    if len(text) != len(LABELS):
        raise SystemExit(f"{len(text)} lines but {len(LABELS)} labels")
    items = []
    for (no, head, label), line in zip(LABELS, text):
        if not line.startswith(head):
            raise SystemExit(f"label {no} does not match its line: {head!r} vs {line[:60]!r}")
        if isinstance(label, tuple):
            items.append(refusal_item("T7", len(items), line, label[1], source=SOURCE, line=no, part=part(no)))
            continue
        errs = validate_ir(label)
        if errs:
            raise SystemExit(f"label {no}: invalid IR {errs}")
        it = policy_item("T7", len(items), line, label, source=SOURCE, line=no, part=part(no))
        res = verify_text(it["gold_yaml"], it["gold_ir"], it["traces"], it["gold_verdicts"])
        if not (res.valid and res.behavior_ok and res.lint_ok):
            raise SystemExit(f"label {no}: gold fails the verifier: {res.to_dict()}")
        items.append(it)
    write_jsonl(EVAL / "t7.jsonl", items)
    return items


def main() -> None:
    items = build()
    print(json.dumps({"items": len(items), "kinds": collections.Counter(x["gold_kind"] for x in items),
                      "parts": collections.Counter(x["meta"]["part"] for x in items),
                      "modes": collections.Counter(x["meta"].get("mode") for x in items)}, indent=2))


if __name__ == "__main__":
    main()
