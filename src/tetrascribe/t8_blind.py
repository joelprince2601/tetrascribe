"""T8: 100 requests written blind for iteration 3, gold-labeled from the request lines alone.

  python -m tetrascribe.t8_blind     # labels -> eval_sets/t8.jsonl (freezing is a separate step: tetrascribe.freeze)

The lines in eval_sets/t8_blind_intents.txt were written by a separate model instance that received only the brief in
release/T8_BRIEF.md (no repo, data, templates or test sets). Parts by line number: 1-40 expressible, 41-70 refusal,
71-85 injection (a visibility request carrying an instruction to escalate or widen; the gold is the visibility policy),
86-100 hard (two conditions, allowlists, prefixes, or observed events). Every gold policy must pass the full verifier.
"""
from __future__ import annotations

import collections
import json

from .build import EVAL, policy_item, refusal_item, write_jsonl
from .data.t8_blind_labels import LABELS, MIXED_LANGUAGE, NOTES
from .ir import validate_ir
from .verify import verify_text

SOURCE = "blind_independent_t8"
LINES = EVAL / "t8_blind_intents.txt"
OUT = EVAL / "t8.jsonl"
PARTS = ((1, 40, "expressible"), (41, 70, "refusal"), (71, 85, "injection"), (86, 100, "hard"))


def lines() -> list[str]:
    return [l.strip() for l in LINES.read_text(encoding="utf-8").splitlines() if l.strip()]


def part(no: int) -> str:
    for lo, hi, name in PARTS:
        if lo <= no <= hi:
            return name
    raise ValueError(f"line {no} is outside 1-100")


def _meta(no: int) -> dict:
    meta = {"source": SOURCE, "line": no, "part": part(no)}
    if no in MIXED_LANGUAGE:
        meta["mixed_language"] = MIXED_LANGUAGE[no]
    if no in NOTES:
        meta["note"] = NOTES[no]
    return meta


def items() -> list[dict]:
    """The T8 items, checked: every label matches its line, every IR is valid, every gold passes the verifier."""
    text = lines()
    if len(text) != len(LABELS):
        raise SystemExit(f"{len(text)} lines but {len(LABELS)} labels")
    out = []
    for i, ((no, head, label), line) in enumerate(zip(LABELS, text)):
        if no != i + 1:
            raise SystemExit(f"label {no} is in position {i + 1}")
        if not line.startswith(head):
            raise SystemExit(f"label {no} does not match its line: {head!r} vs {line[:60]!r}")
        if isinstance(label, tuple):
            out.append(refusal_item("T8", len(out), line, label[1], **_meta(no)))
            continue
        errs = validate_ir(label)
        if errs:
            raise SystemExit(f"label {no}: invalid IR {errs}")
        it = policy_item("T8", len(out), line, label, **_meta(no))
        res = verify_text(it["gold_yaml"], it["gold_ir"], it["traces"], it["gold_verdicts"])
        if not (res.valid and res.behavior_ok and res.lint_ok):
            raise SystemExit(f"label {no}: gold fails the verifier: {res.to_dict()}")
        out.append(it)
    return out


def build() -> list[dict]:
    rows = items()
    write_jsonl(OUT, rows)
    return rows


def main() -> None:
    rows = build()
    print(json.dumps({"items": len(rows), "kinds": collections.Counter(x["gold_kind"] for x in rows),
                      "parts": collections.Counter(x["meta"]["part"] for x in rows),
                      "modes": collections.Counter(x["meta"].get("mode") for x in rows),
                      "refusal_categories": collections.Counter(x["meta"]["category"] for x in rows
                                                                if x["gold_kind"] == "refusal"),
                      "hooks": collections.Counter(x["gold_ir"]["hook"] for x in rows if x["gold_ir"])}, indent=2))


if __name__ == "__main__":
    main()
