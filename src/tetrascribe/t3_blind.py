"""Add the gold-labeled independent T3 intents to eval_sets/t3.jsonl.

  python -m tetrascribe.t3_blind     # then: python -m tetrascribe.freeze

Every gold policy must pass the full verifier (syntax, strict schema, catalog, behavior on its own traces, lint),
so a gold label can never be something the tool itself would reject.
"""
from __future__ import annotations

import collections
import json

from .build import EVAL, policy_item, read_jsonl, refusal_item, write_jsonl
from .data.t3_blind_labels import LABELS
from .freeze import blind_lines
from .ir import validate_ir
from .verify import verify_text

SOURCE = "blind_independent"


def build() -> list[dict]:
    lines = blind_lines()
    if len(lines) != len(LABELS):
        raise SystemExit(f"{len(lines)} intents but {len(LABELS)} labels")
    items, base = [], [x for x in read_jsonl(EVAL / "t3.jsonl") if x["meta"].get("source") != SOURCE]
    for (no, head, label), text in zip(LABELS, lines):
        if not text.startswith(head):
            raise SystemExit(f"label {no} does not match its line: {head!r} vs {text[:60]!r}")
        i = len(base) + len(items)
        if isinstance(label, tuple):
            items.append(refusal_item("T3", i, text, label[1], source=SOURCE, line=no))
            continue
        errs = validate_ir(label)
        if errs:
            raise SystemExit(f"label {no}: invalid IR {errs}")
        it = policy_item("T3", i, text, label, source=SOURCE, line=no)
        res = verify_text(it["gold_yaml"], it["gold_ir"], it["traces"], it["gold_verdicts"])
        if not (res.valid and res.behavior_ok and res.lint_ok):
            raise SystemExit(f"label {no}: gold fails the verifier: {res}")
        items.append(it)
    write_jsonl(EVAL / "t3.jsonl", base + items)
    return items


def main() -> None:
    items = build()
    kinds = collections.Counter(x["gold_kind"] for x in items)
    fams = collections.Counter((x["gold_ir"] or {}).get("family", "refusal") for x in items)
    modes = collections.Counter(x["meta"].get("mode") for x in items)
    print(json.dumps({"added": len(items), "kinds": kinds, "families": fams, "modes": modes}, indent=2))


if __name__ == "__main__":
    main()
