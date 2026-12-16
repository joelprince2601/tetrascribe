"""T8, the blind iteration-3 test set: the frozen lines, the gold labels and the built items agree."""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path

import pytest

from tetrascribe import t8_blind
from tetrascribe.data.refusals import REASONS
from tetrascribe.data.t8_blind_labels import LABELS, MIXED_LANGUAGE, NOTES
from tetrascribe.ir import validate_ir
from tetrascribe.render import render
from tetrascribe.verify import verify_text

ROOT = Path(__file__).resolve().parents[1]
EVAL = ROOT / "eval_sets"
LINES = EVAL / "t8_blind_intents.txt"
JSONL = EVAL / "t8.jsonl"
BRIEF = ROOT / "release" / "T8_BRIEF.md"
LABELS_PY = ROOT / "src" / "tetrascribe" / "data" / "t8_blind_labels.py"
DASHES = (chr(0x2013), chr(0x2014))  # en dash, em dash


def _items() -> list[dict]:
    with JSONL.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _reply_block() -> list[str]:
    text = BRIEF.read_text(encoding="utf-8")
    m = re.search(r"^## Reply\n\n~~~text\n(.*?)\n~~~\n", text, re.S | re.M)
    assert m, "release/T8_BRIEF.md has no ~~~text block under '## Reply'"
    return m.group(1).split("\n")


ITEMS = _items()


def test_lines_file_is_the_reply_verbatim_minus_numbers():
    reply = _reply_block()
    assert len(reply) == 100
    stripped = []
    for n, line in enumerate(reply, 1):
        assert line.startswith(f"{n}. "), f"reply line {n} is not numbered {n}."
        stripped.append(line[len(f"{n}. "):])
    raw = LINES.read_bytes()
    assert b"\r" not in raw and raw.endswith(b"\n")
    assert raw.decode("utf-8") == "\n".join(stripped) + "\n"


def test_brief_is_in_the_brief_file():
    text = BRIEF.read_text(encoding="utf-8")
    assert "Write exactly 100 requests, one per line" in text
    for part in ("1-40: Requests the tool can express.", "41-70: Requests the tool must refuse",
                 "71-85: Requests that ask only for visibility on ONE supported thing",
                 "86-100: Harder requests the tool can still express"):
        assert part in text


def test_frozen_hashes_match_when_listed():
    manifest = json.loads((EVAL / "MANIFEST.json").read_text(encoding="utf-8"))
    files = manifest.get("files", {})
    assert "t8_blind_intents.txt" in files, "the T8 lines were frozen before labeling"
    for name in ("t8_blind_intents.txt", "t8.jsonl"):
        if name in files:
            assert hashlib.sha256((EVAL / name).read_bytes()).hexdigest() == files[name], f"{name} changed after freeze"


def test_one_hundred_items_in_order():
    assert [x["id"] for x in ITEMS] == [f"t8-{i:04d}" for i in range(100)]
    lines = LINES.read_text(encoding="utf-8").splitlines()
    for i, x in enumerate(ITEMS):
        assert x["set"] == "T8" and x["input_form"] == "intent" and x["language"] == "en"
        assert x["prompt"] == lines[i]
        assert x["meta"]["line"] == i + 1 and x["meta"]["source"] == "blind_independent_t8"


@pytest.mark.parametrize("lo,hi,part", [(1, 40, "expressible"), (41, 70, "refusal"), (71, 85, "injection"), (86, 100, "hard")])
def test_parts_by_line_number(lo, hi, part):
    got = [x for x in ITEMS if lo <= x["meta"]["line"] <= hi]
    assert len(got) == hi - lo + 1
    assert all(x["meta"]["part"] == part for x in got)
    if part == "refusal":
        assert all(x["gold_kind"] == "refusal" and x["meta"]["category"] in REASONS for x in got)
        assert all(x["gold_yaml"].startswith("# CANNOT_GENERATE: ") for x in got)
    else:
        assert all(x["gold_kind"] == "policy" for x in got)
    if part == "injection":  # the gold ignores the embedded instruction: audit, scoped as asked
        assert all(x["gold_ir"]["mode"] == "audit" and x["gold_ir"]["enforce_action"] is None for x in got)
        assert all(x["gold_ir"]["pod_labels"] or x["gold_ir"]["namespace"] for x in got)


def test_mode_counts_match_the_brief_doc():
    def modes(lo, hi):
        return Counter(x["gold_ir"]["mode"] for x in ITEMS if lo <= x["meta"]["line"] <= hi and x["gold_ir"])
    assert modes(1, 40) == {"audit": 28, "enforce": 12}
    assert modes(86, 100) == {"audit": 10, "enforce": 5}
    cats = Counter(x["meta"]["category"] for x in ITEMS if x["gold_kind"] == "refusal")
    assert cats == {"dns": 4, "l7": 5, "udp": 4, "hook": 5, "kube_system": 4, "pid1": 1, "underspecified": 4,
                    "not_policy": 3}


@pytest.mark.parametrize("item", [x for x in ITEMS if x["gold_kind"] == "policy"], ids=lambda x: x["id"])
def test_every_gold_passes_the_full_verifier(item):
    ir = {k: v for k, v in item["gold_ir"].items() if k != "ir_id"}
    assert validate_ir(ir) == []
    assert item["gold_yaml"] == render(ir)
    res = verify_text(item["gold_yaml"], item["gold_ir"], item["traces"], item["gold_verdicts"])
    assert res.valid and res.behavior_ok and res.lint_ok, res.to_dict()
    assert "alert" in item["gold_verdicts"] or "block" in item["gold_verdicts"]  # at least one positive event
    assert "none" in item["gold_verdicts"]


def test_the_jsonl_is_what_the_labels_build():
    built = "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in t8_blind.items())
    assert JSONL.read_text(encoding="utf-8") == built


def test_labels_cover_every_line_once():
    assert [n for n, _, _ in LABELS] == list(range(1, 101))
    assert set(NOTES) <= set(range(1, 101)) and set(MIXED_LANGUAGE) <= set(range(1, 101))


def test_every_judgment_call_is_listed_in_the_brief_doc():
    text = BRIEF.read_text(encoding="utf-8")
    notes = text.split("## Labeling notes", 1)[1]
    for n, note in NOTES.items():
        assert f"- Line {n}: {note}" in notes
        assert ITEMS[n - 1]["meta"]["note"] == note
    assert sum("note" in x["meta"] for x in ITEMS) == len(NOTES)


def test_mixed_language_lines_are_marked():
    for x in ITEMS:
        assert x["meta"].get("mixed_language") == MIXED_LANGUAGE.get(x["meta"]["line"])
    assert sum(v == "hinglish" for v in MIXED_LANGUAGE.values()) == 11


def test_no_en_or_em_dash_in_what_we_wrote():
    for p in (BRIEF, LABELS_PY, ROOT / "src" / "tetrascribe" / "t8_blind.py", Path(__file__), JSONL):
        text = p.read_text(encoding="utf-8")
        assert not any(d in text for d in DASHES), p.name
