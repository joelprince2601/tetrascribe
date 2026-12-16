"""The sensitivity rescorers in eval/analyses.py: each must forgive exactly the convention it names, and nothing else."""
import json
from pathlib import Path

from tetrascribe.eval.analyses import _basename_relaxed, _prefix_relaxed
from tetrascribe.eval.metrics import score_item
from tetrascribe.render import render

EVAL = Path(__file__).resolve().parents[1] / "eval_sets"


def _items(name):
    return [json.loads(l) for l in (EVAL / name).open(encoding="utf-8")]


def _row(item, text):
    s = score_item(item, text)
    s.update({"item": item, "output": text})
    return s


def test_bare_binary_path_is_forgiven_only_when_the_request_omits_it():
    it = next(x for x in _items("t2.jsonl") if "xmrig" in x["prompt"] and "/tmp/xmrig" not in x["prompt"]
              and any("/tmp/xmrig" in (e.get("path"), e.get("process")) for e in x["traces"]))
    gold = render(it["gold_ir"])
    assert _row(it, gold)["correct"]
    moved = gold.replace("/tmp/xmrig", "/usr/local/bin/xmrig")
    r = _row(it, moved)
    assert not r["correct"] and _basename_relaxed(r)
    wrong = gold.replace("/tmp/xmrig", "/usr/local/bin/other")
    assert not _basename_relaxed(_row(it, wrong))


def test_prefix_sibling_event_is_the_only_thing_forgiven():
    found = 0
    for it in _items("t1.jsonl"):
        g = it.get("gold_ir")
        if not g or g["hook"] != "security_file_permission" or len(g["match"][0]["values"]) != 1 or g["match"][0]["operator"] != "Prefix":
            continue
        v = g["match"][0]["values"][0]
        gold = render(g)
        r = _row(it, gold.replace(f'"{v}"', f'"{v}/"'))
        if r["correct"]:
            continue
        assert _prefix_relaxed(r), it["id"]
        assert not _prefix_relaxed(_row(it, gold.replace(f'"{v}"', '"/srv/elsewhere"'))), it["id"]
        found += 1
    assert found >= 3
