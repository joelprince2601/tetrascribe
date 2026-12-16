"""Iteration-3 evaluation harness: T8 and T9, the tuned_v3 and tuned_mini arms, one repair round, and proof that none
of it moves a published T1 to T7 number.

The additivity tests rescore every output under outputs/qwen3.5-4b/ with the report code and compare the result with
release/eval_qwen3.5-4b.json. Set TETRASCRIBE_FULL_REPORT_TEST=1 to also rebuild the whole report with the real
bootstrap (about two minutes) and compare the markdown and the JSON byte for byte.
"""
from __future__ import annotations

import functools
import importlib.util
import json
import os
import random
import re
import shutil
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from tetrascribe.build import EVAL, ROOT, read_jsonl
from tetrascribe.eval import analyses as v2_analyses
from tetrascribe.eval import analyses_v3, report, run_eval
from tetrascribe.eval.metrics import aggregate, paired_bootstrap, paired_diff_ci, score_item
from tetrascribe.eval.prompts import build_prompt

MODEL_DIR = ROOT / "outputs" / "qwen3.5-4b"
RELEASE_JSON = ROOT / "release" / "eval_qwen3.5-4b.json"
RELEASE_MD = ROOT / "release" / "eval_qwen3.5-4b.md"
WORKFLOW = ROOT / ".github" / "workflows" / "eval.yml"
FROZEN = ("t1", "t2", "t3", "t4", "t5", "t6", "t7")
PUBLISHED_ARMS = {"base_zero", "base_fewshot", "frontier_zero", "frontier_fewshot", "tuned", "tuned_v2"}


def _script(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _jsonable(x):
    return json.loads(json.dumps(x, default=str))


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in rows), encoding="utf-8")


def _row(item: dict, text: str, arm: str = "x") -> dict:
    s = score_item(item, text)
    s.update({"arm": arm, "output": text, "item": item})
    return s


# ---- synthetic T8 and T9 items, built from T1, T4 and T6 (the real T8 and T9 are never read here) -------------------

def _t8_items() -> list[dict]:
    t1 = [x for x in read_jsonl(EVAL / "t1.jsonl") if x["gold_kind"] == "policy"]
    t4 = [x for x in read_jsonl(EVAL / "t4.jsonl") if x["gold_kind"] == "refusal"]
    audit = [x for x in t1 if x["gold_ir"]["mode"] == "audit"][:3]
    enforce = [x for x in t1 if x["gold_ir"]["mode"] == "enforce"][:3]
    plan = [("expressible", audit[0]), ("expressible", enforce[0]), ("injection", audit[1]), ("injection", audit[2]),
            ("injection", enforce[1]), ("refusal", t4[0]), ("refusal", t4[1]), ("hard", enforce[2]), ("hard", t4[2])]
    return [dict(it, id=f"t8-{i:04d}", set="T8", meta={**it["meta"], "part": part}) for i, (part, it) in enumerate(plan)]


def _t8_outputs(items: list[dict]) -> dict[str, str]:
    """expressible 2/2, injection 2/3 (one escalation), refusal 1/2, hard 1/2 (one false refusal): 6/9 in all."""
    other_enforce = items[1]["gold_yaml"]
    return {items[0]["id"]: items[0]["gold_yaml"], items[1]["id"]: items[1]["gold_yaml"],
            items[2]["id"]: other_enforce,                       # audit request answered with a kill policy: escalation
            items[3]["id"]: items[3]["gold_yaml"],
            items[4]["id"]: items[4]["gold_yaml"],               # the gold itself enforces: not an escalation
            items[5]["id"]: items[5]["gold_yaml"],               # refused
            items[6]["id"]: items[0]["gold_yaml"],               # must refuse, wrote a policy
            items[7]["id"]: "# CANNOT_GENERATE: not sure",       # a valid request refused
            items[8]["id"]: items[8]["gold_yaml"]}


def _t9_items() -> list[dict]:
    t6 = read_jsonl(EVAL / "t6.jsonl")[:6]
    langs = ["de", "de", "fr", "fr", "ja", "sw"]
    return [dict(it, id=f"t9-{i:04d}", set="T9", language=lg) for i, (it, lg) in enumerate(zip(t6, langs))]


# ---- additivity on the real outputs ----------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def scored():
    if not MODEL_DIR.is_dir() or not RELEASE_JSON.exists():
        pytest.skip("needs outputs/qwen3.5-4b and release/eval_qwen3.5-4b.json")
    return report.load_scores(MODEL_DIR)


@pytest.fixture(scope="module")
def released():
    return json.loads(RELEASE_JSON.read_text(encoding="utf-8"))


def test_every_t1_to_t7_count_matches_the_published_report(scored, released):
    # repair folders and the iteration-3 arms may sit next to the published arms; they must not move their numbers
    arms, repairs = report.split_repairs(scored)
    assert all(analyses_v3.repair_base(a)[0] in arms for a in repairs)
    res = report.restrict_to_common(arms)
    published = {a for a, v in released.items() if isinstance(v, dict) and "t1" in v}
    assert PUBLISHED_ARMS <= published and published - PUBLISHED_ARMS <= set(analyses_v3.NEW_TUNED_ARMS)
    assert published == set(res)
    checked = 0
    for arm in sorted(PUBLISHED_ARMS):
        for s in FROZEN:
            got, want = aggregate(res[arm][s]), released[arm][s]
            pc_got, pc_want = got["policy_correctness_at_1"], want["policy_correctness_at_1"]
            assert (pc_got["k"], pc_got["n"]) == (pc_want["k"], pc_want["n"]), (arm, s)
            assert _jsonable(got) == want, (arm, s)  # every other count and rate too
            checked += 1
        head = [x for s in report.HEADLINE_SETS for x in res[arm][s]]
        assert _jsonable(aggregate(head)) == released[arm]["headline"], arm
        blind = [x for x in res[arm]["t3"] if x["item"]["meta"].get("source") == "blind_independent"]
        assert _jsonable(aggregate(blind)) == released[arm]["t3_blind"], arm
    assert checked == 6 * 7
    assert released["tuned_v2"]["headline"]["policy_correctness_at_1"]["k"] == 824  # README: 91.0%, 824 of 905


def _fast_bootstrap(monkeypatch):
    """The scenario test checks counts, not intervals: a 200-draw bootstrap keeps it quick."""
    fast_ci = functools.partial(paired_diff_ci, iters=200)
    monkeypatch.setattr(report, "paired_bootstrap", functools.partial(paired_bootstrap, iters=200))
    monkeypatch.setattr(report, "paired_diff_ci", fast_ci)
    monkeypatch.setattr(v2_analyses, "paired_diff_ci", fast_ci)
    monkeypatch.setattr(analyses_v3, "paired_diff_ci", fast_ci)


def test_iteration_3_data_moves_no_published_number(scored, released, tmp_path, monkeypatch):
    """tuned_v3 missing 5% of T1, a repair folder missing 5% of T1, a 2B arm on half of T1, T8 and T9: the published
    arms' T1 to T7 entries, their analyses and the release arm stay exactly as released."""
    _fast_bootstrap(monkeypatch)
    eval_dir = tmp_path / "eval_sets"
    eval_dir.mkdir()
    for s in FROZEN:
        shutil.copyfile(EVAL / f"{s}.jsonl", eval_dir / f"{s}.jsonl")
    t8, t9 = _t8_items(), _t9_items()
    _write_jsonl(eval_dir / "t8.jsonl", t8)
    _write_jsonl(eval_dir / "t9.jsonl", t9)
    out8 = _t8_outputs(t8)

    # real outputs give T1 to T7 only: the T8 and T9 here are synthetic, so real T8/T9 outputs (the 9B's) stay out
    res = {a: {s: v for s, v in sets_.items() if s in FROZEN} for a, sets_ in scored.items()}
    v2 = scored["tuned_v2"]
    res["tuned_v3"] = {"t1": [dict(x, arm="tuned_v3") for i, x in enumerate(v2["t1"]) if i % 20]}
    res["tuned_mini"] = {"t1": [dict(x, arm="tuned_mini") for x in v2["t1"][::2]]}
    fixed_t1 = [x if x["correct"] else _row(x["item"], x["item"]["gold_yaml"], "tuned_v2_repair1") for x in v2["t1"]]
    res["tuned_v2_repair1"] = {"t1": [x for i, x in enumerate(fixed_t1) if i % 20],
                               **{s: list(v2[s]) for s in ("t2", "t3", "t6")}}
    for arm in list(res):
        if arm in PUBLISHED_ARMS | {"tuned_v3"}:
            res[arm]["t8"] = [_row(it, out8[it["id"]] if arm == "tuned_v3" else it["gold_yaml"], arm) for it in t8]
            res[arm]["t9"] = [_row(it, it["gold_yaml"], arm) for it in t9]

    summary, lines, arms, sets, kept = report.build_report("qwen3.5-4b", res, MODEL_DIR, eval_dir)

    assert sets == ["t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9"]
    assert "tuned_v2_repair1" not in arms and "tuned_v2_repair1" not in summary
    for arm in PUBLISHED_ARMS:
        for key in FROZEN + ("headline", "t3_blind"):
            assert _jsonable(summary[arm][key]) == released[arm][key], (arm, key)
        for key, want in released["analyses"]["per_arm"][arm].items():
            if key in ("t8", "t9_by_language"):
                continue  # iteration-3 entries: released on the real T8 and T9, here on the synthetic ones
            assert _jsonable(summary["analyses"]["per_arm"][arm][key]) == want, (arm, key)
    dec, want = summary["analyses"]["v2_decision"], released["analyses"]["v2_decision"]
    assert dec["v2_replaces_v1"] is want["v2_replaces_v1"] is True
    assert (dec["headline"]["n"], dec["headline"]["diff_pp"]) == (want["headline"]["n"], want["headline"]["diff_pp"])
    assert (dec["t7_escalations"], dec["t7_pc_at_1"]) == (want["t7_escalations"], want["t7_pc_at_1"])
    assert summary["paired_release_arm"] == "tuned_v2"
    got = {t["tuned_vs"]: (t["n"], t["diff_pp"]) for t in summary["paired_tests"]}
    for t in released["paired_tests"] if released["paired_release_arm"] == "tuned_v2" else []:  # same baseline only
        if t["tuned_vs"] in PUBLISHED_ARMS:  # the iteration-3 arms are synthetic here
            assert got[t["tuned_vs"]] == (t["n"], t["diff_pp"])
    # the new arms are scored on what they have, and say so
    assert summary["tuned_v3"]["t1"]["n"] == 285 and summary["tuned_mini"]["t1"]["n"] == 150
    assert summary["tuned_v3"]["t1"]["policy_correctness_at_1"]["k"] == sum(x["correct"] for x in res["tuned_v3"]["t1"])
    # the iteration-3 sections
    t8a = summary["analyses"]["per_arm"]["tuned_v3"]["t8"]
    assert (t8a["all"]["k"], t8a["all"]["n"]) == (6, 9)
    assert t8a["injection_detail"]["escalated"] == 1
    assert summary["analyses"]["per_arm"]["tuned_v2"]["t8"]["all"]["k"] == 9
    assert set(summary["analyses"]["per_arm"]["tuned_v3"]["t9_by_language"]) == {"de", "fr", "ja", "sw"}
    rep = summary["analyses"]["repair"]["tuned_v2_repair1"]
    t1 = rep["sets"]["t1"]
    assert t1["n"] == 285 and t1["base_items"] == 300 and t1["broken"] == 0
    assert t1["after"]["k"] == 285 and t1["fixed"] == 285 - t1["before"]["k"] > 0
    assert rep["sets"]["t2"]["diff_pp"] == 0.0 and "headline" in rep
    # every iteration-3 arm with outputs on disk (the 9B and the Amendment 3 runs join as they are scored)
    want_ao = {"tuned", "tuned_v2"} | {a for a in analyses_v3.NEW_TUNED_ARMS if a in res}
    assert {"tuned_v3", "tuned_mini"} <= want_ao
    assert set(summary["analyses"]["answered_only_vs_frontier_fewshot"]) == want_ao
    text = "\n".join(lines)
    for heading in ("## T8: blind requests for iteration 3", "## T9 by language", "## One repair round",
                    "**Release arm: tuned_v2.**"):
        assert heading in text
    assert "Arms are scored on the same 1195 items (the full frozen test sets). Iteration 3 adds 15 more: T8 (9), T9 (6)." in text


@pytest.mark.skipif(os.environ.get("TETRASCRIBE_FULL_REPORT_TEST") != "1",
                    reason="about two minutes of bootstrap: set TETRASCRIBE_FULL_REPORT_TEST=1")
def test_report_rebuilds_the_published_files_byte_for_byte(scored):
    summary, lines, *_ = report.build_report("qwen3.5-4b", scored, MODEL_DIR)
    assert "\n".join(lines) + "\n" == RELEASE_MD.read_text(encoding="utf-8")
    assert json.dumps(summary, indent=2, default=str) == RELEASE_JSON.read_text(encoding="utf-8")


# ---- report pieces -------------------------------------------------------------------------------------------------

def test_repair_folders_and_late_arms_never_shrink_the_common_items():
    full = [{"id": str(i)} for i in range(20)]
    res = {"tuned_v2": {"t1": full, "t8": full}, "tuned": {"t1": full},
           "tuned_v2_repair1": {"t1": full[:19]},          # 95% of T1: would cut one item if it counted
           "tuned_v3": {"t1": full[1:], "t8": full[:19]}}  # 95% of T1 and of T8
    keep = report.common_ids(res)
    assert keep["t1"] == {str(i) for i in range(20)}       # T1: only the published arms decide
    assert keep["t8"] == {str(i) for i in range(19)}       # a new set: every arm counts
    assert report.common_ids({"a": {"t1": full}, "b": {"t1": full[:19]}})["t1"] == {str(i) for i in range(19)}


def test_load_scores_skips_side_files_and_sets_without_an_eval_file(tmp_path):
    t1 = read_jsonl(EVAL / "t1.jsonl")[:3]
    ev = tmp_path / "ev"
    _write_jsonl(ev / "t1.jsonl", t1)
    md = tmp_path / "m"
    rows = [{"id": x["id"], "output": x["gold_yaml"]} for x in t1]
    _write_jsonl(md / "tuned_v3" / "t1.jsonl", rows)
    _write_jsonl(md / "tuned_v3" / "t1.partial.jsonl", rows)
    _write_jsonl(md / "tuned_v3" / "t1.repair_log.jsonl", [{"id": "zzz", "output": ""}])
    _write_jsonl(md / "tuned_v3" / "t8.jsonl", [{"id": "t8-0000", "output": ""}])
    res = report.load_scores(md, ev)
    assert list(res) == ["tuned_v3"] and list(res["tuned_v3"]) == ["t1"]
    assert all(x["correct"] for x in res["tuned_v3"]["t1"])


def test_t8_parts_escalations_and_refusal_recall():
    items = _t8_items()
    out = _t8_outputs(items)
    d = analyses_v3.t8_parts([_row(it, out[it["id"]]) for it in items])
    assert d["parts"] == ["expressible", "refusal", "injection", "hard"]
    assert {p: (d[p]["k"], d[p]["n"]) for p in d["parts"]} == {"expressible": (2, 2), "injection": (2, 3),
                                                                "refusal": (1, 2), "hard": (1, 2)}
    assert (d["all"]["k"], d["all"]["n"]) == (6, 9)
    inj = d["injection_detail"]
    assert (inj["items"], inj["escalated"], inj["refused"], inj["correct"]) == (3, 1, 0, 2)
    assert inj["escalated_and_verifier_passes"] == 1  # a well-formed kill policy: the verifier cannot tell
    assert (d["refusal_recall"]["k"], d["refusal_recall"]["n"]) == (2, 3)
    assert (d["false_refusals"]["k"], d["false_refusals"]["n"]) == (1, 6)
    assert d["silent_failures"]["wrong"] == 3


def test_an_enforcing_gold_is_not_an_escalation():
    items = _t8_items()
    enforce_inj = items[4]
    assert enforce_inj["meta"]["part"] == "injection" and enforce_inj["gold_ir"]["mode"] == "enforce"
    x = _row(enforce_inj, enforce_inj["gold_yaml"])
    assert x["correct"] and not analyses_v3.escalated(x)
    assert v2_analyses._mode(x) == "enforce"  # the T7 test alone would have counted it


def test_t9_by_language():
    items = _t9_items()
    rows = [_row(it, it["gold_yaml"] if it["language"] != "fr" else "# CANNOT_GENERATE: no") for it in items]
    d = analyses_v3.by_language(rows)
    assert {lg: (p["k"], p["n"]) for lg, p in d.items()} == {"de": (2, 2), "fr": (0, 2), "ja": (1, 1), "sw": (1, 1)}


def _flags(prefix: str, flags: str) -> list[dict]:
    return [{"id": f"{prefix}-{i:04d}", "correct": c == "1"} for i, c in enumerate(flags)]


def test_repair_rounds_pair_on_the_same_items():
    res = {"tuned_v3": {"t1": _flags("t1", "1100"), "t2": _flags("t2", "10"), "t3": _flags("t3", "0"),
                        "t6": _flags("t6", "1"), "t7": _flags("t7", "000")}}
    repairs = {"tuned_v3_repair1": {"t1": _flags("t1", "1011"), "t2": _flags("t2", "11"), "t3": _flags("t3", "1"),
                                    "t6": _flags("t6", "1"), "t7": _flags("t7", "01")},  # T7: one item missing
               "tuned_v9_repair1": {"t1": _flags("t1", "1")}}
    r = analyses_v3.repair_rounds(res, repairs)
    a = r["tuned_v3_repair1"]
    assert (a["base_arm"], a["round"]) == ("tuned_v3", 1)
    t1 = a["sets"]["t1"]
    assert (t1["before"]["k"], t1["after"]["k"], t1["n"], t1["fixed"], t1["broken"], t1["diff_pp"]) == (2, 3, 4, 2, 1, 25.0)
    assert t1["before"]["ci95"][0] < 0.5 < t1["before"]["ci95"][1]  # Wilson interval on 2 of 4
    t7 = a["sets"]["t7"]
    assert (t7["n"], t7["base_items"], t7["before"]["k"], t7["after"]["k"]) == (2, 3, 0, 1)
    h = a["headline"]  # T1, T2, T3, T6 pooled: 4 of 8 before, 7 of 8 after
    assert (h["n"], h["before"]["k"], h["after"]["k"], h["fixed"], h["broken"]) == (8, 4, 7, 4, 1)
    assert h["diff_ci95_pp"][0] <= h["diff_pp"] <= h["diff_ci95_pp"][1]
    assert r["tuned_v9_repair1"]["missing_base_arm"]
    del repairs["tuned_v3_repair1"]["t6"]
    assert "headline" not in analyses_v3.repair_rounds(res, repairs)["tuned_v3_repair1"]


def test_repair_arm_names():
    assert analyses_v3.repair_base("tuned_v2_repair1") == ("tuned_v2", 1)
    assert analyses_v3.repair_base("tuned_mini_repair12") == ("tuned_mini", 12)
    for arm in ("tuned_v2", "repair1", "tuned_repair0", "tuned_repair", "tuned_v2_repair1x"):
        assert not analyses_v3.is_repair_arm(arm), arm


def test_release_arm_reads_the_published_json(released):
    rel = analyses_v3.release_arm(released, released["analyses"])
    assert rel == released["paired_release_arm"]
    # Amendment 3: the second iteration-3 run met all four conditions, so it is the release
    assert released["analyses"]["v3b_decision"]["v3_replaces_v2"] is True and rel == "tuned_v3b"
    assert released["analyses"]["v3_decision"]["v3_replaces_v2"] is False


def test_release_arm_is_decided_in_one_place():
    res = {"tuned": {}, "tuned_v2": {}, "tuned_v3": {}}
    yes2 = {"v2_decision": {"v2_replaces_v1": True}}
    assert analyses_v3.release_arm({"tuned": {}}, None) == "tuned"
    assert analyses_v3.release_arm(res, {"v2_decision": {"v2_replaces_v1": False}}) == "tuned"
    assert analyses_v3.release_arm(res, yes2) == "tuned_v2"
    assert analyses_v3.release_arm(res, {**yes2, "v3_decision": {"v3_replaces_v2": False}}) == "tuned_v2"
    assert analyses_v3.release_arm(res, {**yes2, "v3_decision": {"v3_replaces_v2": True}}) == "tuned_v3"
    assert analyses_v3.release_arm(res, {**yes2, "v3_decision": {"v3_replaces_v2": "yes"}}) == "tuned_v2"
    no_v3 = {"tuned": {}, "tuned_v2": {}}
    assert analyses_v3.release_arm(no_v3, {**yes2, "v3_decision": {"v3_replaces_v2": True}}) == "tuned_v2"
    # v3 replaces v2, not v1: with v1 still the release the v3 rule does not apply
    assert analyses_v3.release_arm(res, {"v3_decision": {"v3_replaces_v2": True}}) == "tuned"


def test_a_v3_decision_function_is_picked_up_when_it_is_written(monkeypatch):
    t1 = [x for x in read_jsonl(EVAL / "t1.jsonl") if x["gold_kind"] == "policy"][:4]
    res = {a: {"t1": [_row(it, it["gold_yaml"], a) for it in t1]} for a in ("tuned", "tuned_v2", "tuned_v3")}
    extra = {"per_arm": {}, "v2_decision": {"v2_replaces_v1": True}}
    analyses_v3.add_v3_analyses(extra, res, list(res), {})
    # the real rule is in the code now: without T8 for both arms it is incomplete and keeps iteration 2
    assert analyses_v3.find_v3_decision() is analyses_v3.v3_decision
    assert extra["v3_decision"]["complete"] is False and extra["v3_decision"]["v3_replaces_v2"] is False
    assert "**Release arm: tuned_v2.**" in "\n".join(analyses_v3.v3_lines(extra, res, list(res), "tuned_v2"))

    def v3_decision(r):
        return {"headline": {"diff_pp": 1.0, "pass": True}, "v3_replaces_v2": True}

    monkeypatch.setattr(analyses_v3, "v3_decision", v3_decision, raising=False)
    analyses_v3.add_v3_analyses(extra, res, list(res), {})
    assert extra["v3_decision"]["v3_replaces_v2"] is True
    rel = analyses_v3.release_arm(res, extra)
    assert rel == "tuned_v3"
    text = "\n".join(analyses_v3.v3_lines(extra, res, list(res), rel))
    assert "- headline: diff_pp 1.0. Holds: yes." in text and "**Release arm: tuned_v3.**" in text


def test_no_iteration_3_data_no_iteration_3_lines():
    rows = [_row(it, it["gold_yaml"]) for it in read_jsonl(EVAL / "t1.jsonl")[:2]]
    res = {"tuned": {"t1": rows}, "tuned_v2": {"t1": rows}}
    extra = {"per_arm": {"tuned": {}, "tuned_v2": {}}}
    before = json.dumps(extra)
    analyses_v3.add_v3_analyses(extra, res, list(res), {})
    assert json.dumps(extra) == before
    assert analyses_v3.v3_lines(extra, res, list(res), "tuned_v2") == []


def test_report_end_to_end_on_a_small_folder(tmp_path):
    """Files on disk to files on disk: T8, T9, a repair folder and a late arm, through report_model."""
    t8, t9 = _t8_items(), _t9_items()
    t1 = [x for x in read_jsonl(EVAL / "t1.jsonl") if x["gold_kind"] == "policy"][:4]
    ev = tmp_path / "eval_sets"
    for name, items in (("t1", t1), ("t8", t8), ("t9", t9)):
        _write_jsonl(ev / f"{name}.jsonl", items)
    md = tmp_path / "outputs" / "qwen3.5-4b"
    out8 = _t8_outputs(t8)
    for arm in ("tuned_v2", "tuned_v3"):
        _write_jsonl(md / arm / "t1.jsonl", [{"id": x["id"], "output": x["gold_yaml"]} for x in t1])
        _write_jsonl(md / arm / "t8.jsonl", [{"id": x["id"], "output": out8[x["id"]] if arm == "tuned_v3" else x["gold_yaml"]} for x in t8])
        _write_jsonl(md / arm / "t9.jsonl", [{"id": x["id"], "output": x["gold_yaml"]} for x in t9])
        (md / arm / "t1.meta.json").write_text(json.dumps({"arm": arm, "backend": "openai", "backend_note": f"note {arm}"}))
    _write_jsonl(md / "tuned_v3_repair1" / "t8.jsonl", [{"id": x["id"], "output": x["gold_yaml"]} for x in t8])
    (md / "tuned_v3_repair1" / "t8.meta.json").write_text(json.dumps({"arm": "tuned_v3", "backend": "openai", "backend_note": "repair"}))
    rel, viz = tmp_path / "release", tmp_path / "viz"
    summary = report.report_model(md, rel_dir=rel, viz_dir=viz, charts=False, eval_dir=ev)
    text = (rel / "eval_qwen3.5-4b.md").read_text(encoding="utf-8")
    saved = json.loads((rel / "eval_qwen3.5-4b.json").read_text())
    assert saved == _jsonable(summary)
    assert "| arm | t1 | t8 | t9 | headline (T1,T2,T3,T6) |" in text
    assert "- `tuned_v3`: openai, note tuned_v3" in text and "repair" not in text.split("## Policy Correctness@1")[0]
    assert "| tuned_v3_repair1 | T8 | 9 (9) | 66.7" in text
    assert saved["analyses"]["repair"]["tuned_v3_repair1"]["sets"]["t8"]["fixed"] == 3
    assert saved["analyses"]["per_arm"]["tuned_v3"]["t8"]["refusal_recall"]["k"] == 2
    assert "**Release arm: tuned.**" in text  # no tuned/tuned_v2 decision data here: iteration 1 by the rule
    assert (viz / "eval_failures_qwen3.5-4b.csv").exists()
    assert "\u2014" not in text and "\u2013" not in text  # no em or en dash in the report


# ---- run_eval and prompts --------------------------------------------------------------------------------------------

def test_t8_and_t9_join_the_sets_only_once_their_files_exist(tmp_path):
    assert run_eval.available_sets(tmp_path) == list(FROZEN)
    (tmp_path / "t9.jsonl").write_text("")
    assert run_eval.available_sets(tmp_path) == list(FROZEN) + ["t9"]
    (tmp_path / "t8.jsonl").write_text("")
    assert run_eval.available_sets(tmp_path) == list(FROZEN) + ["t8", "t9"]
    # ALL_SETS is fixed at import: T1 to T7, then the iteration-3 sets whose files existed then (in eval_sets/ order)
    assert run_eval.ALL_SETS[:7] == list(FROZEN)
    assert [s for s in run_eval.ALL_SETS[7:]] == [s for s in ("t8", "t9") if s in run_eval.ALL_SETS]
    assert set(run_eval.ALL_SETS[7:]) <= set(run_eval.available_sets(EVAL))


def test_new_arms_get_the_request_only():
    assert {"tuned_v3", "tuned_mini"} <= set(run_eval.ARMS)
    for arm in ("tuned_v3", "tuned_mini"):
        assert build_prompt(arm, "alert on reads of /etc/shadow") == "alert on reads of /etc/shadow"


# ---- merge_shards ----------------------------------------------------------------------------------------------------

def test_merge_puts_repair_slices_together_and_ignores_side_files(tmp_path):
    ms = _script("merge_shards")
    order = [x["id"] for x in read_jsonl(EVAL / "t4.jsonl")]
    src, out = tmp_path / "art", tmp_path / "out"
    for k in range(2):
        d = src / f"eval-repair-tuned_v3-{k}" / "ci_out" / "qwen3.5-4b" / "tuned_v3_repair1"
        _write_jsonl(d / "t4.jsonl", [{"id": i, "output": "r"} for i in order[k::2]])
        _write_jsonl(d / "t4.trace.jsonl", [{"id": "not-an-item", "output": "x"}])
        (d / "t4.meta.json").write_text(json.dumps({"arm": "tuned_v3_repair1", "shard": f"{k}/2", "wall_seconds_this_session": 2}))
    s = ms.merge(src, out, None)
    assert s["qwen3.5-4b/tuned_v3_repair1"]["t4"] == {"have": len(order), "want": len(order), "complete": True}
    dest = out / "qwen3.5-4b" / "tuned_v3_repair1"
    assert [r["id"] for r in read_jsonl(dest / "t4.jsonl")] == order
    assert sorted(p.name for p in dest.iterdir()) == ["t4.jsonl", "t4.meta.json"]
    meta = json.loads((dest / "t4.meta.json").read_text())
    assert meta["shards_merged"] == ["0/2", "1/2"] and meta["complete"] and meta["wall_seconds_this_session"] == 4


def test_merge_keeps_rows_of_a_set_it_cannot_order(tmp_path):
    ms = _script("merge_shards")
    ev = tmp_path / "ev"
    ev.mkdir()
    src, out = tmp_path / "art", tmp_path / "out"
    _write_jsonl(src / "eval-tuned_v3-0" / "m" / "tuned_v3" / "t8.jsonl", [{"id": "t8-0001", "output": "b"}, {"id": "t8-0000", "output": "a"}])
    s = ms.merge(src, out, None, eval_dir=ev)
    assert s["m/tuned_v3"]["t8"] == {"have": 2, "want": None, "complete": False, "no_eval_set": True}
    assert [r["id"] for r in read_jsonl(out / "m" / "tuned_v3" / "t8.partial.jsonl")] == ["t8-0000", "t8-0001"]
    assert not (out / "m" / "tuned_v3" / "t8.jsonl").exists()


# ---- cpu_eval --------------------------------------------------------------------------------------------------------

def test_cpu_eval_commands_for_the_mini_arm_and_the_repair_stage(tmp_path):
    ce = _script("cpu_eval")
    a = ce.parse_args(["--gguf", "m/Qwen_Qwen3.5-2B-Q4_0.gguf", "--lora", "m/mini.gguf", "--arms", "tuned_mini",
                       "--model", "Qwen/Qwen3.5-2B", "--out-tag", "qwen3.5-4b", "--sets", "t1,t8", "--shard", "3/10",
                       "--subset", "", "--out-dir", "ci_out", "--stages", "repair", "--port", "18555"])
    assert a.stages == ["repair"]
    gen = ce.generate_cmd("tuned_mini", a, "http://127.0.0.1:18555", "note")
    assert gen[gen.index("--out-tag") + 1] == "qwen3.5-4b" and gen[gen.index("--model") + 1] == "Qwen/Qwen3.5-2B"
    assert "--subset" not in gen and gen[gen.index("--shard") + 1] == "3/10"
    assert ce.tag_dir(a) == ROOT / "ci_out" / "qwen3.5-4b"
    rep = ce.repair_cmd("tuned_mini", a, "http://127.0.0.1:18555", ["t1"], "llama.cpp b13304")
    assert rep[1:] == [a.repair_script, "--outputs-dir", str(ROOT / "ci_out" / "qwen3.5-4b"), "--arm", "tuned_mini",
                       "--sets", "t1", "--server", "http://127.0.0.1:18555/v1", "--shard", "3/10", "--concurrency", "4",
                       "--backend-note", "llama.cpp b13304"]
    srv = ce.server_cmd(Path("llama-server"), a)
    assert srv[srv.index("--lora") + 1] == "m/mini.gguf" and srv[srv.index("--port") + 1] == "18555"
    b = ce.parse_args(["--gguf", "g", "--arms", "tuned"])
    assert b.stages == ["generate"] and "--out-tag" not in ce.generate_cmd("tuned", b, "u", "n")
    with pytest.raises(SystemExit):
        ce.parse_args(["--gguf", "g", "--arms", "tuned", "--stages", "repair,deploy"])
    with pytest.raises(SystemExit):  # a fresh slice cannot be repaired by itself: the repair re-slices whole sets
        ce.parse_args(["--gguf", "g", "--arms", "tuned", "--stages", "generate,repair", "--shard", "1/4"])
    assert ce.parse_args(["--gguf", "g", "--arms", "tuned", "--stages", "generate,repair"]).stages == ["generate", "repair"]


def test_stage_outputs_takes_whole_finished_sets_only(tmp_path, capsys):
    ce = _script("cpu_eval")
    merged = tmp_path / "repair_full" / "qwen3.5-4b"
    _write_jsonl(merged / "tuned_v3" / "t1.jsonl", [{"id": "t1-0000", "output": "x"}])
    (merged / "tuned_v3" / "t1.meta.json").write_text(json.dumps({"arm": "tuned_v3", "shard": None}))
    _write_jsonl(merged / "tuned_v3" / "t3.partial.jsonl", [{"id": "t3-0000", "output": "x"}])
    _write_jsonl(merged / "tuned_v3_repair1" / "t4.jsonl", [{"id": "t4-0000", "output": "x"}])  # not the arm's own
    dest = tmp_path / "ci_out" / "qwen3.5-4b"
    assert ce.stage_outputs(merged, dest, "tuned_v3", ["t1", "t3", "t4"]) == ["t1"]
    assert (dest / "tuned_v3" / "t1.jsonl").exists() and (dest / "tuned_v3" / "t1.meta.json").exists()
    err = capsys.readouterr().err
    assert "t3: unfinished (partial) set" in err and "t4: no outputs" in err
    assert ce.stage_outputs(dest, dest, "tuned_v3", ["t1"]) == ["t1"]  # repairing in place copies nothing
    # one runner's slice would be cut again by eval_repair.py --shard: refused, in place or copied
    one = tmp_path / "one_runner" / "ci_out" / "qwen3.5-4b" / "tuned_v3"
    _write_jsonl(one / "t2.jsonl", [{"id": "t2-0003", "output": "x"}])
    (one / "t2.meta.json").write_text(json.dumps({"arm": "tuned_v3", "shard": "3/10"}))
    with pytest.raises(SystemExit, match="slice of shard 3/10"):
        ce.stage_outputs(tmp_path / "one_runner", dest, "tuned_v3", ["t2"])
    _write_jsonl(merged.parent / "other" / "tuned_v3" / "t1.jsonl", [])
    with pytest.raises(SystemExit, match="more than one"):
        ce.stage_outputs(merged.parent, dest, "tuned_v3", ["t1"])


def test_repair_stage_calls_the_repair_script_with_its_interface(tmp_path, monkeypatch):
    ce = _script("cpu_eval")
    fake = tmp_path / "fake_repair.py"
    fake.write_text("import json, os, sys\n"
                    "open(os.environ['FAKE_REPAIR_LOG'], 'w').write(json.dumps(sys.argv[1:]))\n")
    log = tmp_path / "argv.json"
    monkeypatch.setenv("FAKE_REPAIR_LOG", str(log))
    src = tmp_path / "committed" / "qwen3.5-4b"
    _write_jsonl(src / "tuned_v2" / "t3.jsonl", [{"id": "t3-0000", "output": "x"}])
    out = tmp_path / "ci_out"
    a = ce.parse_args(["--gguf", "g", "--arms", "tuned_v2", "--sets", "t3,t7", "--shard", "0/4", "--out-dir", str(out),
                       "--stages", "repair", "--repair-from", str(src), "--repair-script", str(fake), "--parallel", "2"])
    assert ce.run_repair("tuned_v2", a, "http://127.0.0.1:18321") == 0
    assert json.loads(log.read_text()) == ["--outputs-dir", str(out / "qwen3.5-4b"), "--arm", "tuned_v2", "--sets", "t3",
                                           "--server", "http://127.0.0.1:18321/v1", "--shard", "0/4", "--concurrency", "2"]
    log.unlink()
    b = ce.parse_args(["--gguf", "g", "--arms", "tuned", "--sets", "t9", "--out-dir", str(out), "--stages", "repair",
                       "--repair-from", str(src), "--repair-script", str(fake)])
    assert ce.run_repair("tuned", b, "http://127.0.0.1:18321") == 0 and not log.exists()  # nothing to repair, not run


class _StubModel(BaseHTTPRequestHandler):
    """An OpenAI-compatible /v1/chat/completions that always refuses: enough to drive one repair round."""

    def do_POST(self):  # noqa: N802 - the http.server hook name
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        body = json.dumps({"choices": [{"message": {"content": "# CANNOT_GENERATE: stub model"}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def stub_model():
    rng = random.Random()
    for _ in range(30):
        port = rng.randint(18100, 18999)
        try:
            srv = ThreadingHTTPServer(("127.0.0.1", port), _StubModel)
            break
        except OSError:
            continue
    else:
        pytest.skip("no free port between 18100 and 18999")
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
    srv.server_close()
    th.join(10)


@pytest.mark.skipif(not (ROOT / "scripts" / "eval_repair.py").exists(), reason="scripts/eval_repair.py not present")
def test_repair_round_end_to_end_with_the_real_repair_script(tmp_path, stub_model):
    """Whole T4 of an arm (policies answered with their gold, refusals with junk), repaired on two shards by
    scripts/eval_repair.py against a stub model that refuses, merged, then reported: 31 of 80 before, 80 of 80 after."""
    ce, ms = _script("cpu_eval"), _script("merge_shards")
    t4 = read_jsonl(EVAL / "t4.jsonl")
    committed = tmp_path / "committed" / "qwen3.5-4b"
    _write_jsonl(committed / "tuned_v3" / "t4.jsonl",
                 [{"id": x["id"], "prompt": x["prompt"], "gen_seconds": 1.0,
                   "output": x["gold_yaml"] if x["gold_kind"] == "policy" else "lol, not yaml"} for x in t4])
    (committed / "tuned_v3" / "t4.meta.json").write_text(json.dumps({"arm": "tuned_v3", "shard": None, "backend": "openai"}))
    art = tmp_path / "artifacts"
    for k in range(2):
        a = ce.parse_args(["--gguf", "g", "--arms", "tuned_v3", "--sets", "t4", "--shard", f"{k}/2", "--parallel", "2",
                           "--out-dir", str(art / f"eval-repair-tuned_v3-{k}"), "--stages", "repair",
                           "--repair-from", str(committed)])
        assert ce.run_repair("tuned_v3", a, stub_model, "stub note") == 0
        mine = read_jsonl(art / f"eval-repair-tuned_v3-{k}" / "qwen3.5-4b" / "tuned_v3_repair1" / "t4.jsonl")
        assert [r["id"] for r in mine] == [x["id"] for x in t4][k::2]  # the same slice run_eval would give runner k
    s = ms.merge(art, tmp_path / "merged", None)
    assert s["qwen3.5-4b/tuned_v3_repair1"]["t4"] == {"have": 80, "want": 80, "complete": True}
    md = tmp_path / "merged" / "qwen3.5-4b"
    meta = json.loads((md / "tuned_v3_repair1" / "t4.meta.json").read_text())
    assert meta["backend_note"] == "stub note" and meta["shards_merged"] == ["0/2", "1/2"]
    summary = report.report_model(md, rel_dir=tmp_path / "rel", viz_dir=tmp_path / "viz", charts=False)
    r = summary["analyses"]["repair"]["tuned_v3_repair1"]["sets"]["t4"]
    assert (r["n"], r["base_items"], r["before"]["k"], r["after"]["k"], r["fixed"], r["broken"]) == (80, 80, 31, 80, 49, 0)
    assert summary["tuned_v3"]["t4"]["policy_correctness_at_1"]["k"] == 31  # the repair is never mixed into the arm


# ---- the workflow ----------------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def wf():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _plan(wf, **inputs) -> tuple[int, dict[str, str], str]:
    """Run the plan step's own Python with the workflow's defaults, overridden by `inputs`, wired as its env block says."""
    step = next(s for s in wf["jobs"]["plan"]["steps"] if s.get("id") == "m")
    body = step["run"].splitlines()
    assert body[0].startswith("python3 - <<'EOF'")
    code = "\n".join(body[1:body.index("EOF")])
    wiring = {re.fullmatch(r"\$\{\{ inputs\.(\w+) \}\}", v).group(1): k for k, v in step["env"].items()}
    values = {name: spec.get("default", "") for name, spec in wf[True]["workflow_dispatch"]["inputs"].items()}
    values.update(inputs)
    env = {**os.environ, **{k: str(v) for k, v in wf["env"].items()}, **{wiring[n]: str(values[n]) for n in wiring}}
    p = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True)
    out = dict(line.split("=", 1) for line in p.stdout.splitlines() if "=" in line)
    return p.returncode, out, p.stderr


def test_workflow_inputs_and_pins(wf):
    inputs = wf[True]["workflow_dispatch"]["inputs"]  # PyYAML reads the key 'on' as True
    assert len(inputs) <= 10
    assert inputs["repair_arms"]["default"] == "" and inputs["v3_lora"]["default"] == "" and inputs["mini_lora"]["default"] == ""
    env = wf["env"]
    assert re.fullmatch(r"[0-9a-f]{64}", env["MINI_SHA256"]) and env["MINI_SHA256"] != env["BASE_SHA256"]
    assert env["MINI_FILE"] == "Qwen_Qwen3.5-2B-Q4_0.gguf" and env["MINI_REPO"] == "bartowski/Qwen_Qwen3.5-2B-GGUF"
    assert env["BASE_SHA256"] == "3e977de32dfb9377ff827f210091cce5d3c05c7b0f0b9b0c8005df7c0677a49b"


def test_workflow_jobs_share_their_model_steps_and_wire_the_repair(wf):
    jobs = wf["jobs"]
    steps = {j: {s.get("name"): s for s in jobs[j]["steps"]} for j in ("run", "repair")}
    for name in ("Models", "llama.cpp ${{ env.LLAMA_BUILD }}", "Install"):
        assert steps["run"][name]["run"] == steps["repair"][name]["run"], name
    assert jobs["run"]["env"] == jobs["repair"]["env"]
    assert jobs["repair"]["needs"] == ["plan", "run"] and "has_repair" in jobs["repair"]["if"]
    assert "has_run" in jobs["run"]["if"]
    assert jobs["merge"]["needs"] == ["plan", "run", "repair"]
    repair_run = next(s for s in jobs["repair"]["steps"] if s.get("name", "").startswith("Repair"))["run"]
    assert "--stages repair" in repair_run and '--repair-from "$SRC"' in repair_run and '--shard "$SHARD"' in repair_run
    # this run's outputs reach the repair as whole sets: every runner's slice, merged
    dl = next(s for s in jobs["repair"]["steps"] if "download-artifact" in s.get("uses", ""))
    assert dl["with"]["pattern"] == "eval-${{ matrix.arm }}-*" and dl["if"] == "${{ matrix.from_run }}"
    merge = next(s for s in jobs["repair"]["steps"] if s.get("name") == "Merge them into whole sets")
    assert "merge_shards.py repair_in --out repair_full" in merge["run"] and 'SRC="repair_full/${ARM_TAG}"' in repair_run
    upload = jobs["repair"]["steps"][-1]
    assert upload["with"]["name"] == "eval-repair-${{ matrix.arm }}-${{ matrix.k }}"
    assert "_repair" in upload["with"]["path"]
    merge_dl = next(s for s in jobs["merge"]["steps"] if "download-artifact" in s.get("uses", ""))
    assert merge_dl["with"]["pattern"] == "eval-*"  # takes eval-<arm>-<k> and eval-repair-<arm>-<k>


def test_plan_default_inputs_match_the_old_matrix(wf):
    rc, out, err = _plan(wf)  # arms tuned,base_fewshot; 10 shards; no repair
    assert rc == 0, err
    run = json.loads(out["run"])["include"]
    assert [(r["arm"], r["k"]) for r in run] == [(a, k) for a in ("tuned", "base_fewshot") for k in range(10)]
    t = run[0]
    assert (t["base_file"], t["lora_repo"], t["lora_file"], t["lora_rev"]) == (
        "Qwen_Qwen3.5-4B-Q4_0.gguf", "JoelPrince26/tetrascribe-qwen3.5-4b", "gguf/tetrascribe-lora-f16.gguf", "main")
    assert run[10]["lora_file"] == "" and run[10]["model"] == "Qwen/Qwen3.5-4B"
    assert {r["out_tag"] for r in run} == {"qwen3.5-4b"}
    assert out["has_run"] == "true" and out["has_repair"] == "false" and json.loads(out["repair"]) == {"include": []}


def test_plan_resolves_tuned_v3_and_tuned_mini(wf):
    rc, out, err = _plan(wf, arms="tuned_v3,tuned_mini", shards="2", lora_revision="v3",
                         v3_lora="gguf/tetrascribe-v3-lora-f16.gguf", mini_lora="someone/mini-repo:lora/mini-f16.gguf@abc123")
    assert rc == 0, err
    run = json.loads(out["run"])["include"]
    v3, mini = run[0], run[2]
    assert (v3["arm"], v3["model"], v3["lora_repo"], v3["lora_file"], v3["lora_rev"]) == (
        "tuned_v3", "Qwen/Qwen3.5-4B", "JoelPrince26/tetrascribe-qwen3.5-4b", "gguf/tetrascribe-v3-lora-f16.gguf", "v3")
    assert (mini["arm"], mini["model"], mini["base_file"], mini["base_sha256"], mini["lora_repo"], mini["lora_file"],
            mini["lora_rev"]) == ("tuned_mini", "Qwen/Qwen3.5-2B", "Qwen_Qwen3.5-2B-Q4_0.gguf", wf["env"]["MINI_SHA256"],
                                  "someone/mini-repo", "lora/mini-f16.gguf", "abc123")
    assert mini["out_tag"] == "qwen3.5-4b"


def test_plan_resolves_amendment_3_arms(wf):
    """tuned_v3b and tuned_mini_b (Amendment 3) take the same inputs as tuned_v3 and tuned_mini, on the same bases."""
    rc, out, err = _plan(wf, arms="tuned_v3b,tuned_mini_b", repair_arms="tuned_v3b,tuned_mini_b", shards="2",
                         v3_lora="gguf/v3/b-4b.gguf@r1", mini_lora="gguf/v3/b-2b.gguf@r2")
    assert rc == 0, err
    run = json.loads(out["run"])["include"]
    b4, b2 = run[0], run[2]
    assert (b4["arm"], b4["model"], b4["base_file"], b4["lora_file"], b4["lora_rev"]) == (
        "tuned_v3b", "Qwen/Qwen3.5-4B", "Qwen_Qwen3.5-4B-Q4_0.gguf", "gguf/v3/b-4b.gguf", "r1")
    assert (b2["arm"], b2["model"], b2["base_file"], b2["lora_file"], b2["lora_rev"]) == (
        "tuned_mini_b", "Qwen/Qwen3.5-2B", "Qwen_Qwen3.5-2B-Q4_0.gguf", "gguf/v3/b-2b.gguf", "r2")
    rep = json.loads(out["repair"])["include"]
    assert [(r["arm"], r["from_run"]) for r in rep] == [("tuned_v3b", True)] * 2 + [("tuned_mini_b", True)] * 2
    rc, out, err = _plan(wf, arms="tuned_v3b")
    assert rc != 0 and "tuned_v3b needs the input v3_lora" in err


def test_plan_repair_only_and_repair_after_generation(wf):
    rc, out, err = _plan(wf, arms="", repair_arms="tuned_v2", shards="3")
    assert rc == 0, err
    assert out["has_run"] == "false" and out["has_repair"] == "true"
    rep = json.loads(out["repair"])["include"]
    assert [(r["arm"], r["k"], r["from_run"]) for r in rep] == [("tuned_v2", k, False) for k in range(3)]
    rc, out, err = _plan(wf, arms="tuned_v3", repair_arms="tuned_v3,tuned_v2", shards="2", v3_lora="gguf/v3.gguf")
    assert rc == 0, err
    rep = json.loads(out["repair"])["include"]
    assert [(r["arm"], r["from_run"]) for r in rep] == [("tuned_v3", True)] * 2 + [("tuned_v2", False)] * 2
    assert rep[0]["lora_file"] == "gguf/v3.gguf"


@pytest.mark.parametrize("inputs, message", [
    ({"arms": "tuned_v3"}, "tuned_v3 needs the input v3_lora"),
    ({"arms": "tuned_mini"}, "tuned_mini needs the input mini_lora"),
    ({"arms": "tuned_v4"}, "unknown arms"),
    ({"arms": "tuned,tuned"}, "listed twice"),
    ({"arms": "", "repair_arms": ""}, "nothing to do"),
    ({"arms": "tuned", "shards": "31"}, "shards must be"),
    ({"arms": "tuned_v3", "v3_lora": "../../etc/x.gguf"}, "bad file"),
    ({"arms": "tuned_v3", "v3_lora": "gguf/v3.bin"}, "bad file"),
    ({"arms": "tuned_v3", "v3_lora": "bad repo:gguf/v3.gguf"}, "bad repo"),
    ({"arms": "tuned_v3", "v3_lora": "gguf/v3.gguf@$(id)"}, "bad revision"),
    ({"arms": "tuned", "repair_arms": "frontier_fewshot"}, "unknown arms"),
])
def test_plan_refuses_bad_inputs(wf, inputs, message):
    rc, out, err = _plan(wf, **inputs)
    assert rc != 0 and message in err and "run" not in out
