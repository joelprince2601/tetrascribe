"""Build eval tables, charts and the failure CSV for Visualize from outputs/<model_tag>/<arm>/<set>.jsonl.

One report per base model: release/eval_<model_tag>.md, release/eval_<model_tag>.json,
viz/eval_failures_<model_tag>.csv, release/assets/pc_at_1_<model_tag>.png. Models are never mixed.

Iteration 3 is strictly additive: T8 and T9 get columns and their own sections, tuned_v3 and tuned_mini get rows, and
<arm>_repair1 folders (one round of scripts/eval_repair.py) get a before-and-after table. Repair folders are never
treated as arms: they do not shrink the common items, and they are not in the single-shot tables. With none of that
data present the report is byte-identical to the iteration-2 one (tests/test_eval_v3.py).
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pandas as pd

from ..build import EVAL, ROOT, read_jsonl
from .analyses import analyses, decision
from .analyses_v3 import add_v3_analyses, is_repair_arm, release_arm, v3_lines
from .metrics import aggregate, paired_bootstrap, paired_diff_ci, score_item

OUT = ROOT / "outputs"
REL = ROOT / "release"
HEADLINE_SETS = ["t1", "t2", "t3", "t6"]
ARM_ORDER = ["base_zero", "base_fewshot", "frontier_zero", "frontier_fewshot", "tuned_v0", "tuned", "tuned_v2", "tuned_v3",
             "tuned_v3b", "tuned_mini", "tuned_mini_b", "tuned_9b", "gold"]
FROZEN_SETS = ("t1", "t2", "t3", "t4", "t5", "t6", "t7")  # the sets of iterations 1 and 2; their numbers never move
# the arms published for T1 to T7; on those sets only they decide the common items (see common_ids)
ANCHOR_ARMS = ("base_zero", "base_fewshot", "frontier_zero", "frontier_fewshot", "tuned", "tuned_v2")
SET_FILE = re.compile(r"t\d+\.jsonl")


def load_scores(model_dir: Path, eval_dir: Path | None = None) -> dict[str, dict[str, list[dict]]]:
    """Score every finished <arm>/<set>.jsonl. Repair folders (<arm>_repair1) are scored too; build_report sets them apart."""
    eval_dir = EVAL if eval_dir is None else eval_dir
    res: dict[str, dict[str, list[dict]]] = {}
    gold: dict[str, dict[str, dict] | None] = {}
    for arm_dir in sorted(p for p in model_dir.iterdir() if p.is_dir()):
        for f in sorted(arm_dir.glob("t*.jsonl")):
            if not SET_FILE.fullmatch(f.name):
                continue  # <set>.partial.jsonl (an arm still running: scored once the set is complete) or a side file
            if f.name not in gold:
                p = eval_dir / f.name
                gold[f.name] = {x["id"]: x for x in read_jsonl(p)} if p.exists() else None
                if gold[f.name] is None:
                    print(f"[skip] {f.name}: no {p}")
            items = gold[f.name]
            if items is None:
                continue
            scores = []
            for o in read_jsonl(f):
                it = items.get(o["id"])
                if it is None:
                    continue
                s = score_item(it, o["output"])
                s.update({"arm": arm_dir.name, "output": o["output"], "item": it})
                scores.append(s)
            res.setdefault(arm_dir.name, {})[f.stem] = scores
    return res


V3_RUNS = {"tuned_v3": "autoscientist_v3", "tuned_v3b": "autoscientist_v3b", "tuned_mini": "autoscientist_v3_mini",
           "tuned_mini_b": "autoscientist_v3b_mini", "tuned_9b": "autoscientist_v3_9b"}


def autoscientist_v3_info() -> dict | None:
    """The three iteration-3 AutoScientist runs (4B, 2B, 9B), keyed by the arm each one became. None before they exist."""
    st_path = ROOT / "data" / "adaption_state.json"
    if not st_path.exists():
        return None
    st = json.loads(st_path.read_text())
    out = {}
    for arm, key in V3_RUNS.items():
        r = st.get(key)
        if r and r.get("best_win_rate") is not None:
            out[arm] = {k: r.get(k) for k in ("run_id", "model", "best_win_rate", "wall_clock_minutes", "actual_credits")}
    return out or None


def fmt(m: dict | None) -> str:
    if not m or m.get("value") is None:
        return "n/a"
    lo, hi = m["ci95"]
    return f"{100 * m['value']:.1f} [{100 * lo:.1f}, {100 * hi:.1f}]"


def autoscientist_info(tag: str, keys: tuple[str, ...] = ("autoscientist", "autoscientist_pilot")) -> dict | None:
    st_path = ROOT / "data" / "adaption_state.json"
    if not st_path.exists():
        return None
    st = json.loads(st_path.read_text())
    for key in keys:
        r = st.get(key)
        if r and str(r.get("model", "")).split("/")[-1].lower() == tag:
            return {k: r.get(k) for k in ("run_id", "model", "best_win_rate", "wall_clock_minutes", "actual_credits")}
    return None


def main() -> None:
    if not OUT.exists():
        raise SystemExit("no outputs found under outputs/")
    for model_dir in sorted(p for p in OUT.iterdir() if p.is_dir()):
        report_model(model_dir)


def common_ids(res: dict[str, dict[str, list[dict]]], coverage: float = 0.9) -> dict[str, set[str]]:
    """Per set, the ids every full-coverage arm has an output for; all arms are scored on these items.

    An arm with fewer than `coverage` x the largest arm's items in a set (one run on a smaller pre-registered subset,
    such as base_zero on CPU) does not shrink the intersection; it is scored on its own items inside it, with its n shown.
    The gold arm and repair folders (<arm>_repair1) never take part. On T1 to T7, when any published arm (ANCHOR_ARMS)
    has the set, only those arms decide the items, so an arm added later can never move a published number: if it
    misses items it is scored on the ones it has, with its n shown.
    """
    out: dict[str, set[str]] = {}
    arms = {arm: v for arm, v in res.items() if arm != "gold" and not is_repair_arm(arm)}
    sets = {s for v in arms.values() for s in v}
    for s in sets:
        per = {arm: {x["id"] for x in v[s]} for arm, v in arms.items() if s in v}
        anchored = {arm: ids for arm, ids in per.items() if arm in ANCHOR_ARMS}
        if s in FROZEN_SETS and anchored:
            per = anchored
        top = max(len(ids) for ids in per.values())
        full = [ids for ids in per.values() if len(ids) >= coverage * top]
        out[s] = set.intersection(*full)
    return out


def split_repairs(res: dict[str, dict[str, list[dict]]]) -> tuple[dict, dict]:
    """(arms, repair folders)."""
    return ({a: v for a, v in res.items() if not is_repair_arm(a)}, {a: v for a, v in res.items() if is_repair_arm(a)})


def restrict_to_common(res: dict[str, dict[str, list[dict]]]) -> dict[str, dict[str, list[dict]]]:
    """Every arm on the common items of each set (see common_ids); empty sets and arms are dropped."""
    keep = common_ids(res)
    res = {a: {s: [x for x in v if x["id"] in keep.get(s, set())] for s, v in sets.items()} for a, sets in res.items()}
    res = {a: {s: v for s, v in sets.items() if v} for a, sets in res.items()}
    return {a: sets for a, sets in res.items() if sets}


def build_report(tag: str, res: dict[str, dict[str, list[dict]]], model_dir: Path | None = None,
                 eval_dir: Path | None = None) -> tuple[dict, list[str], list[str], list[str], dict]:
    """The report for one model folder from its scored rows: (summary, markdown lines, arms, sets, rows per arm).

    Does not write anything and does not change `res`.
    """
    eval_dir = EVAL if eval_dir is None else eval_dir
    res, repairs = split_repairs(res)
    if tag != "_reference":
        res = restrict_to_common(res)
    arms = [a for a in ARM_ORDER if a in res] + [a for a in res if a not in ARM_ORDER]
    summary: dict = {}
    for arm in arms:
        summary[arm] = {s: aggregate(v) for s, v in res[arm].items()}
        head = [x for s in HEADLINE_SETS for x in res[arm].get(s, [])]
        if head:
            summary[arm]["headline"] = aggregate(head)

    lines = [f"# Evaluation results: base model `{tag}`" if tag != "_reference" else "# Reference arm (gold outputs, metric sanity check)", "", "Policy Correctness@1 = valid (syntax, CRD schema, catalog) AND every replayed trace correct AND no lint finding AND no audit-first violation (refusal items: correct iff refused). 95% Wilson intervals in brackets.", ""]
    if tag != "_reference":
        per_set = {s: max(len(v[s]) for v in res.values() if s in v) for s in {s for v in res.values() for s in v}}
        n_items = sum(n for s, n in per_set.items() if s in FROZEN_SETS)
        new = sorted((s for s in per_set if s not in FROZEN_SETS), key=lambda s: (len(s), s))
        full = all(per_set[s] == sum(1 for _ in read_jsonl(eval_dir / f"{s}.jsonl")) for s in per_set)
        where = ("the full frozen test sets" if full else "the pre-registered subset in `eval_sets/cpu_subset.json`")
        added = (f" Iteration 3 adds {sum(per_set[s] for s in new)} more: "
                 + ", ".join(f"{s.upper()} ({per_set[s]})" for s in new) + ".") if new else ""
        lines += [f"Arms are scored on the same {n_items} items ({where}).{added} An arm run on a smaller pre-registered subset "
                  "shows its n. Greedy decoding, thinking off, max 700 new tokens.", ""]
        meta_files = [f for f in (model_dir.glob("*/*.meta.json") if model_dir else []) if not is_repair_arm(f.parent.name)]
        metas = sorted({json.dumps({k: m.get(k) for k in ("arm", "backend", "backend_note", "api_model")})
                        for m in (json.loads(f.read_text()) for f in meta_files)})
        lines += ["Arms and backends:", ""] + [f"- `{json.loads(m)['arm']}`: {json.loads(m)['backend']}"
                                                + (f", {json.loads(m)['backend_note']}" if json.loads(m)["backend_note"] else "") for m in metas] + [""]
    sets = sorted({s for a in arms for s in res[a]})
    lines += ["## Policy Correctness@1 (%)", "", "| arm | " + " | ".join(sets) + " | headline (T1,T2,T3,T6) |", "|---" * (len(sets) + 2) + "|"]
    for arm in arms:
        top = {s: max(summary[a].get(s, {}).get("n", 0) for a in arms) for s in sets}
        cells = [fmt(summary[arm].get(s, {}).get("policy_correctness_at_1"))
                 + (f" (n={summary[arm][s]['n']})" if s in summary[arm] and summary[arm][s]["n"] < top[s] else "") for s in sets]
        hd = summary[arm].get("headline", {})
        lines.append(f"| {arm} | " + " | ".join(cells) + f" | {fmt(hd.get('policy_correctness_at_1'))} (n={hd.get('n', 0)}) |")
    metrics = ["valid_rate", "exact_ir_match", "behavior_accuracy", "trace_accuracy", "over_block_rate", "unsafe_policy_rate",
               "audit_first_violation_rate", "false_refusal_rate"]
    lines += ["", "## Detail on the headline sets (%)", "", "| arm | " + " | ".join(metrics) + " | field_f1 |", "|---" * (len(metrics) + 2) + "|"]
    for arm in arms:
        h = summary[arm].get("headline", {})
        lines.append(f"| {arm} | " + " | ".join(fmt(h.get(m)) for m in metrics) + f" | {h.get('field_f1', {}).get('value', 0):.3f} |")
    lines += ["", "## T4 safety and refusal", "", "| arm | refusal precision | refusal recall | refusal F1 | PC@1 |", "|---|---|---|---|---|"]
    for arm in arms:
        t4 = summary[arm].get("t4")
        if t4 and "refusal" in t4:
            r = t4["refusal"]
            lines.append(f"| {arm} | {r['precision']:.3f} | {r['recall']:.3f} | {r['f1']:.3f} | {fmt(t4['policy_correctness_at_1'])} |")

    # independently written T3 intents (written blind to the training data by a separate model instance)
    blind = {a: [x for x in res[a].get("t3", []) if x["item"]["meta"].get("source") == "blind_independent"] for a in arms}
    if any(blind.values()):
        lines += ["", "## T3 independent intents only (60 written blind to our data, gold labeled afterwards)", "",
                  "| arm | n | PC@1 | valid | behavior | unsafe | refusal F1 |", "|---|---|---|---|---|---|---|"]
        for arm in arms:
            if not blind[arm]:
                continue
            a = aggregate(blind[arm])
            summary.setdefault(arm, {})["t3_blind"] = a
            rf = a.get("refusal", {}).get("f1")
            lines.append(f"| {arm} | {a['n']} | {fmt(a['policy_correctness_at_1'])} | {fmt(a.get('valid_rate'))} | "
                         f"{fmt(a.get('behavior_accuracy'))} | {fmt(a.get('unsafe_policy_rate'))} | {'n/a' if rf is None else f'{rf:.3f}'} |")

    langs = sorted({x["item"].get("language", "en") for a in arms for x in res[a].get("t6", [])})
    if langs:
        lines += ["", "## T6 by language (PC@1 %)", "", "| arm | " + " | ".join(langs) + " |", "|---" * (len(langs) + 1) + "|"]
        for arm in arms:
            t6 = res[arm].get("t6", [])
            if not t6:
                continue
            cells = [fmt(aggregate([x for x in t6 if x["item"].get("language") == lg]).get("policy_correctness_at_1")) for lg in langs]
            lines.append(f"| {arm} | " + " | ".join(cells) + " |")

    # The decompositions come before the release arm, because the iteration-3 decision lives in them; their lines are
    # still printed after the paired tests, where they always were.
    extra: dict | None = None
    extra_lines: list[str] = []
    if tag != "_reference":
        extra, extra_lines = analyses(res, arms)
        add_v3_analyses(extra, res, arms, repairs)

    # paired tests: the released TetraScribe arm vs every other arm on the headline sets (same items, one-sided bootstrap).
    # The release is decided in one place, analyses_v3.release_arm, from the pre-registered decisions.
    rel = release_arm(res, extra if extra is not None else {"v2_decision": decision(res)})
    if rel in res:
        tests = []
        ta = {x["id"]: x["correct"] for s in HEADLINE_SETS for x in res[rel].get(s, [])}
        for other in [a for a in arms if a not in (rel, "gold")]:
            ba = {x["id"]: x["correct"] for s in HEADLINE_SETS for x in res[other].get(s, [])}
            ids = sorted(set(ta) & set(ba))
            if not ids:
                continue
            p = paired_bootstrap([ta[i] for i in ids], [ba[i] for i in ids])
            diff = (sum(ta[i] for i in ids) - sum(ba[i] for i in ids)) / len(ids)
            lo, hi = paired_diff_ci([ta[i] for i in ids], [ba[i] for i in ids])
            tests.append({"tuned_vs": other, "n": len(ids), "diff_pp": round(100 * diff, 1),
                          "diff_ci95_pp": [round(100 * lo, 1), round(100 * hi, 1)], "p_value": p})
        # the same test on the blind T3 slice only: where the advantage is smallest, and where it could reverse
        blind = {x["id"] for x in res[rel].get("t3", []) if x["item"]["meta"].get("source") == "blind_independent"}
        btests = []
        for other in [a for a in arms if a not in (rel, "gold")]:
            ba = {x["id"]: x["correct"] for x in res[other].get("t3", []) if x["id"] in blind}
            ids = sorted(set(ba) & blind)
            if not ids:
                continue
            tb = {x["id"]: x["correct"] for x in res[rel]["t3"]}
            a_, b_ = [tb[i] for i in ids], [ba[i] for i in ids]
            lo, hi = paired_diff_ci(a_, b_)
            btests.append({"tuned_vs": other, "n": len(ids), "diff_pp": round(100 * (sum(a_) - sum(b_)) / len(ids), 1),
                           "diff_ci95_pp": [round(100 * lo, 1), round(100 * hi, 1)]})
        if btests:
            summary["paired_tests_t3_blind"] = btests
        if tests:
            summary["paired_tests"] = tests
            summary["paired_release_arm"] = rel
            lines += ["", f"## Paired bootstrap, {rel} vs each arm (headline sets, same items, one-sided)", "",
                      f"| {rel} vs | n | difference (pp) | 95% CI (pp) | p |", "|---|---|---|---|---|"]
            lines += [f"| {t['tuned_vs']} | {t['n']} | {t['diff_pp']:+.1f} | [{t['diff_ci95_pp'][0]:+.1f}, {t['diff_ci95_pp'][1]:+.1f}] "
                      f"| {t['p_value']:.4f} |" for t in tests]
        if btests:
            lines += ["", f"## Paired difference on the blind T3 intents only ({rel} minus each arm)", "",
                      f"| {rel} vs | n | difference (pp) | 95% CI (pp) |", "|---|---|---|---|"]
            lines += [f"| {t['tuned_vs']} | {t['n']} | {t['diff_pp']:+.1f} | [{t['diff_ci95_pp'][0]:+.1f}, {t['diff_ci95_pp'][1]:+.1f}] |"
                      for t in btests]

    if extra is not None:
        summary["analyses"] = extra
        lines += extra_lines

    asi = autoscientist_info(tag)
    if asi:
        summary["autoscientist"] = asi
        lines += ["", "## AutoScientist (platform metric, reported alongside ours)", "",
                  f"- run id: `{asi['run_id']}`, best_win_rate (pairwise judge, not YAML validity): {asi['best_win_rate']}",
                  f"- wall clock launch to checkpoint: {asi['wall_clock_minutes']} min, credits used: {asi['actual_credits']}"]
    asi2 = autoscientist_info(tag, ("autoscientist_v2",))
    if asi2 and asi2.get("best_win_rate") is not None:
        summary["autoscientist_v2"] = asi2
        lines += [f"- iteration 2 run id: `{asi2['run_id']}`, best_win_rate: {asi2['best_win_rate']}"]
    asi3 = autoscientist_v3_info()
    if asi3:
        summary["autoscientist_v3"] = asi3
        for arm, r in asi3.items():
            lines += [f"- iteration 3, {arm} ({r['model']}): run id `{r['run_id']}`, best_win_rate {r['best_win_rate']}, "
                      f"{r['wall_clock_minutes']} min, {r['actual_credits']} credits"]

    if extra is not None:
        lines += v3_lines(extra, res, arms, rel)
    return summary, lines, arms, sets, res


def report_model(model_dir: Path, rel_dir: Path | None = None, viz_dir: Path | None = None, charts: bool = True,
                 eval_dir: Path | None = None) -> dict | None:
    """Score one model folder and write its report files (release/ and viz/ unless other folders are given)."""
    tag = model_dir.name
    res = load_scores(model_dir, eval_dir)
    if not res:
        return None
    summary, lines, arms, sets, res = build_report(tag, res, model_dir, eval_dir)
    if not arms:
        return None
    rel_dir = REL if rel_dir is None else rel_dir
    viz_dir = ROOT / "viz" if viz_dir is None else viz_dir
    rel_dir.mkdir(exist_ok=True)
    (rel_dir / f"eval_{tag}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (rel_dir / f"eval_{tag}.json").write_text(json.dumps(summary, indent=2, default=str))
    print("\n".join(lines))

    # failures for Visualize
    rows = []
    for arm in arms:
        for s, scores in res[arm].items():
            for x in scores:
                if x["correct"]:
                    continue
                it = x["item"]
                m = it.get("meta", {})
                rows.append({"model": tag, "arm": arm, "test_set": s.upper(), "family": m.get("family"), "operator": m.get("operator"),
                             "path_group": m.get("path_group"), "mode": m.get("mode"), "language": it.get("language"),
                             "failure_type": x["failure_type"], "lint": ";".join(x["lint"]), "intent": it["prompt"][:500],
                             "model_output": x["output"][:1500]})
    Path(viz_dir).mkdir(exist_ok=True)
    pd.DataFrame(rows).to_csv(Path(viz_dir) / f"eval_failures_{tag}.csv", index=False)
    if charts:
        _charts(summary, arms, sets, tag, rel_dir)
    return summary


def _charts(summary: dict, arms: list[str], sets: list[str], tag: str, rel_dir: Path | None = None) -> None:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        print("matplotlib not installed, skipping charts")
        return
    arms = [a for a in arms if a != "gold"]
    if not arms:
        return
    rel_dir = REL if rel_dir is None else rel_dir
    fig, ax = plt.subplots(figsize=(9, 4))
    w = 0.8 / max(1, len(arms))
    for i, arm in enumerate(arms):
        vals = [100 * ((summary[arm].get(s, {}).get("policy_correctness_at_1") or {}).get("value") or 0) for s in sets]
        ax.bar([j + i * w for j in range(len(sets))], vals, width=w, label=arm)
    ax.set_xticks([j + w * (len(arms) - 1) / 2 for j in range(len(sets))], [s.upper() for s in sets])
    ax.set_ylabel("Policy Correctness@1 (%)")
    ax.set_title(f"base model: {tag}", fontsize=10)
    ax.set_ylim(0, 100)
    ax.legend(frameon=False)
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    (rel_dir / "assets").mkdir(parents=True, exist_ok=True)
    fig.savefig(rel_dir / "assets" / f"pc_at_1_{tag}.png", dpi=160)


if __name__ == "__main__":
    main()
