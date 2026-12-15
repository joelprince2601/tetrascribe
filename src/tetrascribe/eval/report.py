"""Build eval tables, charts and the failure CSV for Visualize from outputs/<model_tag>/<arm>/<set>.jsonl.

One report per base model: release/eval_<model_tag>.md, release/eval_<model_tag>.json,
viz/eval_failures_<model_tag>.csv, release/assets/pc_at_1_<model_tag>.png. Models are never mixed.
"""
from __future__ import annotations

import json
from pathlib import Path

import pandas as pd

from ..build import EVAL, ROOT, read_jsonl
from .metrics import aggregate, paired_bootstrap, score_item

OUT = ROOT / "outputs"
REL = ROOT / "release"
HEADLINE_SETS = ["t1", "t2", "t3", "t6"]
ARM_ORDER = ["base_zero", "base_fewshot", "frontier_zero", "frontier_fewshot", "tuned_v0", "tuned", "gold"]


def load_scores(model_dir: Path) -> dict[str, dict[str, list[dict]]]:
    res: dict[str, dict[str, list[dict]]] = {}
    for arm_dir in sorted(p for p in model_dir.iterdir() if p.is_dir()):
        for f in sorted(arm_dir.glob("t*.jsonl")):
            items = {x["id"]: x for x in read_jsonl(EVAL / f.name)}
            outs = read_jsonl(f)
            scores = []
            for o in outs:
                it = items.get(o["id"])
                if it is None:
                    continue
                s = score_item(it, o["output"])
                s.update({"arm": arm_dir.name, "output": o["output"], "item": it})
                scores.append(s)
            res.setdefault(arm_dir.name, {})[f.stem] = scores
    return res


def fmt(m: dict | None) -> str:
    if not m or m.get("value") is None:
        return "n/a"
    lo, hi = m["ci95"]
    return f"{100 * m['value']:.1f} [{100 * lo:.1f}, {100 * hi:.1f}]"


def autoscientist_info(tag: str) -> dict | None:
    st_path = ROOT / "data" / "adaption_state.json"
    if not st_path.exists():
        return None
    st = json.loads(st_path.read_text())
    for key in ("autoscientist", "autoscientist_pilot"):
        r = st.get(key)
        if r and str(r.get("model", "")).split("/")[-1].lower() == tag:
            return {k: r.get(k) for k in ("run_id", "model", "best_win_rate", "wall_clock_minutes", "actual_credits")}
    return None


def main() -> None:
    if not OUT.exists():
        raise SystemExit("no outputs found under outputs/")
    for model_dir in sorted(p for p in OUT.iterdir() if p.is_dir()):
        report_model(model_dir)


def report_model(model_dir: Path) -> None:
    tag = model_dir.name
    res = load_scores(model_dir)
    if not res:
        return
    arms = [a for a in ARM_ORDER if a in res] + [a for a in res if a not in ARM_ORDER]
    summary: dict = {}
    for arm in arms:
        summary[arm] = {s: aggregate(v) for s, v in res[arm].items()}
        head = [x for s in HEADLINE_SETS for x in res[arm].get(s, [])]
        if head:
            summary[arm]["headline"] = aggregate(head)

    lines = [f"# Evaluation results: base model `{tag}`" if tag != "_reference" else "# Reference arm (gold outputs, metric sanity check)", "", "Policy Correctness@1 = valid (syntax, CRD schema, catalog) AND every replayed trace correct AND no lint finding AND no audit-first violation (refusal items: correct iff refused). 95% Wilson intervals in brackets.", ""]
    sets = sorted({s for a in arms for s in res[a]})
    lines += ["## Policy Correctness@1 (%)", "", "| arm | " + " | ".join(sets) + " | headline (T1,T2,T3,T6) |", "|---" * (len(sets) + 2) + "|"]
    for arm in arms:
        cells = [fmt(summary[arm].get(s, {}).get("policy_correctness_at_1")) for s in sets]
        lines.append(f"| {arm} | " + " | ".join(cells) + f" | {fmt(summary[arm].get('headline', {}).get('policy_correctness_at_1'))} |")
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

    # paired test tuned vs best baseline on the headline sets
    if "tuned" in res:
        base_arms = [a for a in ("base_zero", "base_fewshot") if a in res]
        if base_arms:
            best = max(base_arms, key=lambda a: summary[a].get("headline", {}).get("policy_correctness_at_1", {}).get("value") or 0)
            ta = {x["id"]: x["correct"] for s in HEADLINE_SETS for x in res["tuned"].get(s, [])}
            ba = {x["id"]: x["correct"] for s in HEADLINE_SETS for x in res[best].get(s, [])}
            ids = sorted(set(ta) & set(ba))
            p = paired_bootstrap([ta[i] for i in ids], [ba[i] for i in ids])
            summary["paired_test"] = {"tuned_vs": best, "n": len(ids), "p_value": p}
            lines += ["", f"Paired bootstrap (tuned vs {best}, headline sets, n={len(ids)}): one-sided p = {p:.4f}"]

    asi = autoscientist_info(tag)
    if asi:
        summary["autoscientist"] = asi
        lines += ["", "## AutoScientist (platform metric, reported alongside ours)", "",
                  f"- run id: `{asi['run_id']}`, best_win_rate (pairwise judge, not YAML validity): {asi['best_win_rate']}",
                  f"- wall clock launch to checkpoint: {asi['wall_clock_minutes']} min, credits used: {asi['actual_credits']}"]

    REL.mkdir(exist_ok=True)
    (REL / f"eval_{tag}.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (REL / f"eval_{tag}.json").write_text(json.dumps(summary, indent=2, default=str))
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
    Path(ROOT / "viz").mkdir(exist_ok=True)
    pd.DataFrame(rows).to_csv(ROOT / "viz" / f"eval_failures_{tag}.csv", index=False)
    _charts(summary, arms, sets, tag)


def _charts(summary: dict, arms: list[str], sets: list[str], tag: str) -> None:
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
    (REL / "assets").mkdir(parents=True, exist_ok=True)
    fig.savefig(REL / "assets" / f"pc_at_1_{tag}.png", dpi=160)


if __name__ == "__main__":
    main()
