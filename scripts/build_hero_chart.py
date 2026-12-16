"""The README's summary figure: where the 4B wins, where it only ties, and where the 397B is ahead.

A dot plot with 95% Wilson intervals, one row per slice of the test sets, three arms. Every value comes from
release/eval_qwen3.5-4b.json (run the report first). Writes a light and a dark PNG for GitHub's <picture> switch.

  python scripts/build_hero_chart.py
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "assets"

# Categorical slots 1 to 3 of the validated reference palette (all-pairs safe in both modes)
THEMES = {
    "light": {"surface": "#ffffff", "ink": "#191919", "ink2": "#666666", "grid": "#e6e6e6", "axis": "#c2c2c2",
              "series": ["#257de0", "#f47230", "#00b894"]},
    "dark": {"surface": "#191919", "ink": "#efefef", "ink2": "#9c9c9c", "grid": "#2e2e2e", "axis": "#474747",
             "series": ["#338ced", "#e76624", "#00a888"]},
}


def pct(m: dict) -> tuple[float, float, float, str]:
    return 100 * m["value"], 100 * m["ci95"][0], 100 * m["ci95"][1], f"{m['k']}/{m['n']}"


def rows(d: dict) -> tuple[str, list[tuple[str, str, dict[str, tuple]]]]:
    an = d["analyses"]
    import sys
    sys.path.insert(0, str(ROOT / "src"))
    from tetrascribe.eval.analyses_v3 import release_arm
    rel = release_arm(d.keys(), an)
    per = an["per_arm"]
    arms = [rel, "frontier_fewshot", "base_fewshot"]
    ao = an["answered_only_vs_frontier_fewshot"][rel]

    def setpc(arm: str, s: str) -> dict:
        return d[arm][s]["policy_correctness_at_1"]

    out = [
        ("From the training templates", "Headline: T1, T2, T3, T6 (905)", {a: pct(setpc(a, "headline")) for a in arms}),
        ("From the training templates", "Only items both answer (%d)" % ao["n"], {rel: pct(ao["a"]), "frontier_fewshot": pct(ao["b"])}),
        ("From the training templates", "T2: values never seen in training (232)", {a: pct(per[a]["splits"]["t2_heldout_values_only"]) for a in arms}),
        ("From the training templates", "T2: held-out combinations (68)", {a: pct(per[a]["splits"]["t2_heldout_combinations"]) for a in arms}),
        ("From the training templates", "T6: hi, ta, bn, es (205)", {a: pct(setpc(a, "t6")) for a in arms}),
        *([("From the training templates", "T9: eight new languages (405)", {a: pct(setpc(a, "t9")) for a in arms})]
          if all("t9" in d[a] for a in arms) else []),
        ("Not from the templates", "T3: written by the data's author (40)", {a: pct(per[a]["splits"]["t3_author_written"]) for a in arms}),
        ("Not from the templates", "T3: written blind to our data (60)", {a: pct(per[a]["splits"]["t3_blind_independent"]) for a in arms}),
        ("Not from the templates", "T7: adversarial, written after iteration 1 (60)", {a: pct(setpc(a, "t7")) for a in arms}),
        *([("Not from the templates", "T8: written blind for iteration 3 (100)", {a: pct(setpc(a, "t8")) for a in arms})]
          if all("t8" in d[a] for a in arms) else []),
    ]
    return rel, out


def draw(theme: str, rel: str, data: list, path: Path) -> None:
    t = THEMES[theme]
    it = {"tuned": "", "tuned_v2": " (iteration 2)", "tuned_v3": " (iteration 3)", "tuned_v3b": " (iteration 3)"}
    names = {rel: "TetraScribe 4B" + it.get(rel, ""),
             "frontier_fewshot": "Qwen3.5-397B, few-shot", "base_fewshot": "Qwen3.5-4B, few-shot"}
    color = {rel: t["series"][0], "frontier_fewshot": t["series"][1], "base_fewshot": t["series"][2]}
    offset = {rel: -0.2, "frontier_fewshot": 0.0, "base_fewshot": 0.2}
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10.5})
    fig, ax = plt.subplots(figsize=(10.5, 0.62 * len(data) + 0.6), dpi=170)
    fig.patch.set_facecolor(t["surface"])
    ax.set_facecolor(t["surface"])
    y_of, y, prev_group, ticks = {}, 0.0, None, []
    for group, label, vals in data:
        if group != prev_group:
            if prev_group is not None:
                y += 0.55
            ax.text(-3.5, y - 0.55, group.upper(), ha="right", va="center", fontsize=8.5, color=t["ink2"], fontweight="bold")
            prev_group = group
        y_of[label] = y
        ticks.append((y, label))
        y += 1.0
    for _, label, vals in data:
        for arm, (v, lo, hi, kn) in vals.items():
            yy = y_of[label] + offset[arm]
            ax.plot([lo, hi], [yy, yy], color=color[arm], lw=2, solid_capstyle="round", alpha=0.55, zorder=2)
            ax.scatter([v], [yy], s=62, color=color[arm], edgecolor=t["surface"], linewidth=1.2, zorder=3)
            if arm != "base_fewshot":
                ax.text(hi + 1.2, yy, f"{v:.0f}", va="center", ha="left", fontsize=8.5, color=t["ink"])
    ax.set_yticks([p for p, _ in ticks], [lab for _, lab in ticks], color=t["ink"])
    ax.invert_yaxis()
    ax.set_xlim(-2, 104)
    ax.set_xticks(range(0, 101, 20), [f"{x}%" for x in range(0, 101, 20)], color=t["ink2"])
    ax.tick_params(axis="both", length=0, pad=6)
    ax.grid(axis="x", color=t["grid"], lw=1)
    ax.set_axisbelow(True)
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(t["axis"])
    ax.set_xlabel("Policy Correctness@1, with 95% Wilson interval (number: the value)", color=t["ink2"], fontsize=9.5)
    handles = [plt.Line2D([], [], marker="o", ls="", markersize=8, color=color[a], label=names[a]) for a in names]
    leg = ax.legend(handles=handles, loc="lower center", bbox_to_anchor=(0.42, 1.0), ncol=3, frameon=False, fontsize=9.5,
                    handletextpad=0.3, columnspacing=1.6)
    for txt in leg.get_texts():
        txt.set_color(t["ink"])
    fig.text(0.01, 0.985, "Where the 4B wins, where it ties, and where the 397B is ahead", fontsize=12.5, fontweight="bold",
             color=t["ink"], va="top")
    fig.tight_layout(rect=(0, 0, 1, 0.95))
    fig.savefig(path, facecolor=t["surface"])
    plt.close(fig)


def main() -> None:
    d = json.loads((ROOT / "release" / "eval_qwen3.5-4b.json").read_text(encoding="utf-8"))
    rel, data = rows(d)
    OUT.mkdir(parents=True, exist_ok=True)
    for theme in THEMES:
        p = OUT / f"summary_{theme}.png"
        draw(theme, rel, data, p)
        print("wrote", p)


if __name__ == "__main__":
    main()
