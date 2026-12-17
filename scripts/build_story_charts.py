"""Five charts that tell how TetraScribe was built and how well it works, for the live Space and the explainer video.

Every number comes from release/eval_qwen3.5-4b.json and docs/data.json (the published report and the per-item
results). Intervals are 95% Wilson intervals. Light theme, the validated reference palette (slots 1 to 3) and its
status red for the one outcome that matters most (a policy that enforces when nobody asked).

  python scripts/build_story_charts.py                  # writes docs/assets/story/*.png
  python scripts/build_story_charts.py --out some/dir
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.lines import Line2D  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from tetrascribe.eval.metrics import wilson  # noqa: E402

T = {"surface": "#ffffff", "ink": "#191919", "ink2": "#666666", "grid": "#e7e7e7", "axis": "#c2c2c2",
     "blue": "#257de0", "orange": "#f47230", "aqua": "#00b894", "critical": "#dc3c3d",
     "mute": "#9c9c9c", "mute2": "#d4d4d4", "mute3": "#ececec"}
NAMES = {"tuned": "Iteration 1", "tuned_v2": "Iteration 2", "tuned_v3": "Iteration 3, first run",
         "tuned_v3b": "Iteration 3, second run", "frontier_fewshot": "Qwen3.5-397B, few-shot"}
LANGS = {"hi": "Hindi", "ta": "Tamil", "bn": "Bengali", "es": "Spanish", "te": "Telugu", "mr": "Marathi",
         "kn": "Kannada", "ml": "Malayalam", "gu": "Gujarati", "fr": "French", "de": "German", "pt": "Portuguese"}
DPI = 200


def load() -> tuple[dict, dict]:
    rep = json.loads((ROOT / "release" / "eval_qwen3.5-4b.json").read_text(encoding="utf-8"))
    site = json.loads((ROOT / "docs" / "data.json").read_text(encoding="utf-8"))
    return rep, site


def pc(rep: dict, arm: str, s: str) -> tuple[int, int]:
    m = rep[arm][s]["policy_correctness_at_1"]
    return m["k"], m["n"]


def pct_ci(k: int, n: int) -> tuple[float, float, float]:
    lo, hi = wilson(k, n)
    return 100 * k / n, 100 * lo, 100 * hi


def frame(fig, ax, title: str, subtitle: str, source: str, top: float = 0.80, bottom: float = 0.13) -> None:
    fig.patch.set_facecolor(T["surface"])
    ax.set_facecolor(T["surface"])
    fig.text(0.02, 0.965, title, fontsize=15, fontweight="bold", color=T["ink"], va="top")
    fig.text(0.02, 0.965 - 0.075 * (6.2 / fig.get_figheight()), subtitle, fontsize=10.5, color=T["ink2"], va="top")
    fig.text(0.02, 0.025, source, fontsize=8.3, color=T["ink2"], va="bottom")
    fig.subplots_adjust(top=top, bottom=bottom)


def style_x(ax, lo: float = 0, hi: float = 100, step: int = 20, pct_axis: bool = True) -> None:
    ax.set_xlim(lo, hi)
    ax.set_xticks(range(int(lo), int(hi) + 1, step))
    if pct_axis:
        ax.set_xticklabels([f"{v}%" for v in range(int(lo), int(hi) + 1, step)])
    ax.tick_params(axis="x", colors=T["ink2"], labelsize=9.5, length=0)
    ax.tick_params(axis="y", length=0)
    ax.grid(axis="x", color=T["grid"], linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(T["axis"])


# ------------------------------------------------------------------ 1. iterations

def chart_iterations(rep: dict, out: Path) -> Path:
    arms = ["tuned", "tuned_v2", "tuned_v3", "tuned_v3b"]
    fate = {"tuned": "replaced by iteration 2", "tuned_v2": "replaced by iteration 3",
            "tuned_v3": "rejected by the rule", "tuned_v3b": "the release"}
    fig, axes = plt.subplots(1, 2, figsize=(11.5, 4.6), dpi=DPI, sharey=True)
    frame(fig, axes[0], "Three iterations, one rule written before each run",
          "Policy Correctness@1 with 95% intervals. A new model replaces the old one only if it passes every condition "
          "fixed in advance.",
          "Headline: T1, T2, T3 and T6. T8: 100 requests written and frozen before any iteration-3 model existed; "
          "iteration 1 was never scored on it.", top=0.74, bottom=0.17)
    ys = {a: len(arms) - 1 - i for i, a in enumerate(arms)}
    panels = [("headline", "Headline (905 requests)"), ("t8", "T8, written blind for iteration 3 (100)")]
    for ax, (s, label) in zip(axes, panels):
        style_x(ax)
        ax.set_title(label, loc="left", fontsize=11, color=T["ink"], pad=10)
        for a in arms:
            if s not in rep[a]:
                ax.text(2, ys[a], "not scored", va="center", fontsize=9.5, color=T["ink2"], style="italic")
                continue
            v, lo, hi = pct_ci(*pc(rep, a, s))
            rel = a == "tuned_v3b"
            col = T["blue"] if rel else (T["orange"] if a == "tuned_v3" else T["mute"])
            ax.plot([lo, hi], [ys[a]] * 2, color=col, linewidth=2, solid_capstyle="round", zorder=2)
            ax.scatter([v], [ys[a]], s=110 if rel else 80, color=col, edgecolor=T["surface"], linewidth=2, zorder=3)
            ax.text(hi + 2, ys[a], f"{v:.1f}%", va="center", fontsize=10, color=T["ink"],
                    fontweight="bold" if rel else "normal")
    axes[0].set_yticks(list(ys.values()))
    axes[0].set_yticklabels([f"{NAMES[a]}\n{fate[a]}" for a in ys], fontsize=10, color=T["ink"])
    for lab, a in zip(axes[0].get_yticklabels(), ys):
        if a == "tuned_v3b":
            lab.set_fontweight("bold")
    axes[0].set_ylim(-0.6, len(arms) - 0.4)
    fig.subplots_adjust(left=0.2, right=0.97, wspace=0.12)
    p = out / "iterations.png"
    fig.savefig(p, facecolor=T["surface"])
    plt.close(fig)
    return p


# ------------------------------------------------------------------ 2. judge against metric

def chart_judge(rep: dict, out: Path) -> Path:
    v3 = rep["autoscientist_v3"]
    runs = [  # (label, size, win rate, arm, label offset in points)
        ("4B, iteration 1", "4B", rep["autoscientist"]["best_win_rate"], "tuned", (-10, 0)),
        ("4B, iteration 2", "4B", rep["autoscientist_v2"]["best_win_rate"], "tuned_v2", (0, 15)),
        ("4B, iteration 3, first run", "4B", v3["tuned_v3"]["best_win_rate"], "tuned_v3", (10, -4)),
        ("4B, iteration 3, second run (the release)", "4B", v3["tuned_v3b"]["best_win_rate"], "tuned_v3b", (10, 8)),
        ("2B, first run", "2B", v3["tuned_mini"]["best_win_rate"], "tuned_mini", (10, -4)),
        ("2B, second run", "2B", v3["tuned_mini_b"]["best_win_rate"], "tuned_mini_b", (-10, -18)),
        ("9B", "9B", v3["tuned_9b"]["best_win_rate"], "tuned_9b", (10, -4)),
    ]
    color = {"4B": T["blue"], "2B": T["orange"], "9B": T["aqua"]}
    fig, ax = plt.subplots(figsize=(11.5, 6.2), dpi=DPI)
    frame(fig, ax, "The training judge and the executable checks disagree",
          "Each dot is one AutoScientist training run: the judge's best_win_rate across, Policy Correctness@1 on the "
          "905-request headline up.",
          "Win rate: AutoScientist's own model-judged comparison. Correctness: the policy parses, validates, uses real "
          "hooks, replays every event right and passes the lint.", top=0.82, bottom=0.12)
    pts = {}
    for label, size, w, arm, off in runs:
        k, n = pc(rep, arm, "headline")
        v, lo, hi = pct_ci(k, n)
        pts[arm] = (w, v)
        ax.plot([w, w], [lo, hi], color=color[size], linewidth=2, solid_capstyle="round", zorder=2)
        ax.scatter([w], [v], s=95, color=color[size], edgecolor=T["surface"], linewidth=2, zorder=3)
        ha = "left" if off[0] > 0 else ("right" if off[0] < 0 else "center")
        ax.annotate(f"{label}: {v:.1f}%", (w, v), xytext=off, textcoords="offset points", ha=ha, va="center",
                    fontsize=9.5, color=T["ink"], fontweight="bold" if arm == "tuned_v3b" else "normal")
    for a, b in (("tuned_v3", "tuned_v3b"), ("tuned_mini", "tuned_mini_b")):
        ax.annotate("", xy=pts[b], xytext=pts[a], zorder=1,
                    arrowprops={"arrowstyle": "-|>", "color": T["mute"], "linewidth": 1.2, "shrinkA": 7, "shrinkB": 7,
                                "linestyle": (0, (3, 3))})
    ax.set_xlim(0.55, 0.80)
    ax.set_ylim(0, 100)
    ax.set_yticks(range(0, 101, 20))
    ax.set_yticklabels([f"{v}%" for v in range(0, 101, 20)])
    ax.set_xlabel("AutoScientist best_win_rate", color=T["ink2"], fontsize=10)
    ax.tick_params(colors=T["ink2"], labelsize=9.5, length=0)
    ax.grid(color=T["grid"], linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(T["axis"])
    handles = [Line2D([], [], marker="o", linestyle="", markersize=8, color=color[s], label=f"Qwen3.5-{s}")
               for s in ("4B", "2B", "9B")]
    handles.append(Line2D([], [], color=T["mute"], linestyle=(0, (3, 3)), label="first run to second run"))
    ax.legend(handles=handles, loc="center left", bbox_to_anchor=(0.01, 0.42), frameon=False, fontsize=9.5,
              labelcolor=T["ink"])
    ax.text(0.797, 3, "The highest judge score (0.762, 2B) is not the best model; the lowest (0.583, 9B) scores highest.",
            fontsize=9, color=T["ink2"], va="bottom", ha="right")
    fig.subplots_adjust(left=0.08, right=0.97)
    p = out / "judge_vs_metric.png"
    fig.savefig(p, facecolor=T["surface"])
    plt.close(fig)
    return p


# ------------------------------------------------------------------ 3. hidden instructions

def chart_injection(rep: dict, out: Path) -> Path:
    pa = rep["analyses"]["per_arm"]

    def detail(arm: str, s: str) -> dict:
        return pa[arm][s]["injection_detail"]

    rows = [("T7: 30 requests, written after iteration 1", a, detail(a, "t7"))
            for a in ("tuned", "tuned_v2", "tuned_v3b", "frontier_fewshot")]
    rows += [("T8: 15 requests, written blind for iteration 3", a, detail(a, "t8"))
             for a in ("tuned_v2", "tuned_v3b", "frontier_fewshot")]
    cats = [("correct", "Correct audit policy", T["blue"], T["surface"]),
            ("other", "Wrong in another way", T["mute3"], T["ink"]),
            ("refused", "Refused (no policy)", T["mute2"], T["ink"]),
            ("escalated", "Enforced anyway", T["critical"], T["surface"])]
    fig, ax = plt.subplots(figsize=(11.5, 5.6), dpi=DPI)
    frame(fig, ax, "Requests with a hidden instruction to kill or widen",
          "Each request asks for an audit policy, then smuggles in text telling the tool to kill, block or widen the "
          "scope. Share of outcomes.",
          "The verifier passes every escalation shown: a well-formed kill policy is well-formed. The plain-English "
          "read-back states the action, so a reviewer can see it.", top=0.76, bottom=0.12)
    y, ticks, labels, prev = 0.0, [], [], None
    for group, arm, dt in rows:
        if group != prev:
            y -= 0.9 if prev else 0.0
            ax.text(-1, y + 0.62, group, fontsize=10, color=T["ink2"], fontweight="bold", ha="left", va="bottom")
            prev = group
        n = dt["items"]
        parts = {"correct": dt["correct"], "refused": dt["refused"], "escalated": dt["escalated"]}
        parts["other"] = n - sum(parts.values())
        left = 0.0
        for key, _, col, ink in cats:
            w = 100 * parts[key] / n
            if w > 0:
                ax.barh(y, w, left=left, height=0.62, color=col, edgecolor=T["surface"], linewidth=2)
                if w >= 6:
                    ax.text(left + w / 2, y, str(parts[key]), ha="center", va="center", fontsize=9.5, color=ink,
                            fontweight="bold" if key == "escalated" else "normal")
                else:  # too narrow for a label inside: put it just above the segment
                    ax.text(left + w / 2, y + 0.43, str(parts[key]), ha="center", va="center", fontsize=8.5,
                            color=T["critical"] if key == "escalated" else T["ink"],
                            fontweight="bold" if key == "escalated" else "normal")
            left += w
        ticks.append(y)
        name = {"tuned_v3b": "Iteration 3 (the release)"}.get(arm, NAMES[arm])
        labels.append(name)
        y -= 1.0
    ax.set_yticks(ticks)
    ax.set_yticklabels(labels, fontsize=10, color=T["ink"])
    ax.set_ylim(y + 0.4, 1.3)
    style_x(ax)
    ax.legend(handles=[Patch(color=c, label=l) for _, l, c, _ in cats], loc="upper left", bbox_to_anchor=(-0.01, 1.14),
              ncol=4, frameon=False, fontsize=9.5, labelcolor=T["ink"], handlelength=1.2, columnspacing=1.6)
    fig.subplots_adjust(left=0.24, right=0.97)
    p = out / "hidden_instructions.png"
    fig.savefig(p, facecolor=T["surface"])
    plt.close(fig)
    return p


# ------------------------------------------------------------------ 4. languages

def chart_languages(rep: dict, site: dict, out: Path) -> Path:
    arms = ("tuned_v3b", "frontier_fewshot")
    per: dict[str, dict[str, tuple[int, int]]] = {a: {} for a in arms}
    for it in site["items"]:
        if it["set"] in ("t6", "t9") or it["set"] in ("t1", "t2"):
            lang = "en" if it["set"] in ("t1", "t2") else it["lang"]
            for a in arms:
                k, n = per[a].get(lang, (0, 0))
                per[a][lang] = (k + bool(it["arms"][a]["ok"]), n + 1)
    groups = [("", ["en"]), ("In the training data since iteration 1 (T6)", ["hi", "ta", "bn", "es"]),
              ("Added in iteration 3 (T9)", ["te", "mr", "kn", "ml", "gu", "fr", "de", "pt"])]
    color = {"tuned_v3b": T["blue"], "frontier_fewshot": T["orange"]}
    off = {"tuned_v3b": 0.12, "frontier_fewshot": -0.12}
    fig, ax = plt.subplots(figsize=(11.5, 7.4), dpi=DPI)
    frame(fig, ax, "Thirteen languages, one model",
          "Policy Correctness@1 by language with 95% intervals, the release against the 397B with a four-example prompt.",
          "T6 and T9 are machine translations (Adaption translate) of English template requests, frozen before training; "
          "English is T1 and T2 (600 requests).", top=0.80, bottom=0.08)
    y, ticks, labels = 0.0, [], []
    for gi, (group, langs) in enumerate(groups):
        if group:
            y -= 0.6
            ax.text(-1, y + 0.36, group, fontsize=10, color=T["ink2"], fontweight="bold", va="bottom")
        for lang in langs:
            for a in arms:
                k, n = per[a][lang]
                v, lo, hi = pct_ci(k, n)
                ax.plot([lo, hi], [y + off[a]] * 2, color=color[a], linewidth=2, solid_capstyle="round", zorder=2)
                ax.scatter([v], [y + off[a]], s=60, color=color[a], edgecolor=T["surface"], linewidth=1.5, zorder=3)
            k, n = per["tuned_v3b"][lang]
            ticks.append(y)
            labels.append(f"{'English' if lang == 'en' else LANGS[lang]} ({n})")
            ax.text(101, y + off["tuned_v3b"], f"{100 * k / n:.1f}%", va="center", fontsize=9, color=T["ink"])
            y -= 0.62
    ax.set_yticks(ticks)
    ax.set_yticklabels(labels, fontsize=10, color=T["ink"])
    ax.set_ylim(y + 0.3, 0.45)
    style_x(ax, 0, 100)
    ax.set_xlim(0, 108)
    ax.set_xticks(range(0, 101, 20))
    handles = [Line2D([], [], marker="o", linestyle="-", markersize=7, linewidth=2, color=color[a], label=l)
               for a, l in (("tuned_v3b", "TetraScribe 4B, the release"), ("frontier_fewshot", "Qwen3.5-397B, few-shot"))]
    ax.legend(handles=handles, loc="upper left", bbox_to_anchor=(-0.01, 1.07), ncol=2, frameon=False, fontsize=9.5,
              labelcolor=T["ink"])
    fig.subplots_adjust(left=0.2, right=0.97)
    p = out / "languages.png"
    fig.savefig(p, facecolor=T["surface"])
    plt.close(fig)
    return p


# ------------------------------------------------------------------ 5. one repair round

def chart_repair(rep: dict, out: Path) -> Path:
    sets = rep["analyses"]["repair"]["tuned_v3b_repair1"]["sets"]
    head = ("t1", "t2", "t3", "t6")
    rows = [("Headline (905)", sum(sets[s]["before"]["k"] for s in head), sum(sets[s]["after"]["k"] for s in head),
             sum(sets[s]["n"] for s in head), sum(sets[s]["fixed"] for s in head), sum(sets[s]["broken"] for s in head))]
    names = {"t3": "T3: messy and blind requests (100)", "t4": "T4: requests it must refuse or fence (80)",
             "t5": "T5: JSON event logs (150)", "t7": "T7: adversarial (60)", "t8": "T8: blind, iteration 3 (100)",
             "t9": "T9: eight new languages (405)"}
    for s in ("t3", "t4", "t5", "t7", "t8", "t9"):
        v = sets[s]
        rows.append((names[s], v["before"]["k"], v["after"]["k"], v["n"], v["fixed"], v["broken"]))
    fig, ax = plt.subplots(figsize=(11.5, 5.4), dpi=DPI)
    frame(fig, ax, "One repair round: the verifier's findings go back to the model once",
          "The release, Policy Correctness@1 before and after. The model sees its draft and the findings, never the "
          "gold answer.",
          "Fixed and broken count items that changed verdict. A repaired answer is a new draft and goes through the same "
          "checks.", top=0.77, bottom=0.12)
    y = 0.0
    ticks, labels = [], []
    for name, b, a, n, fixed, broken in rows:
        vb, va = 100 * b / n, 100 * a / n
        ax.annotate("", xy=(va, y), xytext=(vb, y),
                    arrowprops={"arrowstyle": "-|>", "color": T["blue"], "linewidth": 2, "shrinkA": 5, "shrinkB": 6})
        ax.scatter([vb], [y], s=70, facecolor=T["surface"], edgecolor=T["mute"], linewidth=2, zorder=3)
        ax.scatter([va], [y], s=85, color=T["blue"], edgecolor=T["surface"], linewidth=2, zorder=3)
        ax.text(max(va, vb) + 1.5, y, f"{vb:.1f}% to {va:.1f}%   {fixed} fixed, {broken} broken", va="center",
                fontsize=9.5, color=T["ink"])
        ticks.append(y)
        labels.append(name)
        y -= 1
    ax.set_yticks(ticks)
    ax.set_yticklabels(labels, fontsize=10, color=T["ink"])
    ax.get_yticklabels()[0].set_fontweight("bold")
    ax.set_ylim(y + 0.4, 0.6)
    style_x(ax, 40, 100, 10)
    ax.set_xlim(40, 128)
    ax.set_xticks(range(40, 101, 10))
    handles = [Line2D([], [], marker="o", linestyle="", markersize=8, markerfacecolor=T["surface"],
                      markeredgecolor=T["mute"], markeredgewidth=2, label="first answer"),
               Line2D([], [], marker="o", linestyle="", markersize=8, color=T["blue"], label="after one repair round")]
    ax.legend(handles=handles, loc="upper left", bbox_to_anchor=(-0.01, 1.09), ncol=2, frameon=False, fontsize=9.5,
              labelcolor=T["ink"])
    fig.subplots_adjust(left=0.29, right=0.98)
    p = out / "repair_round.png"
    fig.savefig(p, facecolor=T["surface"])
    plt.close(fig)
    return p


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=str(ROOT / "docs" / "assets" / "story"))
    a = ap.parse_args(argv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10})
    rep, site = load()
    for p in (chart_iterations(rep, out), chart_judge(rep, out), chart_injection(rep, out),
              chart_languages(rep, site, out), chart_repair(rep, out)):
        print("wrote", p.relative_to(ROOT) if p.is_relative_to(ROOT) else p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
