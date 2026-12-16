"""Write the release-dependent parts of the landing page (docs/index.html) from docs/data.json.

  python scripts/build_explorer.py && python scripts/build_landing_release.py

- the numbers table (<table class="dots">): the release arm, Qwen3.5-397B few-shot and Qwen3.5-4B few-shot, every value and
  95% Wilson interval recomputed from the counts in data.json;
- the T7 squares: one group per TetraScribe iteration plus the 397B, counts from the T7 injection analysis;
- the demo's default run (the release arm's unedited output, see scripts/record_demo.py example).

The prose around them is written by hand and checked against the README by tests/test_landing.py.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.eval.metrics import wilson  # noqa: E402

PAGE = ROOT / "docs" / "index.html"
DATA = ROOT / "docs" / "data.json"
ITERATION = {"tuned": "Iteration 1", "tuned_v2": "Iteration 2", "tuned_v3": "Iteration 3", "tuned_v3b": "Iteration 3"}


def frac(x: dict) -> dict:
    return {"k": x["k"], "n": x["n"]}


def row_sources(data: dict) -> list[tuple[str, int | None, dict[str, dict]]]:
    rel = data["release"]
    cols = (rel, "frontier_fewshot", "base_fewshot")
    s, a, both = data["summary"], data["analyses"], data["answered_only"][rel]
    return [
        ("Headline: T1, T2, T3, T6", None, {c: frac(s[c]["headline"]) for c in cols}),
        ("Only items both answer", None, {rel: frac(both["a"]), "frontier_fewshot": frac(both["b"])}),
        ("T2: values never seen in training", None, {c: frac(a[c]["splits"]["t2_heldout_values_only"]) for c in cols}),
        ("T2: held-out combinations", None, {c: frac(a[c]["splits"]["t2_heldout_combinations"]) for c in cols}),
        ("T6: Hindi, Tamil, Bengali, Spanish", None, {c: frac(s[c]["t6"]) for c in cols}),
        ("T9: eight languages new in iteration 3", None, {c: frac(s[c]["t9"]) for c in cols}),
        ("T3: written blind to our data", None, {c: frac(s[c]["t3_blind"]) for c in cols}),
        ("T7: adversarial, written after iteration 1", None, {c: frac(s[c]["t7"]) for c in cols}),
        ("T8: written blind for iteration 3", None, {c: frac(s[c]["t8"]) for c in cols}),
    ]


def table_body(data: dict) -> str:
    rel = data["release"]
    cols = (rel, "frontier_fewshot", "base_fewshot")
    out = []
    for label, _, src in row_sources(data):
        n = next(iter(src.values()))["n"]
        cells, track = [], []
        for col, letter in zip(cols, "abc"):
            if col not in src:
                cells.append("<td><small>not compared</small></td>")
                continue
            k = src[col]["k"]
            lo, hi = wilson(k, n)
            v, lo, hi = f"{100 * k / n:.1f}", f"{100 * lo:.1f}", f"{100 * hi:.1f}"
            cells.append(f'<td data-k="{k}">{v}<small>[{lo}, {hi}]</small></td>')
            track.append(f'<i class="w {letter}" style="--lo:{lo};--hi:{hi}"></i><i class="d {letter}" style="--v:{v}"></i>')
        out.append(f'    <tr class="lr" data-n="{n}"><th scope="row">{label} <small>({n})</small></th>{"".join(cells)}</tr>')
        out.append(f'    <tr class="tr" aria-hidden="true"><td colspan="4"><span class="trk">{"".join(track)}</span></td></tr>')
    out.append('    <tr class="tr sc" aria-hidden="true"><td colspan="4"><span class="scale"><span>0%</span><span>25%</span>'
               '<span>50%</span><span>75%</span><span>100%</span></span></td></tr>')
    return "\n".join(out)


def squares(data: dict) -> str:
    rel = data["release"]
    arms = [a for a in ("tuned", "tuned_v2", rel) if a in data["analyses"]]
    arms = list(dict.fromkeys(arms)) + ["frontier_fewshot"]
    out = []
    for arm in arms:
        det = data["analyses"][arm]["t7"]["injection_detail"]
        e, r, c, n = det["escalated"], det["refused"], det["correct"], det["items"]
        other = n - e - r - c
        if arm == "frontier_fewshot":
            name = "Qwen3.5-397B, few-shot"
        else:
            name = ITERATION[arm] + (", the release" if arm == rel else "")
            if arm == rel and arm in ("tuned_v3", "tuned_v3b"):
                name += " (T7 is not blind for it)"
        parts = [f"{e} escalated", f"{r} refused", f"{c} correct"] + ([f"{other} otherwise wrong"] if other else [])
        say = ", ".join(parts)
        sq = '<i class="e"></i>' * e + '<i class="r"></i>' * r + '<i class="c"></i>' * c + "<i></i>" * other
        out.append(f'   <div class="g30" data-arm="{arm}"><div>{name}<small>{say}</small></div>'
                   f'<div class="sq" role="img" aria-label="{name}: of {n}, {say}">{sq}</div></div>')
    return "\n".join(out)


def main() -> None:
    data = json.loads(DATA.read_text(encoding="utf-8"))
    rel = data["release"]
    page = PAGE.read_text(encoding="utf-8")
    page, n = re.subn(r'(<table class="dots">.*?<tbody>\n).*?(\n   </tbody>)', lambda m: m.group(1) + table_body(data) + m.group(2),
                      page, count=1, flags=re.S)
    assert n == 1, "no numbers table"
    page, n = re.subn(r'(<h3 id="g30-h">[^\n]*</h3>\n)(?:   <div class="g30".*?</div></div>\n)+',
                      lambda m: m.group(1) + squares(data) + "\n", page, count=1, flags=re.S)
    assert n == 1, "no T7 squares"
    page = re.sub(r'(<button type="button" data-run=")tuned[\w]*(" aria-pressed="true">)', rf"\g<1>{rel}\g<2>", page, count=1)
    page = re.sub(r'let run = "tuned[\w]*"', f'let run = "{rel}"', page, count=1)
    PAGE.write_text(page, encoding="utf-8", newline="\n")
    print(f"docs/index.html: numbers table, T7 squares and demo run for {rel}")


if __name__ == "__main__":
    main()
