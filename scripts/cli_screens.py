"""Render the CLI's report on real evaluation outputs to SVG (docs/assets/cli_*.svg), for the README.

The outputs are the committed greedy outputs from the evaluation (outputs/qwen3.5-4b/<arm>/<set>.jsonl), unedited; the
report is exactly what `tetrascribe` prints for them.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from rich.console import Console

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import tetrascribe.cli as cli  # noqa: E402

SHOTS = [
    # (file, arm, set, id, how the command line is shown)
    ("cli_tuned.svg", "tuned_v2", "t3", "t3-0052", "intent"),
    ("cli_base.svg", "base_fewshot", "t1", "t1-0016", "file"),
    ("cli_refusal.svg", "tuned_v2", "t4", "t4-0010", "intent"),
]


def row(arm: str, s: str, item: str) -> dict:
    for line in (ROOT / "outputs" / "qwen3.5-4b" / arm / f"{s}.jsonl").read_text(encoding="utf-8").splitlines():
        r = json.loads(line)
        if r["id"] == item:
            return r
    raise KeyError(item)


def main() -> None:
    out_dir = ROOT / "docs" / "assets"
    for name, arm, s, item, how in SHOTS:
        r = row(arm, s, item)
        con = Console(record=True, width=118, force_terminal=True, color_system="truecolor")
        cli.con = con
        if how == "intent":
            con.print(f'[green]$[/] tetrascribe "{r["prompt"]}" --server http://127.0.0.1:8080/v1')
        else:
            con.print(f"[dim]# request: {r['prompt']}[/]", soft_wrap=True)
            con.print(f"[dim]# answer from the base Qwen3.5-4B with the few-shot prompt ({item})[/]")
            con.print(f"[green]$[/] tetrascribe --file {arm}_{item}.yaml")
        cli.show(r["output"])
        title = {"tuned_v2": "TetraScribe 4B, iteration 2", "tuned": "TetraScribe 4B, iteration 1", "base_fewshot": "Qwen3.5-4B, few-shot"}[arm] + f"  ({item}, unedited)"
        con.save_svg(str(out_dir / name), title=title)
        print("wrote", out_dir / name)


if __name__ == "__main__":
    main()
