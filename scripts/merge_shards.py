"""Merge sharded eval outputs (one folder per runner, as GitHub Actions downloads them) into outputs/<tag>/<arm>/.

  python scripts/merge_shards.py ci_artifacts --out outputs [--subset eval_sets/cpu_subset.json]

Each runner folder holds <tag>/<arm>/<set>.jsonl (finished slice) or <set>.partial.jsonl (a slice the job timeout
stopped). Rows are put back in eval-set order. A set gets <set>.jsonl only when every expected item is present;
otherwise the rows go to <set>.partial.jsonl, which run_eval resumes from, so nothing generated is ever thrown away.
Rows already in the destination are kept (resume across runs); a row id never appears twice.

Repair runners (one round of scripts/eval_repair.py) upload <tag>/<arm>_repair1/<set>.jsonl and are merged the same way,
as their own folder. Only files named <set>.jsonl or <set>.partial.jsonl (set = t1, t2, ...) are merged; any other
.jsonl a runner leaves is ignored. A set with no file in eval_sets/ cannot be ordered or checked for completeness, so
its rows are kept as <set>.partial.jsonl, sorted by id, and the summary says so.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.build import EVAL, read_jsonl  # noqa: E402
from tetrascribe.eval.run_eval import load_subset  # noqa: E402

SET_FILE = re.compile(r"(?P<set>t\d+)(?P<partial>\.partial)?\.jsonl")


def merge(src: Path, out: Path, subset_path: str | None, eval_dir: Path | None = None) -> dict[str, dict[str, dict]]:
    eval_dir = EVAL if eval_dir is None else eval_dir
    subset = load_subset(subset_path)
    found: dict[tuple[str, str, str], dict[str, dict]] = {}
    metas: dict[tuple[str, str, str], list[dict]] = {}
    for f in sorted(src.rglob("t*.jsonl")):
        m = SET_FILE.fullmatch(f.name)
        if not m:
            continue
        tag, arm = f.parent.parent.name, f.parent.name
        s = m.group("set")
        rows = found.setdefault((tag, arm, s), {})
        for r in read_jsonl(f):
            rows.setdefault(r["id"], r)
        meta_file = f.with_name(f"{s}.meta.json")
        if meta_file.exists() and not m.group("partial"):
            metas.setdefault((tag, arm, s), []).append(json.loads(meta_file.read_text()))
    summary: dict[str, dict[str, dict]] = {}
    for (tag, arm, s), rows in sorted(found.items()):
        dest = out / tag / arm
        dest.mkdir(parents=True, exist_ok=True)
        for prev in (dest / f"{s}.jsonl", dest / f"{s}.partial.jsonl"):
            if prev.exists():
                for r in read_jsonl(prev):
                    rows.setdefault(r["id"], r)
        known = (eval_dir / f"{s}.jsonl").exists()
        if known:
            order = [x["id"] for x in read_jsonl(eval_dir / f"{s}.jsonl")]
            if subset is not None:
                order = [i for i in order if i in subset.get(s, set())]
        else:
            print(f"[merge] {tag}/{arm} {s}: no {eval_dir / (s + '.jsonl')}, rows kept as {s}.partial.jsonl", file=sys.stderr)
            order = sorted(rows)
        ordered = [rows[i] for i in order if i in rows]
        complete = known and len(ordered) == len(order)
        target = dest / (f"{s}.jsonl" if complete else f"{s}.partial.jsonl")
        with target.open("w", encoding="utf-8") as fh:
            for r in ordered:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        if complete and (dest / f"{s}.partial.jsonl").exists():
            (dest / f"{s}.partial.jsonl").unlink()
        ms = metas.get((tag, arm, s), [])
        if ms:
            meta = dict(ms[0])
            meta.update({"n": len(ordered), "shard": None, "shards_merged": sorted(m.get("shard") or "" for m in ms),
                         "wall_seconds_this_session": round(sum(m.get("wall_seconds_this_session", 0) for m in ms), 1),
                         "complete": complete})
            (dest / f"{s}.meta.json").write_text(json.dumps(meta, indent=2))
        entry = {"have": len(ordered), "want": len(order) if known else None, "complete": complete}
        if not known:
            entry["no_eval_set"] = True
        summary.setdefault(f"{tag}/{arm}", {})[s] = entry
    return summary


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("src")
    ap.add_argument("--out", default=str(ROOT / "outputs"))
    ap.add_argument("--subset", default=None, help="the subset the runs used, if any ('' = full test sets)")
    args = ap.parse_args()
    summary = merge(Path(args.src), Path(args.out), args.subset or None)
    for k, v in summary.items():
        print(k, "  ".join(f"{s} {x['have']}/{x['want'] if x['want'] is not None else '?'}"
                           + ("" if x["complete"] else " (no eval set)" if x.get("no_eval_set") else " (partial)")
                           for s, x in v.items()))


if __name__ == "__main__":
    main()
