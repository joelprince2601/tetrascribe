"""One verifier-guided repair round on saved eval outputs, with Policy Correctness@1 before and after.

  # llama-server with the model to evaluate, then:
  python scripts/eval_repair.py --outputs-dir outputs/qwen3.5-4b --arm tuned_v2 --sets t1,t2,t3,t4,t5,t6 \
      --server http://127.0.0.1:8080/v1
  # no model: how many saved outputs would be sent for repair, and the largest prompt
  python scripts/eval_repair.py --outputs-dir outputs/qwen3.5-4b --arm tuned_v2 --sets t1 --dry-run
  # a slice for one of N parallel runners, as run_eval.py does (merge with scripts/merge_shards.py)
  python scripts/eval_repair.py ... --shard 3/10

For every item of each set whose saved output (outputs/<tag>/<arm>/<set>.jsonl) needs repair
(tetrascribe.repair.needs_repair), the model gets one user turn, repair_prompt(request, saved output, findings), and its
answer replaces the output. Items that do not need repair keep their original output. The model never sees the gold:
the eval item is read only to score the outputs, after generation.

Writes outputs/<tag>/<arm>_repair1/<set>.jsonl with the original record format {"id", "prompt", "output",
"gen_seconds"} (gen_seconds is the original generation time plus the repair time), a <set>.meta.json, and
repair_log_<set>.jsonl with the findings and the draft for each item (a name the report and merge_shards.py do not read).
Per item progress goes to <set>.partial.jsonl, so an interrupted run resumes where it stopped. A repair is reused only
if the log shows it was made from the output saved now; items that need no repair always keep their original record.
--dry-run writes nothing.
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Protocol

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.eval.metrics import score_item  # noqa: E402
from tetrascribe.eval.run_eval import shard_items  # noqa: E402
from tetrascribe.repair import estimate_tokens, findings_for, repair_prompt  # noqa: E402

EVAL = ROOT / "eval_sets"
SUFFIX = "_repair1"


class Generator(Protocol):
    def one(self, prompt: str, max_new_tokens: int) -> str: ...


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _pct(k: int, n: int) -> str:
    return f"{k}/{n} ({100 * k / n:.1f}%)" if n else "0/0"


def plan_set(items: list[dict[str, Any]], originals: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    """Per item: the original record, its findings and, when it needs repair, the repair prompt. No gold is read."""
    plan = []
    for it in items:
        orig = originals[it["id"]]
        found = findings_for(it["prompt"], orig.get("output") or "")
        plan.append({"item": it, "orig": orig, "findings": found,
                     "prompt": repair_prompt(it["prompt"], orig.get("output") or "", found) if found else None})
    return plan


def run_set(gen: Generator, plan: list[dict[str, Any]], out_path: Path, log_path: Path, concurrency: int,
            max_new_tokens: int, label: str) -> list[dict[str, Any]]:
    """Repair every planned item that needs it; append each finished record to <set>.partial.jsonl (resumable)."""
    part = out_path.with_name(out_path.stem + ".partial.jsonl")
    want = {p["item"]["id"] for p in plan}
    done: dict[str, dict[str, Any]] = {}
    logs: dict[str, dict[str, Any]] = {}
    if out_path.exists():
        done.update({r["id"]: r for r in read_jsonl(out_path) if r["id"] in want})
    if part.exists():
        done.update({r["id"]: r for r in read_jsonl(part) if r["id"] in want})
    if log_path.exists():
        logs.update({r["id"]: r for r in read_jsonl(log_path) if r["id"] in want})
    # A kept record must belong to the output saved now (the arm may have been generated again since): an item that
    # needs no repair always takes its original record, and a repair is resumed only if its log shows the same draft.
    by_id = {p["item"]["id"]: p for p in plan}
    for i in list(done):
        p, log = by_id[i], logs.get(i) or {}
        if not p["findings"] or not log.get("needs_repair") or log.get("draft") != (p["orig"].get("output") or ""):
            del done[i]
            logs.pop(i, None)
    lock = threading.Lock()
    total = len(plan)

    def record(pfh, lfh, p: dict[str, Any], output: str, secs: float) -> None:
        orig = p["orig"]
        row = {"id": orig["id"], "prompt": orig.get("prompt", p["item"]["prompt"]), "output": output,
               "gen_seconds": round(float(orig.get("gen_seconds") or 0.0) + secs, 3)}
        log = {"id": orig["id"], "needs_repair": bool(p["findings"]), "findings": p["findings"],
               "draft": orig.get("output") or "", "repair_seconds": round(secs, 3)}
        if p["findings"]:
            log["findings_after"] = findings_for(p["item"]["prompt"], output)
        with lock:
            done[row["id"]] = row
            logs[row["id"]] = log
            lfh.write(json.dumps(log, ensure_ascii=False) + "\n")
            pfh.write(json.dumps(row, ensure_ascii=False) + "\n")
            lfh.flush()
            pfh.flush()
            if p["findings"]:
                print(f"{label}: repaired {row['id']} ({len(done)}/{total})", flush=True)

    todo = [p for p in plan if p["item"]["id"] not in done]
    with part.open("a", encoding="utf-8") as pfh, log_path.open("a", encoding="utf-8") as lfh:
        for p in todo:
            if not p["findings"]:
                record(pfh, lfh, p, p["orig"].get("output") or "", 0.0)

        def work(p: dict[str, Any]) -> tuple[dict[str, Any], str, float]:
            t0 = time.time()
            out = gen.one(p["prompt"], max_new_tokens)
            return p, out, time.time() - t0

        need = [p for p in todo if p["findings"]]
        if need:
            with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
                for fut in as_completed([pool.submit(work, p) for p in need]):
                    record(pfh, lfh, *fut.result())
    rows = [done[p["item"]["id"]] for p in plan]
    with out_path.open("w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    with log_path.open("w", encoding="utf-8", newline="\n") as fh:
        for p in plan:
            if p["item"]["id"] in logs:  # every kept or new record has its log entry
                fh.write(json.dumps(logs[p["item"]["id"]], ensure_ascii=False) + "\n")
    part.unlink()
    return rows


def score(plan: list[dict[str, Any]], outputs: dict[str, str] | None) -> dict[str, Any]:
    """PC@1 of the original outputs and, when given, of the repaired ones, on the same items."""
    before = [bool(score_item(p["item"], p["orig"].get("output") or "")["correct"]) for p in plan]
    out: dict[str, Any] = {"n": len(plan), "needs_repair": sum(bool(p["findings"]) for p in plan), "before": sum(before)}
    if outputs is not None:
        after = [bool(score_item(p["item"], outputs[p["item"]["id"]])["correct"]) for p in plan]
        out.update({"after": sum(after), "fixed": sum(1 for b, a in zip(before, after) if a and not b),
                    "broken": sum(1 for b, a in zip(before, after) if b and not a)})
    return out


def line(name: str, s: dict[str, Any]) -> str:
    text = f"{name}: n {s['n']}, needs repair {s['needs_repair']}, PC@1 before {_pct(s['before'], s['n'])}"
    if "after" in s:
        text += f", after {_pct(s['after'], s['n'])}, fixed {s['fixed']}, broken {s['broken']}"
    return text


def evaluate(outputs_dir: Path, arm: str, sets: list[str], gen: Generator | None, eval_dir: Path = EVAL,
             shard: str | None = None, concurrency: int = 4, max_new_tokens: int = 700, out_arm: str | None = None,
             meta: dict[str, Any] | None = None, show_prompts: int = 0) -> dict[str, Any]:
    """Run one repair round (or, with gen None, only plan it) and return per-set and total counts."""
    src = outputs_dir / arm
    dest = outputs_dir / (out_arm or arm + SUFFIX)
    summary: dict[str, Any] = {"arm": arm, "out_arm": dest.name, "dry_run": gen is None, "sets": {}}
    shown = 0
    for s in sets:
        set_file, out_file = eval_dir / f"{s}.jsonl", src / f"{s}.jsonl"
        if not set_file.exists() or not out_file.exists():
            print(f"[skip] {s}: {'no eval set ' + str(set_file) if not set_file.exists() else 'no saved outputs ' + str(out_file)}")
            continue
        originals = {r["id"]: r for r in read_jsonl(out_file)}
        items = [it for it in read_jsonl(set_file) if it["id"] in originals]
        items = shard_items(items, shard)
        if not items:
            continue
        plan = plan_set(items, originals)
        toks = [estimate_tokens(p["prompt"]) for p in plan if p["prompt"]]
        if gen is None:
            res = score(plan, None)
            for p in plan:
                if p["prompt"] and shown < show_prompts:
                    print(f"--- repair prompt for {p['item']['id']} ({estimate_tokens(p['prompt'])} estimated tokens)")
                    print(p["prompt"])
                    shown += 1
        else:
            dest.mkdir(parents=True, exist_ok=True)
            t0 = time.time()
            rows = run_set(gen, plan, dest / f"{s}.jsonl", dest / f"repair_log_{s}.jsonl", concurrency, max_new_tokens,
                           f"{dest.name} {s}")
            res = score(plan, {r["id"]: r["output"] for r in rows})
            m = {"arm": dest.name, "base_arm": arm, "repair_round": 1, "set": s, "n": len(rows), "shard": shard,
                 "decoding": {"greedy": True, "max_new_tokens": max_new_tokens}, "thinking": False,
                 "wall_seconds_this_session": round(time.time() - t0, 1), **(meta or {})}
            (dest / f"{s}.meta.json").write_text(json.dumps(m, indent=2), encoding="utf-8")
        res["max_prompt_tokens_estimate"] = max(toks, default=0)
        summary["sets"][s] = res
        print(line(s, res), flush=True)
    tot = {k: sum(v[k] for v in summary["sets"].values()) for k in ("n", "needs_repair", "before")}
    if gen is not None:
        tot.update({k: sum(v[k] for v in summary["sets"].values()) for k in ("after", "fixed", "broken")})
    summary["total"] = tot
    if summary["sets"]:
        print(line("all sets", tot), flush=True)
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--outputs-dir", required=True, help="outputs/<tag>, the folder holding <arm>/<set>.jsonl")
    ap.add_argument("--arm", required=True, help="the arm whose saved outputs get one repair round")
    ap.add_argument("--sets", required=True, help="comma separated, e.g. t1,t2,t3,t4,t5,t6")
    how = ap.add_mutually_exclusive_group(required=True)
    how.add_argument("--server", help="OpenAI-compatible base URL, e.g. http://127.0.0.1:8080/v1 (llama-server)")
    how.add_argument("--dry-run", action="store_true", help="plan only: count what needs repair, generate and write nothing")
    ap.add_argument("--api-model", default="tetrascribe", help="model name sent to the server")
    ap.add_argument("--api-key-env", default=None, help="env var holding a bearer token, if the server needs one")
    ap.add_argument("--concurrency", type=int, default=4)
    ap.add_argument("--max-new-tokens", type=int, default=700)
    ap.add_argument("--shard", default=None, help="K/N: only items whose position is K mod N (as run_eval.py)")
    ap.add_argument("--eval-dir", default=str(EVAL), help="folder of the eval sets (default eval_sets/)")
    ap.add_argument("--out-arm", default=None, help=f"output folder name (default <arm>{SUFFIX})")
    ap.add_argument("--backend-note", default=None, help="free text recorded in the meta file (server build, quantization)")
    ap.add_argument("--show-prompts", type=int, default=1, help="dry run: print this many repair prompts")
    ap.add_argument("--summary-json", default=None, help="also write the counts to this file")
    a = ap.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    gen: Generator | None = None
    meta = None
    if a.server:
        from tetrascribe.eval.run_eval import OpenAIGenerator

        gen = OpenAIGenerator(a.server, a.api_model, a.api_key_env)
        meta = {"backend": "openai", "api_model": a.api_model, "backend_note": a.backend_note}
    summary = evaluate(Path(a.outputs_dir), a.arm, [s for s in a.sets.split(",") if s], gen, Path(a.eval_dir), a.shard,
                       a.concurrency, a.max_new_tokens, a.out_arm, meta, a.show_prompts if a.dry_run else 0)
    if a.summary_json:
        Path(a.summary_json).write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
