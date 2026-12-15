"""`make release`: fill the model and dataset cards from recorded state. Uploads nothing.

  python -m tetrascribe.release --model Qwen/Qwen3.5-4B
Writes release/model_card_<model_tag>.md, release/dataset_card.md and the proof-of-use table in README.md.
"""
from __future__ import annotations

import argparse
import json
import re

from .build import DATA, EVAL, ROOT, read_jsonl

REL = ROOT / "release"
STATE = DATA / "adaption_state.json"

GEMMA_TERMS = (
    "This adapter is a modification of Gemma. Gemma is provided under and subject to the Gemma Terms of Use found at "
    "https://ai.google.dev/gemma/terms, including the Gemma Prohibited Use Policy at "
    "https://ai.google.dev/gemma/prohibited_use_policy. Use of this adapter must comply with those terms. "
    "TetraScribe's own code is Apache-2.0."
)
QWEN_TERMS = "The base model ({base}) is Apache-2.0. The adapter and TetraScribe's code are Apache-2.0."


def _load(path, default):
    return json.loads(path.read_text()) if path.exists() else default


def adaption_table() -> str:
    st = _load(STATE, {})
    rows = ["| stage | what | Adaption dataset id | run id | credits (estimate / actual) |", "|---|---|---|---|---|"]
    led = _load(ROOT / "ledger.json", {"entries": []})
    credits: dict[str, tuple] = {}
    for e in led["entries"]:
        if e.get("kind") == "run":
            credits[e["stage"]] = (e.get("estimated_credits"), e.get("actual_credits"))
    what = {
        "adapt_pilot": "Adapt pilot, prompt rephrase", "adapt": "Adapt, prompt rephrase with Blueprint",
        "expand_pilot": "translate pilot", "expand": "translate (Expand) hi, ta, bn, es",
        "invent_pilot": "Invent pilot, refusals", "invent": "Invent, refusal slice", "t6": "translate, T6 test set",
        "autoscientist_pilot": "AutoScientist SFT pilot", "autoscientist": "AutoScientist SFT main run",
    }
    for k, label in what.items():
        if k not in st:
            continue
        r = st[k]
        est, act = credits.get(k, (None, r.get("actual_credits")))
        ds = r.get("dataset_id") or ""
        src = r.get("source_dataset_id")
        ds_cell = f"`{ds}`" + (f" (source `{src}`)" if src else "")
        rows.append(f"| {k} | {label} | {ds_cell} | `{r.get('run_id') or ''}` | {est} / {act} |")
    if len(rows) == 2:
        rows.append("| (no Adaption stage has run yet) | | | | |")
    return "\n".join(rows)


def data_summary() -> str:
    rep = _load(DATA / "train_report.json", {})
    if not rep:
        return "(train table not built yet)"
    lines = [f"Final training rows: {rep['final_rows']}", "", "| slice | rows |", "|---|---|"]
    lines += [f"| {k} | {v} |" for k, v in sorted(rep["by_slice"].items())]
    lines += ["", "| language | rows |", "|---|---|"] + [f"| {k} | {v} |" for k, v in sorted(rep["by_language"].items())]
    return "\n".join(lines)


def eval_tables(tag: str) -> str:
    p = REL / f"eval_{tag}.md"
    if not p.exists():
        return f"(no evaluation for {tag} yet)"
    body = p.read_text(encoding="utf-8").split("\n", 2)[2]
    return body.replace("## ", "### ")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="Qwen/Qwen3.5-4B")
    ap.add_argument("--hf-model", default="<hf-user>/tetrascribe")
    ap.add_argument("--hf-dataset", default="<hf-user>/tetrascribe-data")
    ap.add_argument("--github", default="https://github.com/joelprince2601/tetrascribe")
    args = ap.parse_args()
    tag = args.model.split("/")[-1].lower()
    st = _load(STATE, {})
    run = next((st[k] for k in ("autoscientist", "autoscientist_pilot") if k in st and str(st[k].get("model", "")).split("/")[-1].lower() == tag), {})
    gemma = "gemma" in tag
    fill = {
        "license_id": "gemma" if gemma else "apache-2.0", "base_model": args.model, "model_tag": tag,
        "base_model_note": "Gemma Terms of Use apply" if gemma else "Apache-2.0",
        "as_run_id": run.get("run_id", "not run yet"), "best_win_rate": run.get("best_win_rate", "n/a"),
        "hf_model": args.hf_model, "hf_dataset": args.hf_dataset, "github_url": args.github,
        "eval_tables": eval_tables(tag), "data_summary": data_summary(), "adaption_ids": adaption_table(),
        "license_text": GEMMA_TERMS if gemma else QWEN_TERMS.format(base=args.model),
    }
    card = (REL / "templates" / "model_card.md").read_text(encoding="utf-8").format(**fill)
    (REL / f"model_card_{tag}.md").write_text(card, encoding="utf-8")

    files = [("data/train.parquet", len(read_jsonl(DATA / "train.jsonl")) if (DATA / "train.jsonl").exists() else 0, "training rows"),
             ("data/val.jsonl", len(read_jsonl(DATA / "val.jsonl")), "validation")]
    for f in sorted(EVAL.glob("t?.jsonl")):
        files.append((f"eval_sets/{f.name}", len(read_jsonl(f)), "frozen test set"))
    dec = _load(REL / "decontamination_report.json", {})
    dec_text = (f"IR hash overlap with test: {len(dec.get('ir_hash_overlap', []))}. 8-gram Jaccard above 0.5: "
                f"{len(dec.get('ngram', {}).get('flagged', []))}. Held-out T2 combos or values in train: "
                f"{len(dec.get('heldout_combo_or_value_in_train', []))}. Passed: {dec.get('passed')}.") if dec else "(not run)"
    dcard = (REL / "templates" / "dataset_card.md").read_text(encoding="utf-8").format(
        file_table="\n".join(f"| `{a}` | {b} | {c} |" for a, b, c in files), data_summary=data_summary(), decontam=dec_text)
    (REL / "dataset_card.md").write_text(dcard, encoding="utf-8")

    readme = ROOT / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        text = re.sub(r"(<!-- ADAPTION_IDS -->).*?(<!-- /ADAPTION_IDS -->)", lambda m: f"{m.group(1)}\n{adaption_table()}\n{m.group(2)}", text, flags=re.S)
        readme.write_text(text, encoding="utf-8")
    print(f"wrote release/model_card_{tag}.md, release/dataset_card.md, README proof-of-use table")


if __name__ == "__main__":
    main()
