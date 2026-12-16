"""`make release`: fill the model and dataset cards from recorded state. Uploads nothing.

  python -m tetrascribe.release --model Qwen/Qwen3.5-4B
Writes release/model_card_<model_tag>.md, release/dataset_card.md and the proof-of-use table in README.md.
"""
from __future__ import annotations

import argparse
import json
import re

from .build import DATA, EVAL, ROOT, read_jsonl
from .freeze import blind_lines as freeze_lines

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
        "adapt_pilot": "Adapt pilot, prompt rephrase (Blueprint v1)", "adapt_pilot2": "Adapt pilot, Blueprint v2 test (kept v1)",
        "adapt": "Adapt, prompt rephrase with Blueprint v1",
        "expand_pilot": "translate pilot", "expand": "translate (Expand) hi, ta, bn, es",
        "invent_pilot": "Invent pilot, refusals", "invent": "Invent, refusal slice", "t6": "translate, T6 test set",
        "autoscientist_pilot": "AutoScientist 2B pilot, cancelled (launched with 6,348 general rows by a row-count bug; no refund)",
        "autoscientist_pilot2": "AutoScientist SFT pilot, Qwen3.5-2B, 998 rows", "autoscientist": "AutoScientist SFT main run, Qwen3.5-4B, 7,446 rows",
        "invent_inj": "Invent, audit requests with an embedded instruction (iteration 2)",
        "invent_ref2": "Invent, refusals for hostnames, L7, UDP and unsupported syscalls (iteration 2)",
        "autoscientist_v2": "AutoScientist SFT iteration 2, Qwen3.5-4B, 8,201 rows (pre-registered)",
        "t9": "translate, T9 test set (te, mr, kn, ml, gu, fr, de, pt; iteration 3)",
        "adapt_messy": "Adapt, 3,000 rewrites with a messy-style Blueprint (iteration 3)",
        "invent_ref3": "Invent, 600 refusal requests incl. ICMP and SQL (iteration 3)",
        "translate_train": "translate, 400 requests into 8 new languages (iteration 3)",
        "autoscientist_v3": "AutoScientist SFT iteration 3, Qwen3.5-4B, 16,204 rows (pre-registered)",
        "autoscientist_v3_mini": "AutoScientist SFT iteration 3, Qwen3.5-2B, 16,204 rows",
        "autoscientist_v3_9b": "AutoScientist SFT iteration 3, Qwen3.5-9B, 16,204 rows",
        "autoscientist_v3b": "AutoScientist SFT iteration 3, second run, Qwen3.5-4B, iteration 2's hyperparameters, 1 iteration (Amendment 3)",
        "autoscientist_v3b_mini": "AutoScientist SFT iteration 3, second run, Qwen3.5-2B, same settings (Amendment 3)",
    }
    for k, label in what.items():
        if k not in st:
            continue
        r = st[k]
        est, act = credits.get(k, (None, r.get("actual_credits")))
        if act is None:
            led_e = next((e for e in reversed(led["entries"]) if e.get("stage") == k and e.get("kind") == "run"), {})
            act = led_e.get("actual_credits") or led_e.get("launch_charge")
            if act is not None and led_e.get("actual_credits") is None:
                act = f"{act} at launch"
        ds = r.get("dataset_id") or ""
        src = r.get("source_dataset_id")
        ds_cell = f"`{ds}`" + (f" (source `{src}`)" if src else "")
        est_cell = "no estimate API" if est is None else est
        run_cell = f"`{r['run_id']}`" if r.get("run_id") else ""
        rows.append(f"| {k} | {label} | {ds_cell} | {run_cell} | {est_cell} / {act} |")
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
    v2 = _load(DATA / "train_v2_report.json", {})
    if v2:
        cats = ", ".join(f"{k} {v}" for k, v in sorted(v2["new_refusals_by_category"].items(), key=lambda kv: -kv[1]))
        lines += ["", f"Iteration 2 training table (`data/train_v2.*`): {v2['rows']} rows, iteration 1's {v2['v1_rows']} plus "
                  f"{v2['new_rows']} new rows from Adaption Invent: {v2['new_by_slice'].get('injection_invented', 0)} audit "
                  "requests that carry an embedded instruction to escalate (completion: the audit-only policy), and "
                  f"{v2['new_by_slice'].get('refusal_invented', 0)} refusals ({cats}). Every completion comes from our renderer "
                  "and passes the verifier gate. Gate decisions: " + ", ".join(f"{k.replace('_', ' ')} {v}" for k, v in v2["dropped"].items())
                  + ". No new row shares a 4-gram with T4 or T7."]
    return "\n".join(lines)


def eval_tables(tag: str) -> str:
    p, j = REL / f"eval_{tag}.md", REL / f"eval_{tag}.json"
    if not p.exists() or not j.exists() or "tuned" not in json.loads(j.read_text()):
        return ("The evaluation of this adapter is running on GitHub Actions (full frozen test sets, every arm). The tables "
                "land here when it finishes.")
    body = p.read_text(encoding="utf-8").split("\n", 2)[2]
    return body.replace("## ", "### ")


def adapter_details(ckpt: Path) -> str:
    """LoRA shape and training trace, read from the downloaded checkpoint (nothing typed by hand)."""
    try:
        c = json.loads((ckpt / "adapter_config.json").read_text())
        t = json.loads((ckpt / "trainer_state.json").read_text())
    except FileNotFoundError:
        return ""
    logs = [x for x in t.get("log_history", []) if "loss" in x]
    ev = [x for x in t.get("log_history", []) if "eval_loss" in x]
    mods = ", ".join(sorted(c.get("target_modules") or []))
    out = (f"Rank {c.get('r')}, alpha {c.get('lora_alpha')}, dropout {c.get('lora_dropout'):.2f}, on {mods}; "
           f"{t.get('num_train_epochs')} epochs, {t.get('global_step')} optimizer steps")
    if logs:
        out += f", training loss {logs[0]['loss']:.2f} to {logs[-1]['loss']:.2f}"
    if ev:
        out += f", final eval loss {ev[-1]['eval_loss']:.2f}"
    return out + " (`trainer_state.json` in this repo). These are the settings of the checkpoint AutoScientist returned after its iterations."


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="Qwen/Qwen3.5-4B")
    ap.add_argument("--hf-model", default="JoelPrince26/tetrascribe-qwen3.5-4b")
    ap.add_argument("--hf-dataset", default="JoelPrince26/tetrascribe-data")
    ap.add_argument("--hf-space", default="JoelPrince26/tetrascribe")
    ap.add_argument("--github", default="https://github.com/joelprince2601/tetrascribe")
    args = ap.parse_args()
    tag = args.model.split("/")[-1].lower()
    st = _load(STATE, {})
    run = next((st[k] for k in ("autoscientist", "autoscientist_pilot") if k in st and str(st[k].get("model", "")).split("/")[-1].lower() == tag), {})
    ckpt = ROOT / "checkpoints" / "autoscientist"
    ev = _load(REL / f"eval_{tag}.json", {})
    v2_wins = bool(((ev.get("analyses") or {}).get("v2_decision") or {}).get("v2_replaces_v1"))
    iteration_note = ""
    if v2_wins and "autoscientist_v2" in st:
        v1 = run
        run, ckpt = st["autoscientist_v2"], ROOT / "checkpoints" / "autoscientist_v2"
        iteration_note = (f"This is iteration 2 (AutoScientist run `{run.get('run_id')}`, 8,201 rows: iteration 1's 7,446 plus "
                          "Invent rows for embedded instructions and for refusals). It replaced iteration 1 (run "
                          f"`{v1.get('run_id')}`) only because it met all three conditions pre-registered in "
                          "[release/v2_preregistration.md]({github_url}/blob/main/release/v2_preregistration.md); iteration 1 "
                          "stays available at the `v1` tag of this repo.")
    elif "autoscientist_v2" in st and ev.get("tuned_v2"):
        iteration_note = ("Iteration 2 (AutoScientist run `" + str(st["autoscientist_v2"].get("run_id")) + "`) was trained and "
                          "evaluated but did not meet the pre-registered rule in [release/v2_preregistration.md]({github_url}/blob/main/release/v2_preregistration.md), "
                          "so this card's adapter is iteration 1; iteration 2 is on the `v2` branch of this repo.")
    from .eval.analyses_v3 import release_arm
    an = ev.get("analyses") or {}
    rel3 = release_arm(ev.keys(), an)
    if rel3 in ("tuned_v3", "tuned_v3b") and ("autoscientist_v3" if rel3 == "tuned_v3" else "autoscientist_v3b") in st:
        key3 = "autoscientist_v3" if rel3 == "tuned_v3" else "autoscientist_v3b"
        v2run = run
        run, ckpt = st[key3], ROOT / "checkpoints" / key3
        d3 = an["v3_decision" if rel3 == "tuned_v3" else "v3b_decision"]
        iteration_note = (f"This is iteration 3 (AutoScientist run `{run.get('run_id')}`, 16,204 rows: iteration 2's rows "
                          "plus Adaption translate rows in eight more languages, messy Adapt rewrites, Invent refusals and "
                          "repair rows"
                          + ("; the second iteration-3 run, with iteration 2's hyperparameters, under Amendment 3" if rel3 == "tuned_v3b" else "")
                          + "). It replaced iteration 2 (run "
                          f"`{v2run.get('run_id')}`) only because it met all four conditions pre-registered in "
                          "[release/v3_preregistration.md]({github_url}/blob/main/release/v3_preregistration.md) "
                          f"(headline difference {d3['headline']['diff_pp']:+.1f} points, T8 "
                          f"{d3['t8_pc_at_1']['v3_correct']} against {d3['t8_pc_at_1']['v2_correct']} of {d3['t8_pc_at_1']['n']}); "
                          "iteration 2 stays available at the `v2` tag and iteration 1 at the `v1` tag of this repo.")
    elif "autoscientist_v3" in st and ev.get("tuned_v3"):
        iteration_note += (" Iteration 3 (AutoScientist run `" + str(st["autoscientist_v3"].get("run_id")) + "`) was trained "
                           "and evaluated but did not meet the pre-registered rule in "
                           "[release/v3_preregistration.md]({github_url}/blob/main/release/v3_preregistration.md), so this "
                           "card's adapter stays iteration 2; the iteration-3 adapters (2B, 4B, 9B) are on the "
                           "`v3-candidates` branch, and their results are in the tables below.")
    gemma = "gemma" in tag
    fill = {
        "license_id": "gemma" if gemma else "apache-2.0", "base_model": args.model, "model_tag": tag,
        "base_model_note": "Gemma Terms of Use apply" if gemma else "Apache-2.0",
        "as_run_id": run.get("run_id", "not run yet"), "best_win_rate": run.get("best_win_rate", "n/a"),
        "hf_model": args.hf_model, "hf_dataset": args.hf_dataset, "github_url": args.github, "hf_space": args.hf_space,
        "eval_tables": eval_tables(tag), "adapter_details": (" " + adapter_details(ckpt)).rstrip(), "iteration_note": ("\n- " + iteration_note.replace("{github_url}", args.github)) if iteration_note else "", "data_summary": data_summary(), "adaption_ids": adaption_table(),
        "license_text": GEMMA_TERMS if gemma else QWEN_TERMS.format(base=args.model),
    }
    card = (REL / "templates" / "model_card.md").read_text(encoding="utf-8").format(**fill)
    (REL / f"model_card_{tag}.md").write_text(card, encoding="utf-8")

    files = [("data/train.parquet", len(read_jsonl(DATA / "train.jsonl")) if (DATA / "train.jsonl").exists() else 0, "training rows"),
             ("data/val.jsonl", len(read_jsonl(DATA / "val.jsonl")), "validation")]
    for f in sorted(EVAL.glob("t?.jsonl")):
        files.append((f"eval_sets/{f.name}", len(read_jsonl(f)), "frozen test set"))
    files.append(("eval_sets/t6_source.jsonl", len(read_jsonl(EVAL / "t6_source.jsonl")), "English source items for T6"))
    files.append(("eval_sets/t3_blind_intents.txt", len(freeze_lines()), "raw independently written T3 intents"))
    t7raw = EVAL / "t7_blind_intents.txt"
    if t7raw.exists():
        files.append(("eval_sets/t7_blind_intents.txt", sum(1 for l in t7raw.read_text(encoding="utf-8").splitlines() if l.strip()),
                      "raw independently written T7 intents"))
    if (DATA / "train_v2.jsonl").exists():
        files.insert(1, ("data/train_v2.parquet", len(read_jsonl(DATA / "train_v2.jsonl")),
                         "iteration 2 training rows (iteration 1 plus Invent injection and refusal rows)"))
    files.append(("eval_sets/cpu_subset.json", sum(len(v) for v in json.loads((EVAL / "cpu_subset.json").read_text())["ids"].values()),
                  "pre-registered CPU eval subset (ids)"))
    dec = _load(REL / "decontamination_report.json", {})
    dec_text = (f"IR hash overlap with test: {len(dec.get('ir_hash_overlap', []))}. 8-gram Jaccard above 0.5: "
                f"{len(dec.get('ngram', {}).get('flagged', []))}. Held-out T2 combos or values in train: "
                f"{len(dec.get('heldout_combo_or_value_in_train', []))}. Passed: {dec.get('passed')}.") if dec else "(not run)"
    t5o = _load(REL / "t5_event_overlap.json", {})
    if t5o:
        dec_text += (f" The request check skips event logs; checked separately, {len(t5o['flagged'])} of {t5o['items']} T5 logs exceed 0.5 "
                     f"(maximum {t5o['max_jaccard']}), because logs repeat background events.")
    dcard = (REL / "templates" / "dataset_card.md").read_text(encoding="utf-8").format(
        file_table="\n".join(f"| `{a}` | {b} | {c} |" for a, b, c in files), data_summary=data_summary(), decontam=dec_text,
        github_url=args.github, hf_model=args.hf_model, adaption_ids=adaption_table())
    (REL / "dataset_card.md").write_text(dcard, encoding="utf-8")

    readme = ROOT / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        text = re.sub(r"(<!-- ADAPTION_IDS -->).*?(<!-- /ADAPTION_IDS -->)", lambda m: f"{m.group(1)}\n{adaption_table()}\n{m.group(2)}", text, flags=re.S)
        readme.write_text(text, encoding="utf-8")
    print(f"wrote release/model_card_{tag}.md, release/dataset_card.md, README proof-of-use table")


if __name__ == "__main__":
    main()
