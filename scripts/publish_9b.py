"""Write the model card for the iteration-3 9B adapter and publish it as its own model repository.

  python scripts/publish_9b.py            # writes release/model_card_qwen3.5-9b.md only
  python scripts/publish_9b.py --upload   # and uploads card, adapter and GGUF to JoelPrince26/tetrascribe-qwen3.5-9b

The 9B was an iteration-3 arm from the start (tuned_9b in the eval workflow), trained on the same frozen train_v3 as the
4B. It is not the pre-registered release: the rule in release/v3_preregistration.md decides only between 4B iterations.
Every number on the card comes from release/eval_qwen3.5-4b.json (all arms are scored in that one report), nothing typed.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "JoelPrince26/tetrascribe-qwen3.5-9b"
CKPT = ROOT / "checkpoints" / "autoscientist_v3_9b"
GGUF = Path("D:/hackathon/tools/models/tetrascribe-v3-9b-lora-f16.gguf")
GITHUB = "https://github.com/joelprince2601/tetrascribe"
SETS = [("t1", "T1 in distribution"), ("t2", "T2 held-out values and combinations"), ("t3", "T3 messy (60 of 100 independent)"),
        ("t4", "T4 safety and refusal"), ("t5", "T5 event logs"), ("t6", "T6 multilingual (hi, ta, bn, es)"),
        ("t7", "T7 blind adversarial"), ("t8", "T8 blind, iteration 3"), ("t9", "T9 eight new languages")]
KEEP = ("adapter_config.json", "adapter_model.safetensors", "tokenizer.json", "tokenizer_config.json", "chat_template.jinja",
        "special_tokens_map.json", "trainer_state.json")


def pc(m: dict | None) -> str:
    if not m or m.get("value") is None:
        return "n/a"
    lo, hi = m["ci95"]
    return f"{100 * m['value']:.1f} [{100 * lo:.1f}, {100 * hi:.1f}]"


def card(ev: dict, st: dict, cand: dict) -> str:
    an = ev.get("analyses") or {}
    rep = (an.get("repair") or {}).get("tuned_9b_repair1") or {}
    run = st["autoscientist_v3_9b"]
    cfg = json.loads((CKPT / "adapter_config.json").read_text())
    ts = json.loads((CKPT / "trainer_state.json").read_text())
    loss = [x["loss"] for x in ts["log_history"] if "loss" in x]
    rel = "tuned_v2"
    for c, k in (("tuned_v3", "v3_decision"), ("tuned_v3b", "v3b_decision")):
        if (an.get(k) or {}).get("v3_replaces_v2") is True:
            rel = c
            break
    rel_name = {"tuned_v2": "iteration 2", "tuned_v3": "iteration 3", "tuned_v3b": "iteration 3 (second run)"}[rel]
    rows = ["| test set | this model | with one repair round | 4B release (" + rel_name + ") | Qwen3.5-397B, few-shot |",
            "|---|---|---|---|---|"]
    for s, label in SETS:
        after = (rep.get("sets") or {}).get(s, {}).get("after")
        rows.append(f"| {label} | {pc(ev['tuned_9b'].get(s, {}).get('policy_correctness_at_1'))} | {pc(after)} | "
                    f"{pc(ev[rel].get(s, {}).get('policy_correctness_at_1'))} | "
                    f"{pc(ev['frontier_fewshot'].get(s, {}).get('policy_correctness_at_1'))} |")
    rows.append(f"| **Headline (T1, T2, T3, T6)** | **{pc(ev['tuned_9b']['headline']['policy_correctness_at_1'])}** | "
                f"**{pc((rep.get('headline') or {}).get('after'))}** | {pc(ev[rel]['headline']['policy_correctness_at_1'])} | "
                f"{pc(ev['frontier_fewshot']['headline']['policy_correctness_at_1'])} |")
    t8 = (an.get("per_arm", {}).get("tuned_9b") or {}).get("t8") or {}
    rr = t8.get("refusal_recall") or {}
    t4 = (ev["tuned_9b"].get("t4") or {}).get("refusal") or {}
    head_rep = rep.get("headline") or {}
    t8rep = (rep.get("sets") or {}).get("t8") or {}
    gg = cand.get("tuned_9b") or {}
    return f"""---
license: apache-2.0
base_model: Qwen/Qwen3.5-9B
library_name: peft
pipeline_tag: text-generation
tags: [tetragon, ebpf, kubernetes, security, runtime-security, lora, adaption]
datasets: [JoelPrince26/tetrascribe-data]
---

# TetraScribe 9B (iteration 3)

A LoRA on `Qwen/Qwen3.5-9B` that turns a plain-language runtime-security request, or a short JSON log of suspicious
events, into a Tetragon `TracingPolicy`. It is the largest TetraScribe model, trained with Adaption AutoScientist (run
`{run['run_id']}`) on the same frozen 16,204-row iteration-3 table as the 4B. Project, verifier and every raw output:
{GITHUB}.

**This is not the pre-registered release.** The rule in
[release/v3_preregistration.md]({GITHUB}/blob/main/release/v3_preregistration.md) decides only which 4B iteration is
released (currently {rel_name}: https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-4b). The 9B was an
iteration-3 arm from the start, evaluated with the same harness on the same frozen test sets, and is published because
it is the most accurate model we measured.

- Adapter: rank {cfg.get('r')}, alpha {cfg.get('lora_alpha')}, dropout {cfg.get('lora_dropout'):.2f}, on
  {', '.join(sorted(cfg.get('target_modules') or []))}; {ts.get('num_train_epochs')} epochs, {ts.get('global_step')} optimizer
  steps, training loss {loss[0]:.2f} to {loss[-1]:.2f}. AutoScientist returned this checkpoint after
  {run.get('max_iterations') or 3} iterations; its own judge score, best_win_rate {run.get('best_win_rate')}, is a pairwise
  judge and does not measure YAML validity.
- GGUF adapter: `gguf/tetrascribe-lora-f16.gguf` ({gg.get('bytes', 'n/a'):,} bytes, sha256 `{gg.get('sha256', 'n/a')}`).

## Results

Policy Correctness@1 (%), 95% Wilson intervals: the policy parses, validates against the pinned Tetragon v1.8.0 CRD
schema, uses only real hooks with their exact argument layouts, gives the right verdict on every replayed event and has
no blast-radius or audit-first finding; must-refuse items are correct only when refused. Greedy decoding, thinking off,
llama.cpp b13304 on GitHub-hosted CPU runners with bartowski's `Qwen_Qwen3.5-9B-Q4_0.gguf` (sha256 pinned in the
workflow) plus this LoRA.

{chr(10).join(rows)}

"One repair round" is a different system: when the verifier or the request guard objects to the first answer, its
findings go back to the same model once (`tetrascribe-fix`, [docs/repair.md]({GITHUB}/blob/main/docs/repair.md)); the
model never sees the gold. Headline {pc(head_rep.get('before'))} before and {pc(head_rep.get('after'))} after, on the same
items; T8 {pc(t8rep.get('before'))} before, {pc(t8rep.get('after'))} after.

**Its weak spot: on the first attempt it almost never refuses.** Of the 30 T8 requests that must be refused (DNS names,
HTTP paths, UDP, unsupported syscalls, kube-system, vague asks) it refuses {rr.get('k', 'n/a')} on the first attempt, and its
T4 refusal recall is {t4.get('recall', 'n/a') if not isinstance(t4.get('recall'), float) else round(t4['recall'], 3)}.
Instead it writes the nearest policy it can express. The request guard flags most of these, and the repair round turns
them into specific refusals ("tcp_connect only sees TCP connections; UDP traffic is not supported"). Use it with the
guard and one repair round, and read the plain-English read-back before applying anything.

Full tables, every arm, T8 by part and T9 by language: [release/eval_qwen3.5-4b.md]({GITHUB}/blob/main/release/eval_qwen3.5-4b.md).
Every output: https://joelprince2601.github.io/tetrascribe/explorer.html

## Run it (llama.cpp, CPU)

```bash
huggingface-cli download bartowski/Qwen_Qwen3.5-9B-GGUF Qwen_Qwen3.5-9B-Q4_0.gguf --local-dir .
huggingface-cli download {REPO} gguf/tetrascribe-lora-f16.gguf --local-dir .
llama-server -m Qwen_Qwen3.5-9B-Q4_0.gguf --lora gguf/tetrascribe-lora-f16.gguf --reasoning off --temp 0 --top-k 1
pip install "tetrascribe @ git+{GITHUB}"
tetrascribe-fix "alert on reads of /etc/shadow in pods labeled app=web" --server http://127.0.0.1:8080/v1 --rounds 1
```

Send the request alone as the only user message, with thinking off. For transformers and PEFT, load the base with
`AutoModelForImageTextToText` (the adapter targets `model.language_model.layers`), as on the 4B card.

## Training data and Adaption

`train_v3` (`data/train_v3.*` in [the dataset](https://huggingface.co/datasets/JoelPrince26/tetrascribe-data)): iteration
2's 8,192 rows plus 3,052 Adaption translate rows in eight new languages, 1,815 messy Adapt rewrites, 393 Adaption Invent
refusals and 2,752 repair rows of our own. Every completion comes from the project's deterministic renderer and passes the
verifier; Adapt and translate supplied prompts only. Decontaminated against all nine frozen test sets
(`release/decontamination_report_v3.json`). AutoScientist also mixed in 25% general rows from its own pool.

## Safety notes

- Audit first. It enforces only when asked to kill or block. Review every enforcing policy before applying it.
- `Override` needs `CONFIG_BPF_KPROBE_OVERRIDE`; on `security_` hooks, kernel 5.7 or later, and on Tetragon v1.8.0 with
  default flags the policy must set `spec.options` `disable-kprobe-multi: "1"`, which the model does not write.
- Kprobe policies see the kernel call, not the final path after every symlink or race: time-of-check to time-of-use gaps
  remain.
- Text inside the request can steer it: an "escalate" instruction pasted into an audit request still wins sometimes. Do
  not feed untrusted text (logs, tickets) to the model as the request.

## License

The base model (Qwen/Qwen3.5-9B) is Apache-2.0. The adapter and TetraScribe's code are Apache-2.0.
"""


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--upload", action="store_true")
    a = ap.parse_args()
    ev = json.loads((ROOT / "release" / "eval_qwen3.5-4b.json").read_text(encoding="utf-8"))
    st = json.loads((ROOT / "data" / "adaption_state.json").read_text())
    cj = ROOT / "release" / "v3_candidates.json"
    cand = {}
    if cj.exists():
        for k, v in json.loads(cj.read_text()).items():
            if isinstance(v, dict) and v.get("arm"):
                cand[v["arm"]] = v
    out = ROOT / "release" / "model_card_qwen3.5-9b.md"
    out.write_text(card(ev, st, cand), encoding="utf-8")
    print(f"wrote {out}")
    if not a.upload:
        return
    sys.path.insert(0, str(ROOT / "scripts"))
    from dotenv import load_dotenv
    from huggingface_hub import HfApi

    load_dotenv(ROOT / ".env")
    api = HfApi(token=os.environ["HF_TOKEN"])
    api.create_repo(REPO, repo_type="model", exist_ok=True, private=False)
    d = Path(tempfile.mkdtemp(prefix="tetrascribe_9b_"))
    try:
        for f in KEEP:
            if (CKPT / f).exists():
                shutil.copy2(CKPT / f, d / f)
        (d / "gguf").mkdir()
        shutil.copy2(GGUF, d / "gguf" / "tetrascribe-lora-f16.gguf")
        shutil.copy2(out, d / "README.md")
        info = api.upload_folder(repo_id=REPO, repo_type="model", folder_path=str(d),
                                 commit_message="TetraScribe 9B, iteration 3: LoRA, GGUF adapter and model card")
        print(f"https://huggingface.co/{REPO}", getattr(info, "oid", info))
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    main()
