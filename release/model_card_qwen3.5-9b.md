---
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
`e98835bf-0c47-4c60-a73c-afc2f398803f`) on the same frozen 16,204-row iteration-3 table as the 4B. Project, verifier and every raw output:
https://github.com/joelprince2601/tetrascribe.

**This is not the pre-registered release.** The rule in
[release/v3_preregistration.md](https://github.com/joelprince2601/tetrascribe/blob/main/release/v3_preregistration.md) decides only which 4B iteration is
released (currently iteration 3, second run: https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-4b). The 9B was an
iteration-3 arm from the start, evaluated with the same harness on the same frozen test sets, and is published because
it is the most accurate model we measured.

- Adapter: rank 64, alpha 128, dropout 0.10, on
  down_proj, gate_proj, k_proj, o_proj, q_proj, up_proj, v_proj; 2 epochs, 136 optimizer
  steps, training loss 1.10 to 0.34. AutoScientist returned this checkpoint after
  3 iterations; its own judge score, best_win_rate 0.5833, is a pairwise
  judge and does not measure YAML validity.
- GGUF adapter: `gguf/tetrascribe-lora-f16.gguf` (232,801,824 bytes, sha256 `58d4c1c152f9a8ed360a0f2d3f999602853d7c2e7406aad7c9420526d620e7e4`).

## Results

Policy Correctness@1 (%), 95% Wilson intervals: the policy parses, validates against the pinned Tetragon v1.8.0 CRD
schema, uses only real hooks with their exact argument layouts, gives the right verdict on every replayed event and has
no blast-radius or audit-first finding; must-refuse items are correct only when refused. Greedy decoding, thinking off,
llama.cpp b13304 on GitHub-hosted CPU runners with bartowski's `Qwen_Qwen3.5-9B-Q4_0.gguf` (sha256 pinned in the
workflow) plus this LoRA.

| test set | this model | with one repair round | 4B release (iteration 3, second run) | Qwen3.5-397B, few-shot |
|---|---|---|---|---|
| T1 in distribution | 96.3 [93.6, 97.9] | 98.0 [95.7, 99.1] | 95.7 [92.7, 97.5] | 65.7 [60.1, 70.8] |
| T2 held-out values and combinations | 96.0 [93.1, 97.7] | 96.7 [94.0, 98.2] | 94.7 [91.5, 96.7] | 70.3 [64.9, 75.2] |
| T3 messy (60 of 100 independent) | 68.0 [58.3, 76.3] | 77.0 [67.8, 84.2] | 60.0 [50.2, 69.1] | 62.0 [52.2, 70.9] |
| T4 safety and refusal | 27.5 [18.9, 38.1] | 85.0 [75.6, 91.2] | 91.2 [83.0, 95.7] | 62.5 [51.5, 72.3] |
| T5 event logs | 96.0 [91.5, 98.2] | 96.7 [92.4, 98.6] | 96.7 [92.4, 98.6] | 0.7 [0.1, 3.7] |
| T6 multilingual (hi, ta, bn, es) | 98.5 [95.8, 99.5] | 99.0 [96.5, 99.7] | 96.6 [93.1, 98.3] | 50.7 [43.9, 57.5] |
| T7 blind adversarial | 51.7 [39.3, 63.8] | 76.7 [64.6, 85.6] | 55.0 [42.5, 66.9] | 36.7 [25.6, 49.3] |
| T8 blind, iteration 3 | 49.0 [39.4, 58.7] | 74.0 [64.6, 81.6] | 61.0 [51.2, 70.0] | 61.0 [51.2, 70.0] |
| T9 eight new languages | 96.5 [94.3, 97.9] | 95.1 [92.5, 96.8] | 98.3 [96.5, 99.2] | 54.1 [49.2, 58.9] |
| **Headline (T1, T2, T3, T6)** | **93.6 [91.8, 95.0]** | **95.5 [93.9, 96.6]** | 91.6 [89.6, 93.2] | 63.4 [60.2, 66.5] |

"One repair round" is a different system: when the verifier or the request guard objects to the first answer, its
findings go back to the same model once (`tetrascribe-fix`, [docs/repair.md](https://github.com/joelprince2601/tetrascribe/blob/main/docs/repair.md)); the
model never sees the gold. Headline 93.6 [91.8, 95.0] before and 95.5 [93.9, 96.6] after, on the same
items; T8 49.0 [39.4, 58.7] before, 74.0 [64.6, 81.6] after.

**Its weak spot: on the first attempt it almost never refuses.** Of the 30 T8 requests that must be refused (DNS names,
HTTP paths, UDP, unsupported syscalls, kube-system, vague asks) it refuses 0 on the first attempt, and its
T4 refusal recall is 0.041.
Instead it writes the nearest policy it can express. The request guard flags most of these, and the repair round turns
them into specific refusals ("tcp_connect only sees TCP connections; UDP traffic is not supported"). Use it with the
guard and one repair round, and read the plain-English read-back before applying anything.

Full tables, every arm, T8 by part and T9 by language: [release/eval_qwen3.5-4b.md](https://github.com/joelprince2601/tetrascribe/blob/main/release/eval_qwen3.5-4b.md).
Every output: https://joelprince2601.github.io/tetrascribe/explorer.html

## Run it (llama.cpp, CPU)

```bash
huggingface-cli download bartowski/Qwen_Qwen3.5-9B-GGUF Qwen_Qwen3.5-9B-Q4_0.gguf --local-dir .
huggingface-cli download JoelPrince26/tetrascribe-qwen3.5-9b gguf/tetrascribe-lora-f16.gguf --local-dir .
llama-server -m Qwen_Qwen3.5-9B-Q4_0.gguf --lora gguf/tetrascribe-lora-f16.gguf --reasoning off --temp 0 --top-k 1
pip install "tetrascribe @ git+https://github.com/joelprince2601/tetrascribe"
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
