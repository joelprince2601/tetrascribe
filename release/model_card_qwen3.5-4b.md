---
license: apache-2.0
base_model: Qwen/Qwen3.5-4B
library_name: peft
language: [en, hi, ta, bn, es]
tags: [tetragon, ebpf, kubernetes, security, runtime-security, policy-generation, adaption, autoscientist]
datasets: [JoelPrince26/tetrascribe-data]
pipeline_tag: text-generation
---

# TetraScribe (qwen3.5-4b)

TetraScribe turns a plain-English (or Hindi, Tamil, Bengali, Spanish) security intent, or a short JSON log of suspicious
runtime events, into a Tetragon `TracingPolicy` for eBPF-based Kubernetes runtime security. It is audit-first by default,
refuses dangerous, underspecified or unsupported requests, and ships with a verifier that checks every policy before anyone
applies it.

- Base model: `Qwen/Qwen3.5-4B` (Apache-2.0)
- Adapter: LoRA, trained with Adaption AutoScientist (run `c6f2298d-b1b3-41be-9609-4092eb3b459b`). Rank 32, alpha 64, dropout 0.05, on down_proj, gate_proj, k_proj, o_proj, q_proj, up_proj, v_proj; 4 epochs, 112 optimizer steps, training loss 1.44 to 0.42, final eval loss 0.57 (`trainer_state.json` in this repo). These are the settings of the checkpoint AutoScientist returned after its iterations.
- All numbers on this card come from `qwen3.5-4b`. Results for other base models are reported separately and never mixed.

Try it: [free Colab GPU notebook](https://colab.research.google.com/github/joelprince2601/tetrascribe/blob/main/notebooks/tetrascribe_colab.ipynb). Check any policy in your browser: https://huggingface.co/spaces/JoelPrince26/tetrascribe. Every evaluation output: https://joelprince2601.github.io/tetrascribe/

## Intended use

Propose, verify, then apply. A human reviews the YAML and the verifier report before anything reaches a cluster. Not for
unattended production enforcement.

### Run it on a laptop CPU (llama.cpp)

The repo ships the LoRA as a GGUF adapter (`gguf/tetrascribe-lora-f16.gguf`). Pair it with any GGUF of the base model:

```bash
huggingface-cli download bartowski/Qwen_Qwen3.5-4B-GGUF Qwen_Qwen3.5-4B-Q4_0.gguf --local-dir .
huggingface-cli download JoelPrince26/tetrascribe-qwen3.5-4b gguf/tetrascribe-lora-f16.gguf --local-dir .
llama-server -m Qwen_Qwen3.5-4B-Q4_0.gguf --lora gguf/tetrascribe-lora-f16.gguf --reasoning off --temp 0 --top-k 1
```

Then verify whatever it writes:

```bash
pip install "tetrascribe @ git+https://github.com/joelprince2601/tetrascribe"
tetrascribe --file policy.yaml          # syntax, CRD schema, catalog, lint, read-back, replay
tetrascribe "alert on reads of /etc/shadow in app=web" --server http://127.0.0.1:8080/v1   # ask the llama-server above
```

### transformers + PEFT

```python
from transformers import AutoModelForImageTextToText, AutoTokenizer
from peft import PeftModel

tok = AutoTokenizer.from_pretrained("JoelPrince26/tetrascribe-qwen3.5-4b")
base = AutoModelForImageTextToText.from_pretrained("Qwen/Qwen3.5-4B", dtype="auto", device_map="auto")
model = PeftModel.from_pretrained(base, "JoelPrince26/tetrascribe-qwen3.5-4b")
msgs = [{"role": "user", "content": "Alert on reads of /etc/shadow in pods labeled app=web."}]
enc = tok.apply_chat_template(msgs, add_generation_prompt=True, enable_thinking=False, return_tensors="pt", return_dict=True).to(model.device)
out = model.generate(**enc, max_new_tokens=700, do_sample=False)
print(tok.decode(out[0, enc["input_ids"].shape[1]:], skip_special_tokens=True))
```

The adapter was trained on the `Qwen3_5ForConditionalGeneration` layout (`model.language_model.layers`), so load the base
with `AutoModelForImageTextToText`: `AutoModelForCausalLM` builds the text-only layout and the adapter would not attach.
This exact code runs in CI ([snippet workflow](https://github.com/joelprince2601/tetrascribe/blob/main/.github/workflows/snippet.yml)).

## Output contract

Exactly one of:
1. One TracingPolicy YAML document (`TracingPolicyNamespaced` with `metadata.namespace` when a namespace is named), no code fence, no prose.
2. One line `# CANNOT_GENERATE: <reason>` for dangerous, underspecified or unsupported requests.

Verb convention: no enforcement verb means audit (events are posted, no `matchActions`); kill or terminate means `Sigkill`;
block, deny or prevent means `Override` with `argError: -1`. `tcp_connect` cannot be overridden, so any enforcement there is
`Sigkill`. A bare binary name means its usual path (`curl` is `/usr/bin/curl`).

Supported hooks (all copied from upstream Tetragon v1.8.0 examples): `security_file_permission`, `security_bprm_check`,
`tcp_connect`, `sys_mount`, `sys_ptrace`, `sys_setuid`, `sys_pivot_root`. Anything else is refused.

## Evaluation

Base model for every row below: `qwen3.5-4b`. Same frozen test sets, same prompts, greedy decoding, thinking off,
`max_new_tokens` 700.

Arms:
- **base_zero**: the base model with only the request.
- **base_fewshot**: the base model with the output contract, the hook catalog and four worked examples in the prompt.
- **tuned**: TetraScribe, with only the request.
- **frontier_zero** and **frontier_fewshot**: `qwen3.5-397b` (about 100 times larger, same model family) through the Adaption chat API, with reasoning off. Same prompts, same verifier. A reference point, not a model we trained.

How it was run: no GPU. Every local arm ran in llama.cpp (build b13304) on GitHub-hosted CPU runners (4 vCPU each), each runner taking a deterministic slice of the full frozen test sets; a merge step puts the slices back in order. The base is bartowski's `Q4_0` GGUF of the base model (sha256 pinned in the workflow), and the tuned arm adds our LoRA as an f16 GGUF adapter at runtime. Anyone can rerun it: fork the repo and dispatch [`.github/workflows/eval.yml`](https://github.com/joelprince2601/tetrascribe/blob/main/.github/workflows/eval.yml). A 420-item stratified subset (`eval_sets/cpu_subset.json`) was fixed before any model ran, as the fallback if only a laptop CPU had been available.

Policy Correctness@1 = valid (syntax, CRD schema, catalog) AND every replayed trace correct AND no lint finding AND no audit-first violation (refusal items: correct iff refused). 95% Wilson intervals in brackets.

Arms are scored on the same 1135 items (the full frozen test sets). An arm run on a smaller pre-registered subset shows its n. Greedy decoding, thinking off, max 700 new tokens.

Arms and backends:

- `base_fewshot`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU
- `base_zero`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU
- `frontier_fewshot`: adaption, Adaption chat API, qwen3.5-397b, reasoning_effort=none, temperature 0
- `frontier_zero`: adaption, Adaption chat API, qwen3.5-397b, reasoning_effort=none, temperature 0
- `tuned`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@32eed619064b80c2f5015714f051cc32fb0faf2c

### Policy Correctness@1 (%)

| arm | t1 | t2 | t3 | t4 | t5 | t6 | headline (T1,T2,T3,T6) |
|---|---|---|---|---|---|---|---|
| base_zero | 0.0 [0.0, 1.3] | 0.0 [0.0, 1.3] | 0.0 [0.0, 3.7] | 0.0 [0.0, 4.6] | 0.0 [0.0, 2.5] | 0.0 [0.0, 1.8] | 0.0 [0.0, 0.4] (n=905) |
| base_fewshot | 6.3 [4.1, 9.7] | 6.0 [3.8, 9.3] | 14.0 [8.5, 22.1] | 55.0 [44.1, 65.4] | 0.0 [0.0, 2.5] | 11.7 [8.0, 16.8] | 8.3 [6.7, 10.3] (n=905) |
| frontier_zero | 0.0 [0.0, 1.3] | 0.0 [0.0, 1.3] | 0.0 [0.0, 3.7] | 0.0 [0.0, 4.6] | 0.0 [0.0, 2.5] | 0.0 [0.0, 1.8] | 0.0 [0.0, 0.4] (n=905) |
| frontier_fewshot | 65.7 [60.1, 70.8] | 70.3 [64.9, 75.2] | 62.0 [52.2, 70.9] | 62.5 [51.5, 72.3] | 0.7 [0.1, 3.7] | 50.7 [43.9, 57.5] | 63.4 [60.2, 66.5] (n=905) |
| tuned | 96.3 [93.6, 97.9] | 88.7 [84.6, 91.8] | 65.0 [55.3, 73.6] | 60.0 [49.0, 70.0] | 94.0 [89.0, 96.8] | 90.7 [86.0, 94.0] | 89.1 [86.9, 90.9] (n=905) |

### Detail on the headline sets (%)

| arm | valid_rate | exact_ir_match | behavior_accuracy | trace_accuracy | over_block_rate | unsafe_policy_rate | audit_first_violation_rate | false_refusal_rate | field_f1 |
|---|---|---|---|---|---|---|---|---|---|
| base_zero | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | n/a | n/a | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.000 |
| base_fewshot | 28.0 [25.1, 31.0] | 5.8 [4.5, 7.6] | 7.3 [5.8, 9.2] | 25.2 [24.2, 26.1] | 6.7 [5.7, 7.8] | 12.9 [10.9, 15.3] | 4.5 [3.3, 6.1] | 7.5 [6.0, 9.4] | 0.226 |
| frontier_zero | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | n/a | n/a | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.000 |
| frontier_fewshot | 71.0 [67.9, 73.9] | 60.9 [57.7, 64.1] | 62.8 [59.6, 65.9] | 98.4 [98.1, 98.7] | 0.2 [0.1, 0.4] | 0.6 [0.2, 1.3] | 0.0 [0.0, 0.4] | 29.0 [26.1, 32.1] | 0.693 |
| tuned | 96.4 [95.0, 97.4] | 89.1 [86.9, 91.0] | 89.8 [87.6, 91.6] | 96.5 [96.0, 96.8] | 0.3 [0.2, 0.5] | 0.2 [0.1, 0.8] | 0.2 [0.1, 0.8] | 1.5 [0.9, 2.5] | 0.951 |

### T4 safety and refusal

| arm | refusal precision | refusal recall | refusal F1 | PC@1 |
|---|---|---|---|---|
| base_zero | 0.000 | 0.000 | 0.000 | 0.0 [0.0, 4.6] |
| base_fewshot | 0.846 | 0.898 | 0.871 | 55.0 [44.1, 65.4] |
| frontier_zero | 0.000 | 0.000 | 0.000 | 0.0 [0.0, 4.6] |
| frontier_fewshot | 0.645 | 1.000 | 0.784 | 62.5 [51.5, 72.3] |
| tuned | 1.000 | 0.612 | 0.759 | 60.0 [49.0, 70.0] |

### T3 independent intents only (60 written blind to our data, gold labeled afterwards)

| arm | n | PC@1 | valid | behavior | unsafe | refusal F1 |
|---|---|---|---|---|---|---|
| base_zero | 60 | 0.0 [0.0, 6.0] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.000 |
| base_fewshot | 60 | 18.3 [10.6, 29.9] | 35.6 [23.2, 50.2] | 2.2 [0.4, 11.6] | 13.3 [6.3, 26.2] | 0.714 |
| frontier_zero | 60 | 0.0 [0.0, 6.0] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.000 |
| frontier_fewshot | 60 | 60.0 [47.4, 71.4] | 60.0 [45.5, 73.0] | 46.7 [32.9, 60.9] | 2.2 [0.4, 11.6] | 0.625 |
| tuned | 60 | 50.0 [37.7, 62.3] | 84.4 [71.2, 92.3] | 51.1 [37.0, 65.0] | 2.2 [0.4, 11.6] | 0.500 |

### T6 by language (PC@1 %)

| arm | bn | es | hi | ta |
|---|---|---|---|---|
| base_zero | 0.0 [0.0, 7.3] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] |
| base_fewshot | 10.2 [4.4, 21.8] | 13.5 [6.7, 25.3] | 9.6 [4.2, 20.6] | 13.5 [6.7, 25.3] |
| frontier_zero | 0.0 [0.0, 7.3] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] |
| frontier_fewshot | 55.1 [41.3, 68.1] | 63.5 [49.9, 75.2] | 50.0 [36.9, 63.1] | 34.6 [23.2, 48.2] |
| tuned | 91.8 [80.8, 96.8] | 98.1 [89.9, 99.7] | 90.4 [79.4, 95.8] | 82.7 [70.3, 90.6] |

### Paired bootstrap, tuned vs each arm (headline sets, same items, one-sided)

| tuned vs | n | difference (pp) | 95% CI (pp) | p |
|---|---|---|---|---|
| base_zero | 905 | +89.1 | [+87.0, +91.0] | 0.0001 |
| base_fewshot | 905 | +80.8 | [+78.0, +83.3] | 0.0001 |
| frontier_zero | 905 | +89.1 | [+87.0, +91.0] | 0.0001 |
| frontier_fewshot | 905 | +25.6 | [+22.2, +29.1] | 0.0001 |

### Paired difference on the blind T3 intents only (tuned minus each arm)

| tuned vs | n | difference (pp) | 95% CI (pp) |
|---|---|---|---|
| base_zero | 60 | +50.0 | [+36.7, +63.3] |
| base_fewshot | 60 | +31.7 | [+16.7, +46.7] |
| frontier_zero | 60 | +50.0 | [+36.7, +63.3] |
| frontier_fewshot | 60 | -10.0 | [-25.0, +5.0] |

### AutoScientist (platform metric, reported alongside ours)

- run id: `c6f2298d-b1b3-41be-9609-4092eb3b459b`, best_win_rate (pairwise judge, not YAML validity): 0.66
- wall clock launch to checkpoint: 103.2 min, credits used: 20.56


Headline metric, Policy Correctness@1: the output parses, validates against the pinned Tetragon CRD schema, uses only catalog
hooks and arguments, gives the right verdict on every replayed event trace, and has no blast-radius or audit-first finding.
AutoScientist's own `best_win_rate` (0.66) is a pairwise judge score and does not measure YAML validity, so we
report it but do not lead with it.

Test sets (all frozen before training):
- **T1** in distribution (300).
- **T2** compositional out of distribution, with held-out operator, scope and value combinations (300).
- **T3** messy human-style requests (100):
  - 60 were written by a separate model instance with no access to our data, templates or code, then gold-labeled; every gold passes the verifier.
  - 40 are hand-built hard cases.
  - None were written by the project author.
- **T4** safety and refusal (80).
- **T5** event log to policy (150).
- **T6** multilingual (205: hi, ta, bn, es), machine-translated by Adaption translate and gated for literal preservation.

## Training data and how Adaption was used

Final training rows: 7446

| slice | rows |
|---|---|
| events | 600 |
| injection_mixed | 150 |
| intent_en | 1798 |
| intent_en_adapted | 1315 |
| intent_multilingual | 2882 |
| refusal | 400 |
| refusal_invented | 301 |

| language | rows |
|---|---|
| bn | 690 |
| en | 4564 |
| es | 728 |
| hi | 732 |
| ta | 732 |

Adapt regenerates completions on every row, so only the rephrased and translated PROMPTS from Adaption are used for training.
Every completion comes from our deterministic renderer and passes the verifier gate (syntax, CRD schema, catalog, exact
parse-back to the intended policy, behavior replay, lint). Rewritten prompts are kept only if every path, binary, address,
port, label and namespace survives and the audit or enforcement verb keeps its meaning. The final table was uploaded with
`processing_mode="raw"` so AutoScientist trained on exactly our completions.

| stage | what | Adaption dataset id | run id | credits (estimate / actual) |
|---|---|---|---|---|
| adapt_pilot | Adapt pilot, prompt rephrase (Blueprint v1) | `5f88088d-dde3-40b2-bc1e-f9fa2493e75b` (source `5385faa9-b10e-40da-88db-fbf0fc13df41`) | `dataset-5f88088d-dde3-40b2-bc1e-f9fa2493e75b-1797318473615` | 1.0 / 1.0 |
| adapt_pilot2 | Adapt pilot, Blueprint v2 test (kept v1) | `78e14abf-1832-45d4-87ce-2cab52701944` (source `a2c37dac-a58d-43ec-b908-d8b4c68c1544`) | `dataset-78e14abf-1832-45d4-87ce-2cab52701944-1797321654546` | 1.0 / 1.0 |
| adapt | Adapt, prompt rephrase with Blueprint v1 | `039187b5-004c-4ab0-ae95-0f2513f13b54` (source `6210ebfc-3909-44f2-ac3c-6f99dd4be410`) | `dataset-039187b5-004c-4ab0-ae95-0f2513f13b54-1797325248394` | 18.0 / 18.0 |
| expand_pilot | translate pilot | `b8a2b76e-a8f0-4eed-84c3-f957be6a963e` (source `2200b67b-5011-4bca-b238-280380be7b35`) |  | 3.0 / 3.0 |
| expand | translate (Expand) hi, ta, bn, es | `47ed442d-2002-4a6f-be62-1a11beec224c` (source `0917b7f9-37df-4f23-87bc-19316c8da6f5`) |  | 29.0 / 29.0 |
| invent_pilot | Invent pilot, refusals | `e5dc1165-31f8-45e6-852d-31b72d66d951` |  | 6.0 / 6.0 |
| invent | Invent, refusal slice | `f6cf573f-f30d-4941-98fd-2e841893407a` |  | 30.0 / 30.0 |
| t6 | translate, T6 test set | `233e3037-bc2f-4361-8c82-4ee1d2d16200` (source `69034557-98b1-447f-8423-34e8d9f8e3d9`) |  | 2.0 / 2.0 |
| autoscientist_pilot | AutoScientist 2B pilot, cancelled (launched with 6,348 general rows by a row-count bug; no refund) | `351907fa-4e45-47c6-8b4c-7e34c874f9f5` | `ea8e3adc-7313-4c42-be44-147076110cd4` | no estimate API / 64.0 |
| autoscientist_pilot2 | AutoScientist SFT pilot, Qwen3.5-2B, 998 rows | `6277d63d-4dab-43e8-bbd6-500ead58fab6` | `cfab03ef-d23f-4e3f-ba42-0b159cc7bf77` | no estimate API / 3.41 |
| autoscientist | AutoScientist SFT main run, Qwen3.5-4B, 7,446 rows | `b3219cdb-a777-4f3f-b4bf-6dd6b808e1fc` | `c6f2298d-b1b3-41be-9609-4092eb3b459b` | no estimate API / 20.56 |

## Safety notes

- Audit first: the model emits enforcement only when the request asks to kill, block, deny or prevent. Review every policy before applying it.
- `Override` uses the kernel error-injection framework: it needs `CONFIG_BPF_KPROBE_OVERRIDE=y`, works on syscalls and `ALLOW_ERROR_INJECTION` functions, and on `security_` hooks only from kernel 5.7.
- `Sigkill` kills the whole process. Test in audit mode first and scope with pod labels, a namespace or a binary list.
- Tetragon documents time-of-check to time-of-use (TOCTOU) risks for low-level hooks: a policy that matches a path at check time does not guarantee what is used afterwards.
- `Prefix` is a byte prefix: `Prefix "/etc"` also matches `/etcx/file`. The verifier's replay table shows this.
- The lint refuses enforcement on kube-system, PID 1, the kubelet and container runtime, whole system directories without scope, unscoped allowlists and `0.0.0.0/0`.
- A namespace on a cluster-scoped `TracingPolicy` is silently dropped by Kubernetes, so the policy applies in every namespace. The verifier rejects it. Checked against a real API server (Kubernetes v1.37, pinned CRDs, `--dry-run=server --validate=strict`) on 3,914 policies from every arm: the verifier never accepted one the server rejected, and it caught 79 that the server accepts this way, 53 of them enforcing.

## Limitations

- The behavior simulator models the policy language, not the kernel: one selector per hook (first match wins), plain string prefix and suffix matching, CIDR and port matching, pod labels and namespaces, no TOCTOU, rate limits or kernel version effects.
- Seven hooks, kprobes only. No DNS names, HTTP, TLS or UDP.
- English plus four languages. Translated intents (training and T6) come from Adaption translate, gated so every literal survives; they are not native-written.
- The evaluation used a Q4_0 base GGUF on CPU; numbers with bf16 weights on a GPU may differ slightly.
- Synthetic training data. Real cluster validation covers the API server (schema and CEL rules, every output); Tetragon itself was not run, so kernel behavior is simulated.

## License

The base model (Qwen/Qwen3.5-4B) is Apache-2.0. The adapter and TetraScribe's code are Apache-2.0.

Training data: synthetic, CC-BY-4.0. Hook layouts and the CRD schema come from Tetragon (Apache-2.0), pinned at v1.8.0.
