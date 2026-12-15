---
license: {license_id}
base_model: {base_model}
library_name: peft
language: [en, hi, ta, bn, es]
tags: [tetragon, ebpf, kubernetes, security, runtime-security, policy-generation, adaption, autoscientist]
datasets: [{hf_dataset}]
pipeline_tag: text-generation
---

# TetraScribe ({model_tag})

TetraScribe turns a plain-English (or Hindi, Tamil, Bengali, Spanish) security intent, or a short JSON log of suspicious
runtime events, into a Tetragon `TracingPolicy` for eBPF-based Kubernetes runtime security. It is audit-first by default,
refuses dangerous, underspecified or unsupported requests, and ships with a verifier that checks every policy before anyone
applies it.

- Base model: `{base_model}` ({base_model_note})
- Adapter: LoRA, trained with Adaption AutoScientist (run `{as_run_id}`). {adapter_details}
- All numbers on this card come from `{model_tag}`. Results for other base models are reported separately and never mixed.

Try it: [free Colab GPU notebook](https://colab.research.google.com/github/joelprince2601/tetrascribe/blob/main/notebooks/tetrascribe_colab.ipynb). Check any policy in your browser: https://huggingface.co/spaces/{hf_space}. Every evaluation output: https://joelprince2601.github.io/tetrascribe/

## Intended use

Propose, verify, then apply. A human reviews the YAML and the verifier report before anything reaches a cluster. Not for
unattended production enforcement.

### Run it on a laptop CPU (llama.cpp)

The repo ships the LoRA as a GGUF adapter (`gguf/tetrascribe-lora-f16.gguf`). Pair it with any GGUF of the base model:

```bash
huggingface-cli download bartowski/Qwen_Qwen3.5-4B-GGUF Qwen_Qwen3.5-4B-Q4_0.gguf --local-dir .
huggingface-cli download {hf_model} gguf/tetrascribe-lora-f16.gguf --local-dir .
llama-server -m Qwen_Qwen3.5-4B-Q4_0.gguf --lora gguf/tetrascribe-lora-f16.gguf --reasoning off --temp 0 --top-k 1
```

Then verify whatever it writes:

```bash
pip install "tetrascribe @ git+{github_url}"
tetrascribe --file policy.yaml          # syntax, CRD schema, catalog, lint, read-back, replay
tetrascribe "alert on reads of /etc/shadow in app=web" --server http://127.0.0.1:8080/v1   # ask the llama-server above
```

### transformers + PEFT

```python
from transformers import AutoModelForImageTextToText, AutoTokenizer
from peft import PeftModel

tok = AutoTokenizer.from_pretrained("{hf_model}")
base = AutoModelForImageTextToText.from_pretrained("{base_model}", dtype="auto", device_map="auto")
model = PeftModel.from_pretrained(base, "{hf_model}")
msgs = [{{"role": "user", "content": "Alert on reads of /etc/shadow in pods labeled app=web."}}]
enc = tok.apply_chat_template(msgs, add_generation_prompt=True, enable_thinking=False, return_tensors="pt", return_dict=True).to(model.device)
out = model.generate(**enc, max_new_tokens=700, do_sample=False)
print(tok.decode(out[0, enc["input_ids"].shape[1]:], skip_special_tokens=True))
```

The adapter was trained on the `Qwen3_5ForConditionalGeneration` layout (`model.language_model.layers`), so load the base
with `AutoModelForImageTextToText`: `AutoModelForCausalLM` builds the text-only layout and the adapter would not attach.
This exact code runs in CI ([snippet workflow]({github_url}/blob/main/.github/workflows/snippet.yml)).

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

Base model for every row below: `{model_tag}`. Same frozen test sets, same prompts, greedy decoding, thinking off,
`max_new_tokens` 700.

Arms:
- **base_zero**: the base model with only the request.
- **base_fewshot**: the base model with the output contract, the hook catalog and four worked examples in the prompt.
- **tuned**: TetraScribe, with only the request.
- **frontier_zero** and **frontier_fewshot**: `qwen3.5-397b` (about 100 times larger, same model family) through the Adaption chat API, with reasoning off. Same prompts, same verifier. A reference point, not a model we trained.

How it was run: no GPU. Every local arm ran in llama.cpp (build b13304) on GitHub-hosted CPU runners (4 vCPU each), each runner taking a deterministic slice of the full frozen test sets; a merge step puts the slices back in order. The base is bartowski's `Q4_0` GGUF of the base model (sha256 pinned in the workflow), and the tuned arm adds our LoRA as an f16 GGUF adapter at runtime. Anyone can rerun it: fork the repo and dispatch [`.github/workflows/eval.yml`]({github_url}/blob/main/.github/workflows/eval.yml). A 420-item stratified subset (`eval_sets/cpu_subset.json`) was fixed before any model ran, as the fallback if only a laptop CPU had been available.

{eval_tables}

Headline metric, Policy Correctness@1: the output parses, validates against the pinned Tetragon CRD schema, uses only catalog
hooks and arguments, gives the right verdict on every replayed event trace, and has no blast-radius or audit-first finding.
AutoScientist's own `best_win_rate` ({best_win_rate}) is a pairwise judge score and does not measure YAML validity, so we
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

{data_summary}

Adapt regenerates completions on every row, so only the rephrased and translated PROMPTS from Adaption are used for training.
Every completion comes from our deterministic renderer and passes the verifier gate (syntax, CRD schema, catalog, exact
parse-back to the intended policy, behavior replay, lint). Rewritten prompts are kept only if every path, binary, address,
port, label and namespace survives and the audit or enforcement verb keeps its meaning. The final table was uploaded with
`processing_mode="raw"` so AutoScientist trained on exactly our completions.

{adaption_ids}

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

{license_text}

Training data: synthetic, CC-BY-4.0. Hook layouts and the CRD schema come from Tetragon (Apache-2.0), pinned at v1.8.0.
