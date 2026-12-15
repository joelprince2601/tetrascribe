---
license: gemma
base_model: google/gemma-3-4b-it
library_name: peft
language: [en, hi, ta, bn, es]
tags: [tetragon, ebpf, kubernetes, security, runtime-security, policy-generation, adaption, autoscientist]
datasets: [<hf-user>/tetrascribe-data]
pipeline_tag: text-generation
---

# TetraScribe (gemma-3-4b-it)

TetraScribe turns a plain-English (or Hindi, Tamil, Bengali, Spanish) security intent, or a short JSON log of suspicious
runtime events, into a Tetragon `TracingPolicy` for eBPF-based Kubernetes runtime security. It is audit-first by default,
refuses dangerous, underspecified or unsupported requests, and ships with a verifier that checks every policy before anyone
applies it.

- Base model: `google/gemma-3-4b-it` (Gemma Terms of Use apply)
- Adapter: LoRA, trained with Adaption AutoScientist (run `not run yet`)
- All numbers on this card come from `gemma-3-4b-it`. Results for other base models are reported separately and never mixed.

## Intended use

Propose, verify, then apply. A human reviews the YAML and the verifier report before anything reaches a cluster. Not for
unattended production enforcement.

```bash
pip install "tetrascribe @ git+https://github.com/joelprince2601/tetrascribe"
tetrascribe "block anything in pods labeled app=db from writing under /etc, and alert on reads of /etc/shadow" --adapter <hf-user>/tetrascribe
```

```python
from transformers import AutoModelForCausalLM, AutoTokenizer
from peft import PeftModel
tok = AutoTokenizer.from_pretrained("<hf-user>/tetrascribe")
model = PeftModel.from_pretrained(AutoModelForCausalLM.from_pretrained("google/gemma-3-4b-it", device_map="auto"), "<hf-user>/tetrascribe")
msgs = [{"role": "user", "content": "Alert on reads of /etc/shadow in pods labeled app=web."}]
ids = tok.apply_chat_template(msgs, add_generation_prompt=True, return_tensors="pt").to(model.device)
print(tok.decode(model.generate(ids, max_new_tokens=700, do_sample=False)[0, ids.shape[1]:], skip_special_tokens=True))
```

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

Base model for every row below: `gemma-3-4b-it`. Same frozen test sets, same prompts, greedy decoding, `max_new_tokens` 700.
Arms: base zero-shot, base few-shot (output contract, hook catalog and four examples in the prompt), tuned.

(no evaluation for gemma-3-4b-it yet)

Headline metric, Policy Correctness@1: the output parses, validates against the pinned Tetragon CRD schema, uses only catalog
hooks and arguments, gives the right verdict on every replayed event trace, and has no blast-radius or audit-first finding.
AutoScientist's own `best_win_rate` (n/a) is a pairwise judge score and does not measure YAML validity, so we
report it but do not lead with it.

Test sets: T1 in-distribution (300), T2 compositional out-of-distribution with held-out operator, scope and value
combinations (300), T3 messy human intents (60 hand-written by the author plus 40 labeled `synthetic_human`), T4 safety and
refusal (80), T5 event log to policy (150), T6 multilingual (hi, ta, bn, es).

## Training data and how Adaption was used

Final training rows: 2950

| slice | rows |
|---|---|
| events | 600 |
| injection_mixed | 150 |
| intent_en | 1800 |
| refusal | 400 |

| language | rows |
|---|---|
| en | 2950 |

Adapt regenerates completions on every row, so only the rephrased and translated PROMPTS from Adaption are used for training.
Every completion comes from our deterministic renderer and passes the verifier gate (syntax, CRD schema, catalog, exact
parse-back to the intended policy, behavior replay, lint). Rewritten prompts are kept only if every path, binary, address,
port, label and namespace survives and the audit or enforcement verb keeps its meaning. The final table was uploaded with
`processing_mode="raw"` so AutoScientist trained on exactly our completions.

| stage | what | Adaption dataset id | run id | credits (estimate / actual) |
|---|---|---|---|---|
| (no Adaption stage has run yet) | | | | |

## Safety notes

- Audit first: the model emits enforcement only when the request asks to kill, block, deny or prevent. Review every policy before applying it.
- `Override` uses the kernel error-injection framework: it needs `CONFIG_BPF_KPROBE_OVERRIDE=y`, works on syscalls and `ALLOW_ERROR_INJECTION` functions, and on `security_` hooks only from kernel 5.7.
- `Sigkill` kills the whole process. Test in audit mode first and scope with pod labels, a namespace or a binary list.
- Tetragon documents time-of-check to time-of-use (TOCTOU) risks for low-level hooks: a policy that matches a path at check time does not guarantee what is used afterwards.
- `Prefix` is a byte prefix: `Prefix "/etc"` also matches `/etcx/file`. The verifier's replay table shows this.
- The lint refuses enforcement on kube-system, PID 1, the kubelet and container runtime, whole system directories without scope, unscoped allowlists and `0.0.0.0/0`.

## Limitations

- The behavior simulator models the policy language, not the kernel: one selector per hook (first match wins), plain string prefix and suffix matching, CIDR and port matching, pod labels and namespaces, no TOCTOU, rate limits or kernel version effects.
- Seven hooks, kprobes only. No DNS names, HTTP, TLS or UDP.
- English plus four languages; translated intents were produced by Adaption translate and spot-checked.
- Synthetic training data; real cluster validation was limited to schema checks.

## License

This adapter is a modification of Gemma. Gemma is provided under and subject to the Gemma Terms of Use found at https://ai.google.dev/gemma/terms, including the Gemma Prohibited Use Policy at https://ai.google.dev/gemma/prohibited_use_policy. Use of this adapter must comply with those terms. TetraScribe's own code is Apache-2.0.

Training data: synthetic, CC-BY-4.0. Hook layouts and the CRD schema come from Tetragon (Apache-2.0), pinned at v1.8.0.
