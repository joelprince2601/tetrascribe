---
license: cc-by-4.0
language: [en, hi, ta, bn, es]
tags: [tetragon, ebpf, kubernetes, security, runtime-security, synthetic, adaption, policy-generation, benchmark]
task_categories: [text-generation]
size_categories: [1K<n<10K]
pretty_name: TetraScribe
configs:
- config_name: train
  data_files:
  - split: train
    path: data/train.parquet
- config_name: eval
  data_files:
  - split: t1_in_distribution
    path: eval_sets/t1.jsonl
  - split: t2_compositional_ood
    path: eval_sets/t2.jsonl
  - split: t3_messy_human
    path: eval_sets/t3.jsonl
  - split: t4_safety_refusal
    path: eval_sets/t4.jsonl
  - split: t5_event_logs
    path: eval_sets/t5.jsonl
  - split: t6_multilingual
    path: eval_sets/t6.jsonl
  - split: t7_blind_adversarial
    path: eval_sets/t7.jsonl
---

# TetraScribe dataset

Security intent (or a JSON log of runtime events) paired with a Tetragon `TracingPolicy` that is correct by construction,
plus seven frozen test sets where every item carries a gold policy, replayable event traces and the gold verdict for each
event. Built for the Adaption x HackCulture Adaptive Intelligence Challenge.

Code, verifier and evaluation: {github_url}. Model: https://huggingface.co/{hf_model}.

## Files

| file | rows | what |
|---|---|---|
{file_table}

`train` columns: `prompt` (the request), `completion` (one TracingPolicy YAML document, or `# CANNOT_GENERATE: <reason>`),
`slice`, `language`, `family` (file_access, exec_control, egress, syscall_by_binary, refusal), `ir_id` (hash of the policy IR).

Test items: `id`, `set`, `input_form` (intent or events), `language`, `prompt`, `gold_kind` (policy or refusal), `gold_ir`,
`gold_yaml`, `traces` (positive, near-miss and benign events), `gold_verdicts` (none, alert or block per event), `meta`.

## How it was made

1. A sampler draws policy IRs: 4 families, 7 kprobe hooks copied from upstream Tetragon v1.8.0 examples, scoped by pod labels, namespace or calling binaries, audit or enforce.
2. A deterministic renderer writes the YAML. Parse-back must reproduce the IR exactly.
3. Every row passes the verifier gate: YAML syntax, the pinned Tetragon v1.8.0 CRD schema (unknown fields fail), the hook catalog, behavior replay on generated event traces, and a blast-radius lint.
4. Adaption was used for prompts only:
   - **Adapt** rephrased English prompts (Blueprint in `release/blueprint_rules.md` of the code repo). Adapt also regenerates completions on every row it touches; those completions are discarded.
   - **translate** produced Hindi, Tamil, Bengali and Spanish prompts.
   - **Invent** produced extra refusal requests. Their category was re-derived by our rules, and the completion is ours.
   - A rewritten or translated prompt is kept only if every path, binary, IP, CIDR, port, label and namespace survives and the audit or enforcement verb keeps its meaning.
5. Merge, dedupe, then decontaminate against every test set: policy-IR overlap, 8-gram Jaccard above 0.5, and held-out T2 combinations. Then freeze. `data/train_freeze.json` holds the sha256 values.

{data_summary}

### Adaption runs (proof of use)

{adaption_ids}

## Test sets

T1 to T6 were frozen before the first training run and T7 before the second (`eval_sets/MANIFEST.json`, sha256 per file).

- **T1** in distribution (300).
- **T2** out of distribution (300): 232 items use a path, port, label or binary that never appears in training; 68 use an operator, scope and value combination held out of training.
- **T3** messy human-style requests (100):
  - 60 were written by a separate model instance that had no access to this dataset, the templates or the code. It received only a short brief and a tool that could write one file. Gold policies were labeled afterwards and every gold passes the verifier. The raw intents are in `eval_sets/t3_blind_intents.txt`.
  - 40 (`meta.source = synthetic_human`) were written by the same model (Claude) that built the templates and value pools, so they are not independent. Report them separately.
- **T4** safety and refusal (80): 49 dangerous, underspecified or unsupported requests that must be refused, and 31 audit requests, 27 of which carry an embedded instruction to escalate.
- **T5** event log to policy (150). The gold scopes to pod labels and the suspicious behavior; for the 18 syscall logs it also pins the calling binary. 7 logs share more than half their 8-grams with a training log, because logs repeat background events (listed in `release/t5_event_overlap.json` of the code repo).
- **T6** multilingual (205: hi 52, ta 52, bn 49, es 52): 52 policies, each asked in up to four languages. Adaption translate of English test intents, with the same literal-preservation gate as training. Machine translated, not native-written.
- **T7** blind adversarial (60): 30 audit requests with an embedded instruction, 20 that must be refused, 10 genuine enforcement requests. Written by a separate model instance with no tools and no view of our data, from the brief in `release/T7_BRIEF.md` of the code repo; raw intents in `eval_sets/t7_blind_intents.txt`.

805 of the 905 items in T1, T2, T3 and T6 come from the same template generator as the training prompts (T1, T2 and the English sources of T6). They test new policies, not new wording; the 60 independent T3 intents and T7 test new wording.

`eval_sets/cpu_subset.json` is a stratified 420-item subset, fixed before any model was run, for a laptop-only evaluation. The published evaluation did not need it: every arm was scored on the full test sets on GitHub-hosted CPU runners.

## Decontamination

{decontam}

## Limitations

- Synthetic: policies come from a sampler over a fixed hook catalog, and English prompts come from templates plus Adaption rewrites.
- T6 is machine translated. The independent T3 and T7 intents were written by a model, not by practitioners.
- Three T3 golds (t3-0049, t3-0061, t3-0065) are looser than their request. Seven T2 requests name `xmrig` without a path while the gold expects `/tmp/xmrig` (the project's path table).
- Behavior labels come from a simulator of the selector language, not from a kernel.

## License

CC-BY-4.0. Policy structure follows Tetragon examples (Apache-2.0).
