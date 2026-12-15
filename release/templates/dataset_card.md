---
license: cc-by-4.0
language: [en, hi, ta, bn, es]
tags: [tetragon, ebpf, kubernetes, security, synthetic, adaption]
task_categories: [text-generation]
size_categories: [1K<n<10K]
---

# TetraScribe dataset

Intent (or event log) to Tetragon TracingPolicy pairs, every policy verified by construction, plus frozen test sets.

## Files

| file | rows | what |
|---|---|---|
{file_table}

## How it was made

1. A sampler draws policy IRs (4 families, 7 hooks from upstream Tetragon v1.8.0 examples, scope by pod labels, namespace or binaries).
2. A deterministic renderer writes the YAML; parse-back must reproduce the IR exactly (round trip 100 percent).
3. Every row passes the verifier gate: YAML syntax, CRD schema (pinned v1.8.0, unknown fields fail), hook catalog, behavior replay on generated event traces, blast-radius lint.
4. Adaption Adapt rephrased English prompts (Blueprint rules in `release/blueprint_rules.md`), Adaption translate added Hindi, Tamil, Bengali and Spanish prompts, and Adaption Invent produced extra refusal prompts. Adapt also writes new completions; those are discarded. Only prompts from Adaption are kept, and only if every literal value and the verb meaning survive.
5. Merge, dedupe, decontaminate against the test sets, freeze (`data/train_freeze.json` has the sha256).

{data_summary}

## Splits

- `train`: training rows (slices: intent_en, intent_en_adapted, intent_multilingual, events, refusal, refusal_invented, injection_mixed)
- `val`: 300 template intents, sanity checks only
- T1 to T6: frozen before training (`eval_sets/MANIFEST.json`), each item with gold IR, gold YAML, event traces and gold verdicts

## Decontamination

{decontam}

## License

Synthetic data, CC-BY-4.0. Policy structure follows Tetragon examples (Apache-2.0).
