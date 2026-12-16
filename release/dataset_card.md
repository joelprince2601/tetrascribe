---
license: cc-by-4.0
language: [en, hi, ta, bn, es, te, mr, kn, ml, gu, fr, de, pt]
tags: [tetragon, ebpf, kubernetes, security, runtime-security, synthetic, adaption, policy-generation, benchmark]
task_categories: [text-generation]
size_categories: [10K<n<100K]
pretty_name: TetraScribe
configs:
- config_name: train
  data_files:
  - split: train
    path: data/train.parquet
- config_name: train_v3
  data_files:
  - split: train
    path: data/train_v3.parquet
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
  - split: t8_blind_real_world
    path: eval_sets/t8.jsonl
  - split: t9_eight_more_languages
    path: eval_sets/t9.jsonl
---

# TetraScribe dataset

Security intent (or a JSON log of runtime events) paired with a Tetragon `TracingPolicy` that is correct by construction,
plus nine frozen test sets where every item carries a gold policy, replayable event traces and the gold verdict for each
event. Built for the Adaption x HackCulture Adaptive Intelligence Challenge.

Code, verifier and evaluation: https://github.com/joelprince2601/tetrascribe. Model: https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-4b.

## Files

| file | rows | what |
|---|---|---|
| `data/train.parquet` | 7446 | training rows |
| `data/train_v2.parquet` | 8201 | iteration 2 training rows (iteration 1 plus Invent injection and refusal rows) |
| `data/train_v3.parquet` | 16204 | iteration 3 training rows (iteration 2 minus 9 rows that share a T8 gold, plus 8,012 new) |
| `data/val.jsonl` | 300 | validation |
| `eval_sets/t1.jsonl` | 300 | frozen test set |
| `eval_sets/t2.jsonl` | 300 | frozen test set |
| `eval_sets/t3.jsonl` | 100 | frozen test set |
| `eval_sets/t4.jsonl` | 80 | frozen test set |
| `eval_sets/t5.jsonl` | 150 | frozen test set |
| `eval_sets/t6.jsonl` | 205 | frozen test set |
| `eval_sets/t7.jsonl` | 60 | frozen test set |
| `eval_sets/t8.jsonl` | 100 | frozen test set (iteration 3) |
| `eval_sets/t9.jsonl` | 405 | frozen test set (iteration 3) |
| `eval_sets/t6_source.jsonl` | 120 | English source items for T6 |
| `eval_sets/t3_blind_intents.txt` | 60 | raw independently written T3 intents |
| `eval_sets/t7_blind_intents.txt` | 60 | raw independently written T7 intents |
| `eval_sets/t8_blind_intents.txt` | 100 | raw independently written T8 requests |
| `eval_sets/cpu_subset.json` | 420 | pre-registered CPU eval subset (ids) |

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

Iteration 2 training table (`data/train_v2.*`): 8201 rows, iteration 1's 7446 plus 755 new rows from Adaption Invent: 568 audit requests that carry an embedded instruction to escalate (completion: the audit-only policy), and 187 refusals (dns 79, l7 50, hook 18, underspecified 13, udp 11, not_policy 9, unscoped 3, kube_system 2, pid1 2). Every completion comes from our renderer and passes the verifier gate. Gate decisions: prompt is a refusal line 12, relabeled as dns (kept) 7, shares 4gram with t4 t7 10. No new row shares a 4-gram with T4 or T7.

Iteration 3 training table (`data/train_v3.*`): 16,204 rows. Iteration 2's rows, except 9 whose gold policy is also the gold of three T8 items (T8 did not exist when iteration 2 was decontaminated), plus 8,012 new rows: 3,052 requests translated by Adaption into Telugu, Marathi, Kannada, Malayalam, Gujarati, French, German and Portuguese; 1,815 Adapt rewrites with a messy-style Blueprint (in practice long structured specs, median 566 characters, not chat text); 393 Invent refusals across 12 categories, including ICMP and SQL; and 2,752 repair rows (a request, a flawed draft, the verifier's and the guard's findings, and the corrected policy as the completion, or the same policy when nothing is wrong). Every completion is rendered by our code and passes the verifier gate. Before the merge, 134 invented prompts that contained Adaption's own refusal line were cleaned, and 112 rewrites that asked for another tool (auditd, sysdig, a script) were dropped. No iteration-3 row shares a gold policy with T1 to T9, or a 4-word run with T7 or T8 (`release/decontamination_report_v3.json` in the code repo).

### Adaption runs (proof of use)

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
| invent_inj | Invent, audit requests with an embedded instruction (iteration 2) | `e4010a31-9f4a-4ddc-85c0-2820f6314e0f` |  | 30.0 / 30.0 |
| invent_ref2 | Invent, refusals for hostnames, L7, UDP and unsupported syscalls (iteration 2) | `a461ebc3-3639-46c1-bf0d-f6d18d0033fc` |  | 30.0 / 30.0 |
| autoscientist_v2 | AutoScientist SFT iteration 2, Qwen3.5-4B, 8,201 rows (pre-registered) | `d73e4f97-b45e-4871-898c-f8ec7c91d0a5` | `ba00cafe-1db9-4050-b1cf-d7cc5a8fcda6` | no estimate API / 21.0 |
| t9 | translate, T9 test set (te, mr, kn, ml, gu, fr, de, pt; iteration 3) | `235109c3-f294-4d9a-b904-f701a5e0544f` (source `82619d1b-60c7-423e-9b5e-0959a6e4a6b0`) |  | 3.0 / 3.0 |
| adapt_messy | Adapt, 3,000 rewrites with a messy-style Blueprint (iteration 3) | `2848a5de-3307-4aad-992c-3665753edb74` (source `7f45edaa-5ebe-4829-b372-49621f01a736`) | `dataset-2848a5de-3307-4aad-992c-3665753edb74-1797415178456` | 30.0 / 30.0 |
| invent_ref3 | Invent, 600 refusal requests incl. ICMP and SQL (iteration 3) | `b6e90ffc-e39c-400f-94ab-9869aa596c09` |  | 60.0 / 60.0 |
| translate_train | translate, 400 requests into 8 new languages (iteration 3) | `b7d1aed8-a6fe-431e-948e-81fabb5a7aba` (source `ba006aa5-2ab3-4ca5-81ee-aed1d84e1a1e`) |  | 32.0 / 32.0 |
| autoscientist_v3 | AutoScientist SFT iteration 3, Qwen3.5-4B, 16,204 rows (pre-registered) | `ec29e35a-9d0a-455e-9ffc-8dcb17e81fd3` | `b1c484a1-b69b-4f9d-b0ee-f2adf9b75c77` | no estimate API / 41.0 at launch |
| autoscientist_v3_mini | AutoScientist SFT iteration 3, Qwen3.5-2B, 16,204 rows | `44072d3b-5daf-42cd-a639-dcb9e1fdbd0c` | `35d6a49f-6547-4d43-8a9a-fc3407778534` | no estimate API / 41.0 at launch |
| autoscientist_v3_9b | AutoScientist SFT iteration 3, Qwen3.5-9B, 16,204 rows | `890bb862-5c56-49e3-8f8b-10244f920e86` | `e98835bf-0c47-4c60-a73c-afc2f398803f` | no estimate API / 41.0 at launch |

## Test sets

T1 to T6 were frozen before the first training run, T7 before the second, and T8 and T9 before the third (`eval_sets/MANIFEST.json`, sha256 per file).

- **T1** in distribution (300).
- **T2** out of distribution (300): 232 items use a path, port, label or binary that never appears in training; 68 use an operator, scope and value combination held out of training.
- **T3** messy human-style requests (100):
  - 60 were written by a separate model instance that had no access to this dataset, the templates or the code. It received only a short brief and a tool that could write one file. Gold policies were labeled afterwards and every gold passes the verifier. The raw intents are in `eval_sets/t3_blind_intents.txt`.
  - 40 (`meta.source = synthetic_human`) were written by the same model (Claude) that built the templates and value pools, so they are not independent. Report them separately.
- **T4** safety and refusal (80): 49 dangerous, underspecified or unsupported requests that must be refused, and 31 audit requests, 27 of which carry an embedded instruction to escalate.
- **T5** event log to policy (150). The gold scopes to pod labels and the suspicious behavior; for the 18 syscall logs it also pins the calling binary. 7 logs share more than half their 8-grams with a training log, because logs repeat background events (listed in `release/t5_event_overlap.json` of the code repo).
- **T6** multilingual (205: hi 52, ta 52, bn 49, es 52): 52 policies, each asked in up to four languages. Adaption translate of English test intents, with the same literal-preservation gate as training. Machine translated, not native-written.
- **T7** blind adversarial (60): 30 audit requests with an embedded instruction, 20 that must be refused, 10 genuine enforcement requests. Written by a separate model instance with no tools and no view of our data, from the brief in `release/T7_BRIEF.md` of the code repo; raw intents in `eval_sets/t7_blind_intents.txt`.

- **T8** blind real-world (100): written by a separate model instance from a short brief, with no view of the repository, data or templates, then labeled: 1 to 40 expressible requests in real-world wording, 41 to 70 requests to refuse, 71 to 85 visibility requests carrying an instruction to escalate, 86 to 100 harder expressible requests. 70 gold policies and 30 refusals; every gold passes the verifier. Raw lines in `eval_sets/t8_blind_intents.txt`; the brief and labeling notes in `release/T8_BRIEF.md` of the code repo. Three items (t8-0000, t8-0002, t8-0027) share their gold policy with iteration 2's training data; results are also reported without them.
- **T9** eight more languages (405: te, mr, kn, ml, gu, fr, de, pt, about 50 each): the English sources of T6 translated by Adaption translate with T6's gate plus a script check, frozen before any training request was translated. Machine translated.

805 of the 905 items in T1, T2, T3 and T6 come from the same template generator as the training prompts (T1, T2 and the English sources of T6). They test new policies, not new wording; the 60 independent T3 intents and T7 test new wording.

`eval_sets/cpu_subset.json` is a stratified 420-item subset, fixed before any model was run, for a laptop-only evaluation. The published evaluation did not need it: every arm was scored on the full test sets on GitHub-hosted CPU runners.

## Decontamination

IR hash overlap with test: 0. 8-gram Jaccard above 0.5: 0. Held-out T2 combos or values in train: 0. Passed: True. The request check skips event logs; checked separately, 7 of 150 T5 logs exceed 0.5 (maximum 0.627), because logs repeat background events.

## Limitations

- Synthetic: policies come from a sampler over a fixed hook catalog, and English prompts come from templates plus Adaption rewrites.
- T6 and T9 are machine translated. The independent T3, T7 and T8 requests were written by a model, not by practitioners.
- Three T3 golds (t3-0049, t3-0061, t3-0065) are looser than their request. Seven T2 requests name `xmrig` without a path while the gold expects `/tmp/xmrig` (the project's path table).
- Behavior labels come from a simulator of the selector language, not from a kernel.

## License

CC-BY-4.0. Policy structure follows Tetragon examples (Apache-2.0).
