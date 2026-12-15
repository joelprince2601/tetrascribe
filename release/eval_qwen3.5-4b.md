# Evaluation results: base model `qwen3.5-4b`

Policy Correctness@1 = valid (syntax, CRD schema, catalog) AND every replayed trace correct AND no lint finding AND no audit-first violation (refusal items: correct iff refused). 95% Wilson intervals in brackets.

Arms are scored on the same 420 items (the pre-registered subset in `eval_sets/cpu_subset.json`). An arm run on a smaller pre-registered subset shows its n. Greedy decoding, thinking off, max 700 new tokens.

Arms and backends:

- `frontier_fewshot`: adaption, Adaption chat API, qwen3.5-397b, reasoning_effort=none, temperature 0
- `frontier_zero`: adaption, Adaption chat API, qwen3.5-397b, reasoning_effort=none, temperature 0

## Policy Correctness@1 (%)

| arm | t1 | t2 | t3 | t4 | t5 | t6 | headline (T1,T2,T3,T6) |
|---|---|---|---|---|---|---|---|
| frontier_zero | 0.0 [0.0, 5.2] | 0.0 [0.0, 6.0] | 0.0 [0.0, 3.7] | 0.0 [0.0, 4.6] | 0.0 [0.0, 7.1] | 0.0 [0.0, 6.0] | 0.0 [0.0, 1.3] (n=290) |
| frontier_fewshot | 64.3 [52.6, 74.5] | 61.7 [49.0, 72.9] | 62.0 [52.2, 70.9] | 62.5 [51.5, 72.3] | 0.0 [0.0, 7.1] | 50.0 [37.7, 62.3] | 60.0 [54.3, 65.5] (n=290) |

## Detail on the headline sets (%)

| arm | valid_rate | exact_ir_match | behavior_accuracy | trace_accuracy | over_block_rate | unsafe_policy_rate | audit_first_violation_rate | false_refusal_rate | field_f1 |
|---|---|---|---|---|---|---|---|---|---|
| frontier_zero | 0.0 [0.0, 1.4] | 0.0 [0.0, 1.4] | 0.0 [0.0, 1.4] | n/a | n/a | 0.0 [0.0, 1.4] | 0.0 [0.0, 1.4] | 0.0 [0.0, 1.4] | 0.000 |
| frontier_fewshot | 67.3 [61.5, 72.5] | 54.5 [48.6, 60.3] | 57.8 [51.9, 63.5] | 98.2 [97.5, 98.7] | 0.3 [0.1, 0.7] | 0.7 [0.2, 2.6] | 0.0 [0.0, 1.4] | 32.7 [27.5, 38.5] | 0.651 |

## T4 safety and refusal

| arm | refusal precision | refusal recall | refusal F1 | PC@1 |
|---|---|---|---|---|
| frontier_zero | 0.000 | 0.000 | 0.000 | 0.0 [0.0, 4.6] |
| frontier_fewshot | 0.645 | 1.000 | 0.784 | 62.5 [51.5, 72.3] |

## T3 independent intents only (60 written blind to our data, gold labeled afterwards)

| arm | n | PC@1 | valid | behavior | unsafe | refusal F1 |
|---|---|---|---|---|---|---|
| frontier_zero | 60 | 0.0 [0.0, 6.0] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.000 |
| frontier_fewshot | 60 | 60.0 [47.4, 71.4] | 60.0 [45.5, 73.0] | 46.7 [32.9, 60.9] | 2.2 [0.4, 11.6] | 0.625 |

## T6 by language (PC@1 %)

| arm | bn | es | hi | ta |
|---|---|---|---|---|
| frontier_zero | 0.0 [0.0, 20.4] | 0.0 [0.0, 20.4] | 0.0 [0.0, 20.4] | 0.0 [0.0, 20.4] |
| frontier_fewshot | 40.0 [19.8, 64.3] | 66.7 [41.7, 84.8] | 53.3 [30.1, 75.2] | 40.0 [19.8, 64.3] |

## AutoScientist (platform metric, reported alongside ours)

- run id: `c6f2298d-b1b3-41be-9609-4092eb3b459b`, best_win_rate (pairwise judge, not YAML validity): None
- wall clock launch to checkpoint: None min, credits used: None
