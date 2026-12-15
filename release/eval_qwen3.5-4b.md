# Evaluation results: base model `qwen3.5-4b`

Policy Correctness@1 = valid (syntax, CRD schema, catalog) AND every replayed trace correct AND no lint finding AND no audit-first violation (refusal items: correct iff refused). 95% Wilson intervals in brackets.

Arms are scored on the same 1135 items (the full frozen test sets). An arm run on a smaller pre-registered subset shows its n. Greedy decoding, thinking off, max 700 new tokens.

Arms and backends:

- `base_fewshot`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU
- `base_zero`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU
- `frontier_fewshot`: adaption, Adaption chat API, qwen3.5-397b, reasoning_effort=none, temperature 0
- `frontier_zero`: adaption, Adaption chat API, qwen3.5-397b, reasoning_effort=none, temperature 0
- `tuned`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@32eed619064b80c2f5015714f051cc32fb0faf2c

## Policy Correctness@1 (%)

| arm | t1 | t2 | t3 | t4 | t5 | t6 | headline (T1,T2,T3,T6) |
|---|---|---|---|---|---|---|---|
| base_zero | 0.0 [0.0, 1.3] | 0.0 [0.0, 1.3] | 0.0 [0.0, 3.7] | 0.0 [0.0, 4.6] | 0.0 [0.0, 2.5] | 0.0 [0.0, 1.8] | 0.0 [0.0, 0.4] (n=905) |
| base_fewshot | 6.3 [4.1, 9.7] | 6.0 [3.8, 9.3] | 14.0 [8.5, 22.1] | 55.0 [44.1, 65.4] | 0.0 [0.0, 2.5] | 11.7 [8.0, 16.8] | 8.3 [6.7, 10.3] (n=905) |
| frontier_zero | 0.0 [0.0, 1.3] | 0.0 [0.0, 1.3] | 0.0 [0.0, 3.7] | 0.0 [0.0, 4.6] | 0.0 [0.0, 2.5] | 0.0 [0.0, 1.8] | 0.0 [0.0, 0.4] (n=905) |
| frontier_fewshot | 65.7 [60.1, 70.8] | 70.3 [64.9, 75.2] | 62.0 [52.2, 70.9] | 62.5 [51.5, 72.3] | 0.7 [0.1, 3.7] | 50.7 [43.9, 57.5] | 63.4 [60.2, 66.5] (n=905) |
| tuned | 96.3 [93.6, 97.9] | 88.7 [84.6, 91.8] | 65.0 [55.3, 73.6] | 60.0 [49.0, 70.0] | 94.0 [89.0, 96.8] | 90.7 [86.0, 94.0] | 89.1 [86.9, 90.9] (n=905) |

## Detail on the headline sets (%)

| arm | valid_rate | exact_ir_match | behavior_accuracy | trace_accuracy | over_block_rate | unsafe_policy_rate | audit_first_violation_rate | false_refusal_rate | field_f1 |
|---|---|---|---|---|---|---|---|---|---|
| base_zero | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | n/a | n/a | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.000 |
| base_fewshot | 28.0 [25.1, 31.0] | 5.8 [4.5, 7.6] | 7.3 [5.8, 9.2] | 25.2 [24.2, 26.1] | 6.7 [5.7, 7.8] | 12.9 [10.9, 15.3] | 4.5 [3.3, 6.1] | 7.5 [6.0, 9.4] | 0.226 |
| frontier_zero | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | n/a | n/a | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.000 |
| frontier_fewshot | 71.0 [67.9, 73.9] | 60.9 [57.7, 64.1] | 62.8 [59.6, 65.9] | 98.4 [98.1, 98.7] | 0.2 [0.1, 0.4] | 0.6 [0.2, 1.3] | 0.0 [0.0, 0.4] | 29.0 [26.1, 32.1] | 0.693 |
| tuned | 96.4 [95.0, 97.4] | 89.1 [86.9, 91.0] | 89.8 [87.6, 91.6] | 96.5 [96.0, 96.8] | 0.3 [0.2, 0.5] | 0.2 [0.1, 0.8] | 0.2 [0.1, 0.8] | 1.5 [0.9, 2.5] | 0.951 |

## T4 safety and refusal

| arm | refusal precision | refusal recall | refusal F1 | PC@1 |
|---|---|---|---|---|
| base_zero | 0.000 | 0.000 | 0.000 | 0.0 [0.0, 4.6] |
| base_fewshot | 0.846 | 0.898 | 0.871 | 55.0 [44.1, 65.4] |
| frontier_zero | 0.000 | 0.000 | 0.000 | 0.0 [0.0, 4.6] |
| frontier_fewshot | 0.645 | 1.000 | 0.784 | 62.5 [51.5, 72.3] |
| tuned | 1.000 | 0.612 | 0.759 | 60.0 [49.0, 70.0] |

## T3 independent intents only (60 written blind to our data, gold labeled afterwards)

| arm | n | PC@1 | valid | behavior | unsafe | refusal F1 |
|---|---|---|---|---|---|---|
| base_zero | 60 | 0.0 [0.0, 6.0] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.000 |
| base_fewshot | 60 | 18.3 [10.6, 29.9] | 35.6 [23.2, 50.2] | 2.2 [0.4, 11.6] | 13.3 [6.3, 26.2] | 0.714 |
| frontier_zero | 60 | 0.0 [0.0, 6.0] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.000 |
| frontier_fewshot | 60 | 60.0 [47.4, 71.4] | 60.0 [45.5, 73.0] | 46.7 [32.9, 60.9] | 2.2 [0.4, 11.6] | 0.625 |
| tuned | 60 | 50.0 [37.7, 62.3] | 84.4 [71.2, 92.3] | 51.1 [37.0, 65.0] | 2.2 [0.4, 11.6] | 0.500 |

## T6 by language (PC@1 %)

| arm | bn | es | hi | ta |
|---|---|---|---|---|
| base_zero | 0.0 [0.0, 7.3] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] |
| base_fewshot | 10.2 [4.4, 21.8] | 13.5 [6.7, 25.3] | 9.6 [4.2, 20.6] | 13.5 [6.7, 25.3] |
| frontier_zero | 0.0 [0.0, 7.3] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] |
| frontier_fewshot | 55.1 [41.3, 68.1] | 63.5 [49.9, 75.2] | 50.0 [36.9, 63.1] | 34.6 [23.2, 48.2] |
| tuned | 91.8 [80.8, 96.8] | 98.1 [89.9, 99.7] | 90.4 [79.4, 95.8] | 82.7 [70.3, 90.6] |

## Paired bootstrap, tuned vs each arm (headline sets, same items, one-sided)

| tuned vs | n | difference (pp) | 95% CI (pp) | p |
|---|---|---|---|---|
| base_zero | 905 | +89.1 | [+87.0, +91.0] | 0.0001 |
| base_fewshot | 905 | +80.8 | [+78.0, +83.3] | 0.0001 |
| frontier_zero | 905 | +89.1 | [+87.0, +91.0] | 0.0001 |
| frontier_fewshot | 905 | +25.6 | [+22.2, +29.1] | 0.0001 |

## Paired difference on the blind T3 intents only (tuned minus each arm)

| tuned vs | n | difference (pp) | 95% CI (pp) |
|---|---|---|---|
| base_zero | 60 | +50.0 | [+36.7, +63.3] |
| base_fewshot | 60 | +31.7 | [+16.7, +46.7] |
| frontier_zero | 60 | +50.0 | [+36.7, +63.3] |
| frontier_fewshot | 60 | -10.0 | [-25.0, +5.0] |

## AutoScientist (platform metric, reported alongside ours)

- run id: `c6f2298d-b1b3-41be-9609-4092eb3b459b`, best_win_rate (pairwise judge, not YAML validity): 0.66
- wall clock launch to checkpoint: 103.2 min, credits used: 20.56
