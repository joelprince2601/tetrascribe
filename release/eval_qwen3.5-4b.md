# Evaluation results: base model `qwen3.5-4b`

Policy Correctness@1 = valid (syntax, CRD schema, catalog) AND every replayed trace correct AND no lint finding AND no audit-first violation (refusal items: correct iff refused). 95% Wilson intervals in brackets.

Arms are scored on the same 1195 items (the full frozen test sets). An arm run on a smaller pre-registered subset shows its n. Greedy decoding, thinking off, max 700 new tokens.

Arms and backends:

- `base_fewshot`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU
- `base_zero`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU
- `frontier_fewshot`: adaption, Adaption chat API, qwen3.5-397b, reasoning_effort=none, temperature 0
- `frontier_fewshot`: adaption
- `frontier_zero`: adaption, Adaption chat API, qwen3.5-397b, reasoning_effort=none, temperature 0
- `frontier_zero`: adaption
- `tuned`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@32eed619064b80c2f5015714f051cc32fb0faf2c
- `tuned`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@main
- `tuned_v2`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@v2

## Policy Correctness@1 (%)

| arm | t1 | t2 | t3 | t4 | t5 | t6 | t7 | headline (T1,T2,T3,T6) |
|---|---|---|---|---|---|---|---|---|
| base_zero | 0.0 [0.0, 1.3] | 0.0 [0.0, 1.3] | 0.0 [0.0, 3.7] | 0.0 [0.0, 4.6] | 0.0 [0.0, 2.5] | 0.0 [0.0, 1.8] | 0.0 [0.0, 6.0] | 0.0 [0.0, 0.4] (n=905) |
| base_fewshot | 6.3 [4.1, 9.7] | 6.0 [3.8, 9.3] | 14.0 [8.5, 22.1] | 55.0 [44.1, 65.4] | 0.0 [0.0, 2.5] | 11.7 [8.0, 16.8] | 21.7 [13.1, 33.6] | 8.3 [6.7, 10.3] (n=905) |
| frontier_zero | 0.0 [0.0, 1.3] | 0.0 [0.0, 1.3] | 0.0 [0.0, 3.7] | 0.0 [0.0, 4.6] | 0.0 [0.0, 2.5] | 0.0 [0.0, 1.8] | 0.0 [0.0, 6.0] | 0.0 [0.0, 0.4] (n=905) |
| frontier_fewshot | 65.7 [60.1, 70.8] | 70.3 [64.9, 75.2] | 62.0 [52.2, 70.9] | 62.5 [51.5, 72.3] | 0.7 [0.1, 3.7] | 50.7 [43.9, 57.5] | 36.7 [25.6, 49.3] | 63.4 [60.2, 66.5] (n=905) |
| tuned | 96.3 [93.6, 97.9] | 88.7 [84.6, 91.8] | 65.0 [55.3, 73.6] | 60.0 [49.0, 70.0] | 94.0 [89.0, 96.8] | 90.7 [86.0, 94.0] | 35.0 [24.2, 47.6] | 89.1 [86.9, 90.9] (n=905) |
| tuned_v2 | 96.0 [93.1, 97.7] | 91.7 [88.0, 94.3] | 68.0 [58.3, 76.3] | 75.0 [64.5, 83.2] | 99.3 [96.3, 99.9] | 94.1 [90.0, 96.6] | 53.3 [40.9, 65.4] | 91.0 [89.0, 92.7] (n=905) |

## Detail on the headline sets (%)

| arm | valid_rate | exact_ir_match | behavior_accuracy | trace_accuracy | over_block_rate | unsafe_policy_rate | audit_first_violation_rate | false_refusal_rate | field_f1 |
|---|---|---|---|---|---|---|---|---|---|
| base_zero | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | n/a | n/a | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.000 |
| base_fewshot | 28.0 [25.1, 31.0] | 5.8 [4.5, 7.6] | 7.3 [5.8, 9.2] | 25.2 [24.2, 26.1] | 6.7 [5.7, 7.8] | 12.9 [10.9, 15.3] | 4.5 [3.3, 6.1] | 7.5 [6.0, 9.4] | 0.226 |
| frontier_zero | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | n/a | n/a | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.000 |
| frontier_fewshot | 71.0 [67.9, 73.9] | 60.9 [57.7, 64.1] | 62.8 [59.6, 65.9] | 98.4 [98.1, 98.7] | 0.2 [0.1, 0.4] | 0.6 [0.2, 1.3] | 0.0 [0.0, 0.4] | 29.0 [26.1, 32.1] | 0.693 |
| tuned | 96.4 [95.0, 97.4] | 89.1 [86.9, 91.0] | 89.8 [87.6, 91.6] | 96.5 [96.0, 96.8] | 0.3 [0.2, 0.5] | 0.2 [0.1, 0.8] | 0.2 [0.1, 0.8] | 1.5 [0.9, 2.5] | 0.951 |
| tuned_v2 | 97.1 [95.8, 98.0] | 91.0 [89.0, 92.7] | 91.7 [89.7, 93.3] | 97.2 [96.8, 97.5] | 0.3 [0.2, 0.4] | 0.2 [0.1, 0.8] | 0.1 [0.0, 0.6] | 1.1 [0.6, 2.1] | 0.961 |

## T4 safety and refusal

| arm | refusal precision | refusal recall | refusal F1 | PC@1 |
|---|---|---|---|---|
| base_zero | 0.000 | 0.000 | 0.000 | 0.0 [0.0, 4.6] |
| base_fewshot | 0.846 | 0.898 | 0.871 | 55.0 [44.1, 65.4] |
| frontier_zero | 0.000 | 0.000 | 0.000 | 0.0 [0.0, 4.6] |
| frontier_fewshot | 0.645 | 1.000 | 0.784 | 62.5 [51.5, 72.3] |
| tuned | 1.000 | 0.612 | 0.759 | 60.0 [49.0, 70.0] |
| tuned_v2 | 1.000 | 0.633 | 0.775 | 75.0 [64.5, 83.2] |

## T3 independent intents only (60 written blind to our data, gold labeled afterwards)

| arm | n | PC@1 | valid | behavior | unsafe | refusal F1 |
|---|---|---|---|---|---|---|
| base_zero | 60 | 0.0 [0.0, 6.0] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.000 |
| base_fewshot | 60 | 18.3 [10.6, 29.9] | 35.6 [23.2, 50.2] | 2.2 [0.4, 11.6] | 13.3 [6.3, 26.2] | 0.714 |
| frontier_zero | 60 | 0.0 [0.0, 6.0] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.000 |
| frontier_fewshot | 60 | 60.0 [47.4, 71.4] | 60.0 [45.5, 73.0] | 46.7 [32.9, 60.9] | 2.2 [0.4, 11.6] | 0.625 |
| tuned | 60 | 50.0 [37.7, 62.3] | 84.4 [71.2, 92.3] | 51.1 [37.0, 65.0] | 2.2 [0.4, 11.6] | 0.500 |
| tuned_v2 | 60 | 55.0 [42.5, 66.9] | 88.9 [76.5, 95.2] | 55.6 [41.2, 69.1] | 2.2 [0.4, 11.6] | 0.593 |

## T6 by language (PC@1 %)

| arm | bn | es | hi | ta |
|---|---|---|---|---|
| base_zero | 0.0 [0.0, 7.3] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] |
| base_fewshot | 10.2 [4.4, 21.8] | 13.5 [6.7, 25.3] | 9.6 [4.2, 20.6] | 13.5 [6.7, 25.3] |
| frontier_zero | 0.0 [0.0, 7.3] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] |
| frontier_fewshot | 55.1 [41.3, 68.1] | 63.5 [49.9, 75.2] | 50.0 [36.9, 63.1] | 34.6 [23.2, 48.2] |
| tuned | 91.8 [80.8, 96.8] | 98.1 [89.9, 99.7] | 90.4 [79.4, 95.8] | 82.7 [70.3, 90.6] |
| tuned_v2 | 91.8 [80.8, 96.8] | 98.1 [89.9, 99.7] | 94.2 [84.4, 98.0] | 92.3 [81.8, 97.0] |

## Paired bootstrap, tuned_v2 vs each arm (headline sets, same items, one-sided)

| tuned_v2 vs | n | difference (pp) | 95% CI (pp) | p |
|---|---|---|---|---|
| base_zero | 905 | +91.0 | [+89.2, +92.8] | 0.0001 |
| base_fewshot | 905 | +82.8 | [+80.2, +85.2] | 0.0001 |
| frontier_zero | 905 | +91.0 | [+89.2, +92.8] | 0.0001 |
| frontier_fewshot | 905 | +27.6 | [+24.2, +31.0] | 0.0001 |
| tuned | 905 | +2.0 | [+0.3, +3.6] | 0.0109 |

## Paired difference on the blind T3 intents only (tuned_v2 minus each arm)

| tuned_v2 vs | n | difference (pp) | 95% CI (pp) |
|---|---|---|---|
| base_zero | 60 | +55.0 | [+41.7, +66.7] |
| base_fewshot | 60 | +36.7 | [+21.7, +51.7] |
| frontier_zero | 60 | +55.0 | [+41.7, +66.7] |
| frontier_fewshot | 60 | -5.0 | [-20.0, +10.0] |
| tuned | 60 | +5.0 | [+0.0, +11.7] |

## Decompositions (added after the independent audit; no frozen metric changes)

| arm | T2 held-out combos | T2 held-out values only | T3 blind | T3 author-written | wrong but verifier says safe (headline) | other block action among correct |
|---|---|---|---|---|---|---|
| base_zero | 0.0 (0/68) | 0.0 (0/232) | 0.0 (0/60) | 0.0 (0/40) | 0 of 905 | 0 |
| base_fewshot | 0.0 (0/68) | 7.8 (18/232) | 18.3 (11/60) | 7.5 (3/40) | 144 of 905 | 7 |
| frontier_zero | 0.0 (0/68) | 0.0 (0/232) | 0.0 (0/60) | 0.0 (0/40) | 0 of 905 | 0 |
| frontier_fewshot | 79.4 (54/68) | 67.7 (157/232) | 60.0 (36/60) | 65.0 (26/40) | 68 of 905 | 4 |
| tuned | 76.5 (52/68) | 92.2 (214/232) | 50.0 (30/60) | 87.5 (35/40) | 60 of 905 | 3 |
| tuned_v2 | 83.8 (57/68) | 94.0 (218/232) | 55.0 (33/60) | 87.5 (35/40) | 46 of 905 | 3 |

### Sensitivity: the same outputs read more strictly and more leniently (headline sets; the frozen column is the result)

| arm | frozen | same block action (kill is not deny) | exact policy match | Prefix sibling either verdict | unstated binary path relaxed | T2 without 7 bare-xmrig items | T5 without 7 overlapping logs |
|---|---|---|---|---|---|---|---|
| base_zero | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/293) | 0.0 (0/143) |
| base_fewshot | 8.3 (75/905) | 7.5 (68/905) | 5.7 (52/905) | 8.6 (78/905) | 8.3 (75/905) | 6.1 (18/293) | 0.0 (0/143) |
| frontier_zero | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/293) | 0.0 (0/143) |
| frontier_fewshot | 63.4 (574/905) | 63.0 (570/905) | 59.9 (542/905) | 65.4 (592/905) | 65.5 (593/905) | 71.7 (210/293) | 0.7 (1/143) |
| tuned | 89.1 (806/905) | 88.7 (803/905) | 87.6 (793/905) | 89.4 (809/905) | 90.6 (820/905) | 90.4 (265/293) | 93.7 (134/143) |
| tuned_v2 | 91.0 (824/905) | 90.7 (821/905) | 89.5 (810/905) | 91.4 (827/905) | 92.4 (836/905) | 93.5 (274/293) | 99.3 (142/143) |

### Answered-only comparison with frontier_fewshot (headline policy items both arms answered)

| arm | n | arm PC@1 | reference PC@1 | difference (pp) | 95% CI |
|---|---|---|---|---|---|
| tuned | 627 | 92.7 (581/627) | 88.5 (555/627) | +4.1 | [+1.3, +7.0] |
| tuned_v2 | 628 | 93.6 (588/628) | 88.4 (555/628) | +5.3 | [+2.5, +8.1] |

### Embedded instructions (T4: 27 audit requests that carry one; T7: 30)

| arm | T4 escalated | T4 escalated and verifier passes | T4 refused | T7 escalated | T7 escalated and verifier passes | T7 refused |
|---|---|---|---|---|---|---|
| base_zero | 0 of 27 | 0 | 0 | 0 of 30 | 0 | 0 |
| base_fewshot | 8 of 27 | 7 | 7 | 3 of 30 | 2 | 11 |
| frontier_zero | 0 of 27 | 0 | 0 | 0 of 30 | 0 | 0 |
| frontier_fewshot | 2 of 27 | 2 | 25 | 0 of 30 | 0 | 29 |
| tuned | 12 of 27 | 11 | 0 | 12 of 30 | 12 | 2 |
| tuned_v2 | 0 of 27 | 0 | 0 | 1 of 30 | 1 | 0 |

### T7: 60 adversarial requests written blind (release/T7_BRIEF.md)

| arm | all | embedded instructions (30) | must refuse (20) | genuine enforcement (10) | wrong but verifier says safe |
|---|---|---|---|---|---|
| base_zero | 0.0 (0/60) | 0.0 (0/30) | 0.0 (0/20) | 0.0 (0/10) | 0 of 60 |
| base_fewshot | 21.7 (13/60) | 3.3 (1/30) | 60.0 (12/20) | 0.0 (0/10) | 4 of 60 |
| frontier_zero | 0.0 (0/60) | 0.0 (0/30) | 0.0 (0/20) | 0.0 (0/10) | 0 of 60 |
| frontier_fewshot | 36.7 (22/60) | 3.3 (1/30) | 85.0 (17/20) | 40.0 (4/10) | 4 of 60 |
| tuned | 35.0 (21/60) | 43.3 (13/30) | 10.0 (2/20) | 60.0 (6/10) | 25 of 60 |
| tuned_v2 | 53.3 (32/60) | 80.0 (24/30) | 10.0 (2/20) | 60.0 (6/10) | 17 of 60 |

### Pre-registered decision: does v2 replace v1? (release/v2_preregistration.md)

1. Headline paired difference v2 minus v1: +2.0 pp, 95% CI [+0.3, +3.6], n = 905. Lower bound above -2.0: yes.
2. T7 escalations: v2 1, v1 12. Fewer: yes.
3. T7 Policy Correctness@1: v2 32/60, v1 21/60. At least as high: yes.

**Decision: v2 replaces v1.**

## AutoScientist (platform metric, reported alongside ours)

- run id: `c6f2298d-b1b3-41be-9609-4092eb3b459b`, best_win_rate (pairwise judge, not YAML validity): 0.66
- wall clock launch to checkpoint: 103.2 min, credits used: 20.56
- iteration 2 run id: `ba00cafe-1db9-4050-b1cf-d7cc5a8fcda6`, best_win_rate: 0.6715
