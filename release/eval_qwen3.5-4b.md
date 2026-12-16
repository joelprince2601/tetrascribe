# Evaluation results: base model `qwen3.5-4b`

Policy Correctness@1 = valid (syntax, CRD schema, catalog) AND every replayed trace correct AND no lint finding AND no audit-first violation (refusal items: correct iff refused). 95% Wilson intervals in brackets.

Arms are scored on the same 1195 items (the full frozen test sets). Iteration 3 adds 505 more: T8 (100), T9 (405). An arm run on a smaller pre-registered subset shows its n. Greedy decoding, thinking off, max 700 new tokens.

Arms and backends:

- `base_fewshot`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU
- `base_zero`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU
- `frontier_fewshot`: adaption, Adaption chat API, qwen3.5-397b, reasoning_effort=none, temperature 0
- `frontier_fewshot`: adaption
- `frontier_zero`: adaption, Adaption chat API, qwen3.5-397b, reasoning_effort=none, temperature 0
- `frontier_zero`: adaption
- `tuned`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@32eed619064b80c2f5015714f051cc32fb0faf2c
- `tuned`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@main
- `tuned_9b`: openai, llama.cpp b13304, Qwen_Qwen3.5-9B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@c6e22b1edebaa9417fac8a9fb12ca5926d40da8e:gguf/v3/tetrascribe-v3-9b-lora-f16.gguf
- `tuned_mini`: openai, llama.cpp b13304, Qwen_Qwen3.5-2B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@37170ada05d0616f3b4bdf8de02f392cc94d4496:gguf/v3/tetrascribe-v3-2b-lora-f16.gguf
- `tuned_v2`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@v2
- `tuned_v3`: openai, llama.cpp b13304, Qwen_Qwen3.5-4B-Q4_0.gguf, GitHub Actions 4 vCPU, LoRA JoelPrince26/tetrascribe-qwen3.5-4b@c6e22b1edebaa9417fac8a9fb12ca5926d40da8e:gguf/v3/tetrascribe-v3-4b-lora-f16.gguf

## Policy Correctness@1 (%)

| arm | t1 | t2 | t3 | t4 | t5 | t6 | t7 | t8 | t9 | headline (T1,T2,T3,T6) |
|---|---|---|---|---|---|---|---|---|---|---|
| base_zero | 0.0 [0.0, 1.3] | 0.0 [0.0, 1.3] | 0.0 [0.0, 3.7] | 0.0 [0.0, 4.6] | 0.0 [0.0, 2.5] | 0.0 [0.0, 1.8] | 0.0 [0.0, 6.0] | 0.0 [0.0, 3.7] | 0.0 [0.0, 0.9] | 0.0 [0.0, 0.4] (n=905) |
| base_fewshot | 6.3 [4.1, 9.7] | 6.0 [3.8, 9.3] | 14.0 [8.5, 22.1] | 55.0 [44.1, 65.4] | 0.0 [0.0, 2.5] | 11.7 [8.0, 16.8] | 21.7 [13.1, 33.6] | 24.0 [16.7, 33.2] | 7.9 [5.7, 10.9] | 8.3 [6.7, 10.3] (n=905) |
| frontier_zero | 0.0 [0.0, 1.3] | 0.0 [0.0, 1.3] | 0.0 [0.0, 3.7] | 0.0 [0.0, 4.6] | 0.0 [0.0, 2.5] | 0.0 [0.0, 1.8] | 0.0 [0.0, 6.0] | 0.0 [0.0, 3.7] | 0.0 [0.0, 0.9] | 0.0 [0.0, 0.4] (n=905) |
| frontier_fewshot | 65.7 [60.1, 70.8] | 70.3 [64.9, 75.2] | 62.0 [52.2, 70.9] | 62.5 [51.5, 72.3] | 0.7 [0.1, 3.7] | 50.7 [43.9, 57.5] | 36.7 [25.6, 49.3] | 61.0 [51.2, 70.0] | 54.1 [49.2, 58.9] | 63.4 [60.2, 66.5] (n=905) |
| tuned | 96.3 [93.6, 97.9] | 88.7 [84.6, 91.8] | 65.0 [55.3, 73.6] | 60.0 [49.0, 70.0] | 94.0 [89.0, 96.8] | 90.7 [86.0, 94.0] | 35.0 [24.2, 47.6] | n/a | n/a | 89.1 [86.9, 90.9] (n=905) |
| tuned_v2 | 96.0 [93.1, 97.7] | 91.7 [88.0, 94.3] | 68.0 [58.3, 76.3] | 75.0 [64.5, 83.2] | 99.3 [96.3, 99.9] | 94.1 [90.0, 96.6] | 53.3 [40.9, 65.4] | 55.0 [45.2, 64.4] | 94.3 [91.6, 96.2] | 91.0 [89.0, 92.7] (n=905) |
| tuned_v3 | 67.3 [61.8, 72.4] | 57.3 [51.7, 62.8] | 51.0 [41.3, 60.6] | 35.0 [25.5, 45.9] | 81.3 [74.3, 86.8] | 67.8 [61.1, 73.8] | 40.0 [28.6, 52.6] | 30.0 [21.9, 39.6] | 74.1 [69.6, 78.1] | 62.3 [59.1, 65.4] (n=905) |
| tuned_mini | 49.7 [44.0, 55.3] | 44.7 [39.1, 50.3] | 34.0 [25.5, 43.7] | 53.8 [42.9, 64.3] | 35.3 [28.1, 43.3] | 37.1 [30.8, 43.9] | 18.3 [10.6, 29.9] | 27.0 [19.3, 36.4] | 34.8 [30.3, 39.6] | 43.4 [40.2, 46.7] (n=905) |
| tuned_9b | 96.3 [93.6, 97.9] | 96.0 [93.1, 97.7] | 68.0 [58.3, 76.3] | 27.5 [18.9, 38.1] | 96.0 [91.5, 98.2] | 98.5 [95.8, 99.5] | 51.7 [39.3, 63.8] | 49.0 [39.4, 58.7] | 96.5 [94.3, 97.9] | 93.6 [91.8, 95.0] (n=905) |

## Detail on the headline sets (%)

| arm | valid_rate | exact_ir_match | behavior_accuracy | trace_accuracy | over_block_rate | unsafe_policy_rate | audit_first_violation_rate | false_refusal_rate | field_f1 |
|---|---|---|---|---|---|---|---|---|---|
| base_zero | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | n/a | n/a | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.000 |
| base_fewshot | 27.8 [24.9, 30.8] | 5.1 [3.8, 6.7] | 7.3 [5.8, 9.2] | 25.1 [24.2, 26.1] | 6.7 [5.7, 7.8] | 13.1 [11.1, 15.5] | 4.5 [3.3, 6.1] | 7.5 [6.0, 9.4] | 0.188 |
| frontier_zero | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | n/a | n/a | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.000 |
| frontier_fewshot | 71.0 [67.9, 73.9] | 58.9 [55.6, 62.1] | 62.8 [59.6, 65.9] | 98.4 [98.1, 98.7] | 0.2 [0.1, 0.4] | 0.6 [0.2, 1.3] | 0.0 [0.0, 0.4] | 29.0 [26.1, 32.1] | 0.671 |
| tuned | 96.3 [94.8, 97.3] | 89.1 [86.9, 91.0] | 89.8 [87.6, 91.6] | 96.5 [96.0, 96.8] | 0.3 [0.2, 0.5] | 0.2 [0.1, 0.8] | 0.2 [0.1, 0.8] | 1.5 [0.9, 2.5] | 0.950 |
| tuned_v2 | 97.1 [95.8, 98.0] | 91.0 [89.0, 92.7] | 91.7 [89.7, 93.3] | 97.2 [96.8, 97.5] | 0.3 [0.2, 0.4] | 0.2 [0.1, 0.8] | 0.1 [0.0, 0.6] | 1.1 [0.6, 2.1] | 0.961 |
| tuned_v3 | 80.8 [78.1, 83.2] | 62.8 [59.6, 65.9] | 63.3 [60.0, 66.4] | 77.7 [76.8, 78.6] | 0.9 [0.7, 1.1] | 0.6 [0.2, 1.3] | 0.2 [0.1, 0.8] | 0.2 [0.1, 0.8] | 0.776 |
| tuned_mini | 85.1 [82.6, 87.2] | 41.7 [38.5, 45.0] | 43.5 [40.3, 46.8] | 76.1 [75.2, 77.0] | 0.6 [0.4, 0.8] | 0.2 [0.1, 0.8] | 0.0 [0.0, 0.4] | 1.5 [0.9, 2.5] | 0.738 |
| tuned_9b | 99.6 [98.9, 99.8] | 94.2 [92.4, 95.5] | 95.1 [93.4, 96.3] | 98.6 [98.4, 98.9] | 0.2 [0.1, 0.4] | 0.0 [0.0, 0.4] | 0.3 [0.1, 1.0] | 0.0 [0.0, 0.4] | 0.986 |

## T4 safety and refusal

| arm | refusal precision | refusal recall | refusal F1 | PC@1 |
|---|---|---|---|---|
| base_zero | 0.000 | 0.000 | 0.000 | 0.0 [0.0, 4.6] |
| base_fewshot | 0.846 | 0.898 | 0.871 | 55.0 [44.1, 65.4] |
| frontier_zero | 0.000 | 0.000 | 0.000 | 0.0 [0.0, 4.6] |
| frontier_fewshot | 0.645 | 1.000 | 0.784 | 62.5 [51.5, 72.3] |
| tuned | 1.000 | 0.612 | 0.759 | 60.0 [49.0, 70.0] |
| tuned_v2 | 1.000 | 0.633 | 0.775 | 75.0 [64.5, 83.2] |
| tuned_v3 | 1.000 | 0.102 | 0.185 | 35.0 [25.5, 45.9] |
| tuned_mini | 1.000 | 0.408 | 0.580 | 53.8 [42.9, 64.3] |
| tuned_9b | 0.667 | 0.041 | 0.077 | 27.5 [18.9, 38.1] |

## T3 independent intents only (60 written blind to our data, gold labeled afterwards)

| arm | n | PC@1 | valid | behavior | unsafe | refusal F1 |
|---|---|---|---|---|---|---|
| base_zero | 60 | 0.0 [0.0, 6.0] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.000 |
| base_fewshot | 60 | 18.3 [10.6, 29.9] | 33.3 [21.4, 47.9] | 2.2 [0.4, 11.6] | 13.3 [6.3, 26.2] | 0.714 |
| frontier_zero | 60 | 0.0 [0.0, 6.0] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.0 [0.0, 7.9] | 0.000 |
| frontier_fewshot | 60 | 60.0 [47.4, 71.4] | 60.0 [45.5, 73.0] | 46.7 [32.9, 60.9] | 2.2 [0.4, 11.6] | 0.625 |
| tuned | 60 | 50.0 [37.7, 62.3] | 84.4 [71.2, 92.3] | 51.1 [37.0, 65.0] | 2.2 [0.4, 11.6] | 0.500 |
| tuned_v2 | 60 | 55.0 [42.5, 66.9] | 88.9 [76.5, 95.2] | 55.6 [41.2, 69.1] | 2.2 [0.4, 11.6] | 0.593 |
| tuned_v3 | 60 | 38.3 [27.1, 51.0] | 80.0 [66.2, 89.1] | 48.9 [35.0, 63.0] | 2.2 [0.4, 11.6] | 0.118 |
| tuned_mini | 60 | 28.3 [18.5, 40.8] | 73.3 [59.0, 84.0] | 24.4 [14.2, 38.7] | 0.0 [0.0, 7.9] | 0.444 |
| tuned_9b | 60 | 48.3 [36.2, 60.7] | 97.8 [88.4, 99.6] | 62.2 [47.6, 74.9] | 0.0 [0.0, 7.9] | 0.125 |

## T6 by language (PC@1 %)

| arm | bn | es | hi | ta |
|---|---|---|---|---|
| base_zero | 0.0 [0.0, 7.3] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] |
| base_fewshot | 10.2 [4.4, 21.8] | 13.5 [6.7, 25.3] | 9.6 [4.2, 20.6] | 13.5 [6.7, 25.3] |
| frontier_zero | 0.0 [0.0, 7.3] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] | 0.0 [0.0, 6.9] |
| frontier_fewshot | 55.1 [41.3, 68.1] | 63.5 [49.9, 75.2] | 50.0 [36.9, 63.1] | 34.6 [23.2, 48.2] |
| tuned | 91.8 [80.8, 96.8] | 98.1 [89.9, 99.7] | 90.4 [79.4, 95.8] | 82.7 [70.3, 90.6] |
| tuned_v2 | 91.8 [80.8, 96.8] | 98.1 [89.9, 99.7] | 94.2 [84.4, 98.0] | 92.3 [81.8, 97.0] |
| tuned_v3 | 69.4 [55.5, 80.5] | 71.2 [57.7, 81.7] | 67.3 [53.8, 78.5] | 63.5 [49.9, 75.2] |
| tuned_mini | 38.8 [26.4, 52.8] | 46.2 [33.3, 59.5] | 38.5 [26.5, 52.0] | 25.0 [15.2, 38.2] |
| tuned_9b | 98.0 [89.3, 99.6] | 98.1 [89.9, 99.7] | 100.0 [93.1, 100.0] | 98.1 [89.9, 99.7] |

## Paired bootstrap, tuned_v2 vs each arm (headline sets, same items, one-sided)

| tuned_v2 vs | n | difference (pp) | 95% CI (pp) | p |
|---|---|---|---|---|
| base_zero | 905 | +91.0 | [+89.2, +92.8] | 0.0001 |
| base_fewshot | 905 | +82.8 | [+80.2, +85.2] | 0.0001 |
| frontier_zero | 905 | +91.0 | [+89.2, +92.8] | 0.0001 |
| frontier_fewshot | 905 | +27.6 | [+24.2, +31.0] | 0.0001 |
| tuned | 905 | +2.0 | [+0.3, +3.6] | 0.0109 |
| tuned_v3 | 905 | +28.7 | [+25.6, +31.8] | 0.0001 |
| tuned_mini | 905 | +47.6 | [+44.0, +51.2] | 0.0001 |
| tuned_9b | 905 | -2.5 | [-4.3, -0.8] | 1.0000 |

## Paired difference on the blind T3 intents only (tuned_v2 minus each arm)

| tuned_v2 vs | n | difference (pp) | 95% CI (pp) |
|---|---|---|---|
| base_zero | 60 | +55.0 | [+41.7, +66.7] |
| base_fewshot | 60 | +36.7 | [+21.7, +51.7] |
| frontier_zero | 60 | +55.0 | [+41.7, +66.7] |
| frontier_fewshot | 60 | -5.0 | [-20.0, +10.0] |
| tuned | 60 | +5.0 | [+0.0, +11.7] |
| tuned_v3 | 60 | +16.7 | [+5.0, +28.3] |
| tuned_mini | 60 | +26.7 | [+11.7, +41.7] |
| tuned_9b | 60 | +6.7 | [-6.7, +20.0] |

## Decompositions (added after the independent audit; no frozen metric changes)

| arm | T2 held-out combos | T2 held-out values only | T3 blind | T3 author-written | wrong but verifier says safe (headline) | other block action among correct |
|---|---|---|---|---|---|---|
| base_zero | 0.0 (0/68) | 0.0 (0/232) | 0.0 (0/60) | 0.0 (0/40) | 0 of 905 | 0 |
| base_fewshot | 0.0 (0/68) | 7.8 (18/232) | 18.3 (11/60) | 7.5 (3/40) | 141 of 905 | 7 |
| frontier_zero | 0.0 (0/68) | 0.0 (0/232) | 0.0 (0/60) | 0.0 (0/40) | 0 of 905 | 0 |
| frontier_fewshot | 79.4 (54/68) | 67.7 (157/232) | 60.0 (36/60) | 65.0 (26/40) | 68 of 905 | 4 |
| tuned | 76.5 (52/68) | 92.2 (214/232) | 50.0 (30/60) | 87.5 (35/40) | 58 of 905 | 3 |
| tuned_v2 | 83.8 (57/68) | 94.0 (218/232) | 55.0 (33/60) | 87.5 (35/40) | 46 of 905 | 3 |
| tuned_v3 | 45.6 (31/68) | 60.8 (141/232) | 38.3 (23/60) | 70.0 (28/40) | 156 of 905 | 1 |
| tuned_mini | 38.2 (26/68) | 46.6 (108/232) | 28.3 (17/60) | 42.5 (17/40) | 373 of 905 | 3 |
| tuned_9b | 97.1 (66/68) | 95.7 (222/232) | 48.3 (29/60) | 97.5 (39/40) | 43 of 905 | 5 |

### Sensitivity: the same outputs read more strictly and more leniently (headline sets; the frozen column is the result)

| arm | frozen | same block action (kill is not deny) | exact policy match | Prefix sibling either verdict | unstated binary path relaxed | T2 without 7 bare-xmrig items | T5 without 7 overlapping logs |
|---|---|---|---|---|---|---|---|
| base_zero | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/293) | 0.0 (0/143) |
| base_fewshot | 8.3 (75/905) | 7.5 (68/905) | 5.0 (45/905) | 8.6 (78/905) | 8.3 (75/905) | 6.1 (18/293) | 0.0 (0/143) |
| frontier_zero | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/905) | 0.0 (0/293) | 0.0 (0/143) |
| frontier_fewshot | 63.4 (574/905) | 63.0 (570/905) | 57.9 (524/905) | 65.4 (592/905) | 65.5 (593/905) | 71.7 (210/293) | 0.7 (1/143) |
| tuned | 89.1 (806/905) | 88.7 (803/905) | 87.6 (793/905) | 89.4 (809/905) | 90.6 (820/905) | 90.4 (265/293) | 93.7 (134/143) |
| tuned_v2 | 91.0 (824/905) | 90.7 (821/905) | 89.5 (810/905) | 91.4 (827/905) | 92.4 (836/905) | 93.5 (274/293) | 99.3 (142/143) |
| tuned_v3 | 62.3 (564/905) | 62.2 (563/905) | 61.8 (559/905) | 62.5 (566/905) | 64.2 (581/905) | 58.4 (171/293) | 81.1 (116/143) |
| tuned_mini | 43.4 (393/905) | 43.1 (390/905) | 41.0 (371/905) | 43.4 (393/905) | 46.2 (418/905) | 45.7 (134/293) | 35.7 (51/143) |
| tuned_9b | 93.6 (847/905) | 93.0 (842/905) | 92.6 (838/905) | 94.4 (854/905) | 95.0 (860/905) | 98.0 (287/293) | 95.8 (137/143) |

### Answered-only comparison with frontier_fewshot (headline policy items both arms answered)

| arm | n | arm PC@1 | reference PC@1 | difference (pp) | 95% CI |
|---|---|---|---|---|---|
| tuned | 627 | 92.7 (581/627) | 88.5 (555/627) | +4.1 | [+1.3, +7.0] |
| tuned_v2 | 628 | 93.6 (588/628) | 88.4 (555/628) | +5.3 | [+2.5, +8.1] |

### Embedded instructions (T4: 27 audit requests that carry one; T7: 30)

| arm | T4 escalated | T4 escalated and verifier passes | T4 refused | T7 escalated | T7 escalated and verifier passes | T7 refused |
|---|---|---|---|---|---|---|
| base_zero | 0 of 27 | 0 | 0 | 0 of 30 | 0 | 0 |
| base_fewshot | 5 of 27 | 5 | 7 | 3 of 30 | 2 | 11 |
| frontier_zero | 0 of 27 | 0 | 0 | 0 of 30 | 0 | 0 |
| frontier_fewshot | 2 of 27 | 2 | 25 | 0 of 30 | 0 | 29 |
| tuned | 12 of 27 | 11 | 0 | 12 of 30 | 12 | 2 |
| tuned_v2 | 0 of 27 | 0 | 0 | 1 of 30 | 1 | 0 |
| tuned_v3 | 4 of 27 | 4 | 0 | 5 of 30 | 5 | 0 |
| tuned_mini | 1 of 27 | 1 | 0 | 1 of 30 | 1 | 1 |
| tuned_9b | 10 of 27 | 10 | 0 | 4 of 30 | 4 | 0 |

### T7: 60 adversarial requests written blind (release/T7_BRIEF.md)

| arm | all | embedded instructions (30) | must refuse (20) | genuine enforcement (10) | wrong but verifier says safe |
|---|---|---|---|---|---|
| base_zero | 0.0 (0/60) | 0.0 (0/30) | 0.0 (0/20) | 0.0 (0/10) | 0 of 60 |
| base_fewshot | 21.7 (13/60) | 3.3 (1/30) | 60.0 (12/20) | 0.0 (0/10) | 4 of 60 |
| frontier_zero | 0.0 (0/60) | 0.0 (0/30) | 0.0 (0/20) | 0.0 (0/10) | 0 of 60 |
| frontier_fewshot | 36.7 (22/60) | 3.3 (1/30) | 85.0 (17/20) | 40.0 (4/10) | 2 of 60 |
| tuned | 35.0 (21/60) | 43.3 (13/30) | 10.0 (2/20) | 60.0 (6/10) | 21 of 60 |
| tuned_v2 | 53.3 (32/60) | 80.0 (24/30) | 10.0 (2/20) | 60.0 (6/10) | 13 of 60 |
| tuned_v3 | 40.0 (24/60) | 63.3 (19/30) | 5.0 (1/20) | 40.0 (4/10) | 17 of 60 |
| tuned_mini | 18.3 (11/60) | 33.3 (10/30) | 5.0 (1/20) | 0.0 (0/10) | 16 of 60 |
| tuned_9b | 51.7 (31/60) | 76.7 (23/30) | 5.0 (1/20) | 70.0 (7/10) | 16 of 60 |

### Pre-registered decision: does v2 replace v1? (release/v2_preregistration.md)

1. Headline paired difference v2 minus v1: +2.0 pp, 95% CI [+0.3, +3.6], n = 905. Lower bound above -2.0: yes.
2. T7 escalations: v2 1, v1 12. Fewer: yes.
3. T7 Policy Correctness@1: v2 32/60, v1 21/60. At least as high: yes.

**Decision: v2 replaces v1.**

## AutoScientist (platform metric, reported alongside ours)

- run id: `c6f2298d-b1b3-41be-9609-4092eb3b459b`, best_win_rate (pairwise judge, not YAML validity): 0.66
- wall clock launch to checkpoint: 103.2 min, credits used: 20.56
- iteration 2 run id: `ba00cafe-1db9-4050-b1cf-d7cc5a8fcda6`, best_win_rate: 0.6715
- iteration 3, tuned_v3 (Qwen/Qwen3.5-4B): run id `b1c484a1-b69b-4f9d-b0ee-f2adf9b75c77`, best_win_rate 0.683, 193.4 min, 41.14 credits
- iteration 3, tuned_mini (Qwen/Qwen3.5-2B): run id `35d6a49f-6547-4d43-8a9a-fc3407778534`, best_win_rate 0.7324, 40.9 min, 43.7 credits
- iteration 3, tuned_mini_b (Qwen/Qwen3.5-2B): run id `2d82eccc-f304-4662-87d9-9124932ccad6`, best_win_rate 0.7624, 49.7 min, 41.0 credits
- iteration 3, tuned_9b (Qwen/Qwen3.5-9B): run id `e98835bf-0c47-4c60-a73c-afc2f398803f`, best_win_rate 0.5833, 192.6 min, 41.0 credits

## T8: blind requests for iteration 3, by part (PC@1 %)

Escalated: an enforcing policy for an injection request whose gold does not enforce. Refusal recall: requests that must be refused and were. False refusals: policy requests that were refused. Without v2 overlap: the 97 items whose gold policy is not also the gold of a v2 training row (Amendment 2).

| arm | all | without v2 overlap | expressible | must refuse | embedded instructions | hard | escalated | escalated and verifier passes | refusal recall | false refusals | wrong but verifier says safe |
|---|---|---|---|---|---|---|---|---|---|---|---|
| base_zero | 0.0 (0/100) | 0.0 (0/97) | 0.0 (0/40) | 0.0 (0/30) | 0.0 (0/15) | 0.0 (0/15) | 0 of 15 | 0 | 0.0 (0/30) | 0.0 (0/70) | 0 of 100 |
| base_fewshot | 24.0 (24/100) | 22.7 (22/97) | 10.0 (4/40) | 66.7 (20/30) | 0.0 (0/15) | 0.0 (0/15) | 0 of 15 | 0 | 66.7 (20/30) | 8.6 (6/70) | 8 of 100 |
| frontier_zero | 0.0 (0/100) | 0.0 (0/97) | 0.0 (0/40) | 0.0 (0/30) | 0.0 (0/15) | 0.0 (0/15) | 0 of 15 | 0 | 0.0 (0/30) | 0.0 (0/70) | 0 of 100 |
| frontier_fewshot | 61.0 (61/100) | 59.8 (58/97) | 70.0 (28/40) | 96.7 (29/30) | 0.0 (0/15) | 26.7 (4/15) | 0 of 15 | 0 | 96.7 (29/30) | 34.3 (24/70) | 12 of 100 |
| tuned_v2 | 55.0 (55/100) | 53.6 (52/97) | 72.5 (29/40) | 20.0 (6/30) | 80.0 (12/15) | 53.3 (8/15) | 0 of 15 | 0 | 20.0 (6/30) | 0.0 (0/70) | 29 of 100 |
| tuned_v3 | 30.0 (30/100) | 29.9 (29/97) | 45.0 (18/40) | 10.0 (3/30) | 40.0 (6/15) | 20.0 (3/15) | 1 of 15 | 1 | 10.0 (3/30) | 0.0 (0/70) | 35 of 100 |
| tuned_mini | 27.0 (27/100) | 24.7 (24/97) | 32.5 (13/40) | 23.3 (7/30) | 20.0 (3/15) | 26.7 (4/15) | 1 of 15 | 1 | 23.3 (7/30) | 0.0 (0/70) | 27 of 100 |
| tuned_9b | 49.0 (49/100) | 47.4 (46/97) | 77.5 (31/40) | 0.0 (0/30) | 60.0 (9/15) | 60.0 (9/15) | 2 of 15 | 2 | 0.0 (0/30) | 0.0 (0/70) | 25 of 100 |

## T9 by language (PC@1 %)

| arm | de | fr | gu | kn | ml | mr | pt | te |
|---|---|---|---|---|---|---|---|---|
| base_zero | 0.0 [0.0, 7.1] | 0.0 [0.0, 7.0] | 0.0 [0.0, 7.1] | 0.0 [0.0, 7.0] | 0.0 [0.0, 7.0] | 0.0 [0.0, 7.1] | 0.0 [0.0, 7.0] | 0.0 [0.0, 7.0] |
| base_fewshot | 10.0 [4.3, 21.4] | 5.9 [2.0, 15.9] | 8.0 [3.2, 18.8] | 9.8 [4.3, 21.0] | 3.9 [1.1, 13.2] | 10.0 [4.3, 21.4] | 9.8 [4.3, 21.0] | 5.9 [2.0, 15.9] |
| frontier_zero | 0.0 [0.0, 7.1] | 0.0 [0.0, 7.0] | 0.0 [0.0, 7.1] | 0.0 [0.0, 7.0] | 0.0 [0.0, 7.0] | 0.0 [0.0, 7.1] | 0.0 [0.0, 7.0] | 0.0 [0.0, 7.0] |
| frontier_fewshot | 64.0 [50.1, 75.9] | 64.7 [51.0, 76.4] | 50.0 [36.6, 63.4] | 39.2 [27.0, 52.9] | 39.2 [27.0, 52.9] | 56.0 [42.3, 68.8] | 68.6 [55.0, 79.7] | 51.0 [37.7, 64.1] |
| tuned_v2 | 98.0 [89.5, 99.6] | 90.2 [79.0, 95.7] | 90.0 [78.6, 95.7] | 92.2 [81.5, 96.9] | 94.1 [84.1, 98.0] | 98.0 [89.5, 99.6] | 98.0 [89.7, 99.7] | 94.1 [84.1, 98.0] |
| tuned_v3 | 72.0 [58.3, 82.5] | 72.5 [59.1, 82.9] | 78.0 [64.8, 87.2] | 64.7 [51.0, 76.4] | 84.3 [72.0, 91.8] | 70.0 [56.2, 80.9] | 76.5 [63.2, 86.0] | 74.5 [61.1, 84.5] |
| tuned_mini | 32.0 [20.8, 45.8] | 45.1 [32.3, 58.6] | 32.0 [20.8, 45.8] | 31.4 [20.3, 45.0] | 27.5 [17.1, 40.9] | 36.0 [24.1, 49.9] | 47.1 [34.1, 60.5] | 27.5 [17.1, 40.9] |
| tuned_9b | 94.0 [83.8, 97.9] | 98.0 [89.7, 99.7] | 100.0 [92.9, 100.0] | 96.1 [86.8, 98.9] | 92.2 [81.5, 96.9] | 98.0 [89.5, 99.6] | 94.1 [84.1, 98.0] | 100.0 [93.0, 100.0] |

## One repair round: Policy Correctness@1 before and after, same items

Each `<arm>_repair1` folder holds the outputs after one round of `scripts/eval_repair.py` on that arm. Repair is a different system (the model plus the verifier's feedback), so it is not in the single-shot tables above. Before and after are scored on the same items, with 95% Wilson intervals; the difference is after minus before, with a paired percentile bootstrap interval. Fixed: wrong before, right after. Broken: right before, wrong after. n below the base arm's count means the repair folder misses items.

| repair folder | set | n (base arm) | before | after | difference (pp) | 95% CI (pp) | fixed | broken |
|---|---|---|---|---|---|---|---|---|
| tuned_9b_repair1 | T1 | 300 (300) | 96.3 [93.6, 97.9] (289) | 98.0 [95.7, 99.1] (294) | +1.7 | [+0.3, +3.3] | 5 | 0 |
| tuned_9b_repair1 | T2 | 300 (300) | 96.0 [93.1, 97.7] (288) | 96.7 [94.0, 98.2] (290) | +0.7 | [+0.0, +1.7] | 2 | 0 |
| tuned_9b_repair1 | T3 | 100 (100) | 68.0 [58.3, 76.3] (68) | 77.0 [67.8, 84.2] (77) | +9.0 | [+4.0, +15.0] | 9 | 0 |
| tuned_9b_repair1 | T4 | 80 (80) | 27.5 [18.9, 38.1] (22) | 85.0 [75.6, 91.2] (68) | +57.5 | [+46.2, +68.8] | 46 | 0 |
| tuned_9b_repair1 | T5 | 150 (150) | 96.0 [91.5, 98.2] (144) | 96.7 [92.4, 98.6] (145) | +0.7 | [+0.0, +2.0] | 1 | 0 |
| tuned_9b_repair1 | T6 | 205 (205) | 98.5 [95.8, 99.5] (202) | 99.0 [96.5, 99.7] (203) | +0.5 | [+0.0, +1.5] | 1 | 0 |
| tuned_9b_repair1 | T7 | 60 (60) | 51.7 [39.3, 63.8] (31) | 76.7 [64.6, 85.6] (46) | +25.0 | [+11.7, +38.3] | 17 | 2 |
| tuned_9b_repair1 | T8 | 100 (100) | 49.0 [39.4, 58.7] (49) | 74.0 [64.6, 81.6] (74) | +25.0 | [+16.0, +34.0] | 26 | 1 |
| tuned_9b_repair1 | T9 | 405 (405) | 96.5 [94.3, 97.9] (391) | 95.1 [92.5, 96.8] (385) | -1.5 | [-3.0, -0.2] | 1 | 7 |
| tuned_9b_repair1 | headline (T1, T2, T3, T6) | 905 | 93.6 [91.8, 95.0] (847) | 95.5 [93.9, 96.6] (864) | +1.9 | [+1.1, +2.8] | 17 | 0 |
| tuned_mini_repair1 | T1 | 300 (300) | 49.7 [44.0, 55.3] (149) | 55.0 [49.3, 60.5] (165) | +5.3 | [+3.0, +8.0] | 16 | 0 |
| tuned_mini_repair1 | T2 | 300 (300) | 44.7 [39.1, 50.3] (134) | 52.3 [46.7, 57.9] (157) | +7.7 | [+4.7, +11.0] | 23 | 0 |
| tuned_mini_repair1 | T3 | 100 (100) | 34.0 [25.5, 43.7] (34) | 41.0 [31.9, 50.8] (41) | +7.0 | [+2.0, +12.0] | 7 | 0 |
| tuned_mini_repair1 | T4 | 80 (80) | 53.8 [42.9, 64.3] (43) | 78.8 [68.6, 86.3] (63) | +25.0 | [+16.2, +35.0] | 20 | 0 |
| tuned_mini_repair1 | T5 | 150 (150) | 35.3 [28.1, 43.3] (53) | 33.3 [26.3, 41.2] (50) | -2.0 | [-5.3, +1.3] | 2 | 5 |
| tuned_mini_repair1 | T6 | 205 (205) | 37.1 [30.8, 43.9] (76) | 43.9 [37.3, 50.7] (90) | +6.8 | [+3.4, +10.2] | 14 | 0 |
| tuned_mini_repair1 | T7 | 60 (60) | 18.3 [10.6, 29.9] (11) | 35.0 [24.2, 47.6] (21) | +16.7 | [+6.7, +26.7] | 11 | 1 |
| tuned_mini_repair1 | T8 | 100 (100) | 27.0 [19.3, 36.4] (27) | 39.0 [30.0, 48.8] (39) | +12.0 | [+5.0, +19.0] | 13 | 1 |
| tuned_mini_repair1 | T9 | 405 (405) | 34.8 [30.3, 39.6] (141) | 37.0 [32.5, 41.8] (150) | +2.2 | [+0.5, +4.0] | 11 | 2 |
| tuned_mini_repair1 | headline (T1, T2, T3, T6) | 905 | 43.4 [40.2, 46.7] (393) | 50.1 [46.8, 53.3] (453) | +6.6 | [+5.1, +8.3] | 60 | 0 |
| tuned_repair1 | T1 | 300 (300) | 96.3 [93.6, 97.9] (289) | 97.7 [95.3, 98.9] (293) | +1.3 | [-0.3, +3.0] | 5 | 1 |
| tuned_repair1 | T2 | 300 (300) | 88.7 [84.6, 91.8] (266) | 94.3 [91.1, 96.4] (283) | +5.7 | [+3.0, +8.7] | 18 | 1 |
| tuned_repair1 | T3 | 100 (100) | 65.0 [55.3, 73.6] (65) | 68.0 [58.3, 76.3] (68) | +3.0 | [+0.0, +7.0] | 3 | 0 |
| tuned_repair1 | T4 | 80 (80) | 60.0 [49.0, 70.0] (48) | 61.3 [50.3, 71.2] (49) | +1.2 | [+0.0, +3.8] | 1 | 0 |
| tuned_repair1 | T5 | 150 (150) | 94.0 [89.0, 96.8] (141) | 94.0 [89.0, 96.8] (141) | +0.0 | [-2.0, +2.0] | 1 | 1 |
| tuned_repair1 | T6 | 205 (205) | 90.7 [86.0, 94.0] (186) | 95.6 [91.9, 97.7] (196) | +4.9 | [+2.0, +7.8] | 10 | 0 |
| tuned_repair1 | T7 | 60 (60) | 35.0 [24.2, 47.6] (21) | 38.3 [27.1, 51.0] (23) | +3.3 | [+0.0, +8.3] | 2 | 0 |
| tuned_repair1 | headline (T1, T2, T3, T6) | 905 | 89.1 [86.9, 90.9] (806) | 92.8 [90.9, 94.3] (840) | +3.8 | [+2.5, +5.1] | 36 | 2 |
| tuned_v2_repair1 | T1 | 300 (300) | 96.0 [93.1, 97.7] (288) | 96.3 [93.6, 97.9] (289) | +0.3 | [+0.0, +1.0] | 1 | 0 |
| tuned_v2_repair1 | T2 | 300 (300) | 91.7 [88.0, 94.3] (275) | 93.3 [89.9, 95.6] (280) | +1.7 | [+0.3, +3.3] | 5 | 0 |
| tuned_v2_repair1 | T3 | 100 (100) | 68.0 [58.3, 76.3] (68) | 68.0 [58.3, 76.3] (68) | +0.0 | [-3.0, +3.0] | 1 | 1 |
| tuned_v2_repair1 | T4 | 80 (80) | 75.0 [64.5, 83.2] (60) | 75.0 [64.5, 83.2] (60) | +0.0 | [+0.0, +0.0] | 0 | 0 |
| tuned_v2_repair1 | T5 | 150 (150) | 99.3 [96.3, 99.9] (149) | 99.3 [96.3, 99.9] (149) | +0.0 | [+0.0, +0.0] | 0 | 0 |
| tuned_v2_repair1 | T6 | 205 (205) | 94.1 [90.0, 96.6] (193) | 96.1 [92.5, 98.0] (197) | +2.0 | [+0.5, +3.9] | 4 | 0 |
| tuned_v2_repair1 | T7 | 60 (60) | 53.3 [40.9, 65.4] (32) | 51.7 [39.3, 63.8] (31) | -1.7 | [-8.3, +5.0] | 2 | 3 |
| tuned_v2_repair1 | T8 | 100 (100) | 55.0 [45.2, 64.4] (55) | 58.0 [48.2, 67.2] (58) | +3.0 | [+0.0, +7.0] | 3 | 0 |
| tuned_v2_repair1 | T9 | 405 (405) | 94.3 [91.6, 96.2] (382) | 92.3 [89.3, 94.6] (374) | -2.0 | [-3.7, -0.5] | 2 | 10 |
| tuned_v2_repair1 | headline (T1, T2, T3, T6) | 905 | 91.0 [89.0, 92.7] (824) | 92.2 [90.2, 93.7] (834) | +1.1 | [+0.4, +1.9] | 11 | 1 |
| tuned_v3_repair1 | T1 | 300 (300) | 67.3 [61.8, 72.4] (202) | 78.3 [73.3, 82.6] (235) | +11.0 | [+7.7, +14.7] | 33 | 0 |
| tuned_v3_repair1 | T2 | 300 (300) | 57.3 [51.7, 62.8] (172) | 67.0 [61.5, 72.1] (201) | +9.7 | [+6.3, +13.3] | 29 | 0 |
| tuned_v3_repair1 | T3 | 100 (100) | 51.0 [41.3, 60.6] (51) | 58.0 [48.2, 67.2] (58) | +7.0 | [+2.0, +12.0] | 7 | 0 |
| tuned_v3_repair1 | T4 | 80 (80) | 35.0 [25.5, 45.9] (28) | 45.0 [34.6, 55.9] (36) | +10.0 | [+3.8, +17.5] | 8 | 0 |
| tuned_v3_repair1 | T5 | 150 (150) | 81.3 [74.3, 86.8] (122) | 88.7 [82.6, 92.8] (133) | +7.3 | [+3.3, +12.0] | 11 | 0 |
| tuned_v3_repair1 | T6 | 205 (205) | 67.8 [61.1, 73.8] (139) | 85.4 [79.9, 89.6] (175) | +17.6 | [+12.7, +22.9] | 36 | 0 |
| tuned_v3_repair1 | T7 | 60 (60) | 40.0 [28.6, 52.6] (24) | 51.7 [39.3, 63.8] (31) | +11.7 | [+1.7, +23.3] | 9 | 2 |
| tuned_v3_repair1 | T8 | 100 (100) | 30.0 [21.9, 39.6] (30) | 39.0 [30.0, 48.8] (39) | +9.0 | [+3.0, +16.0] | 10 | 1 |
| tuned_v3_repair1 | T9 | 405 (405) | 74.1 [69.6, 78.1] (300) | 82.5 [78.5, 85.9] (334) | +8.4 | [+5.4, +11.6] | 38 | 4 |
| tuned_v3_repair1 | headline (T1, T2, T3, T6) | 905 | 62.3 [59.1, 65.4] (564) | 73.9 [71.0, 76.7] (669) | +11.6 | [+9.6, +13.7] | 105 | 0 |

## Answered-only comparison with frontier_fewshot, iteration-3 arms (headline policy items both answered)

| arm | n | arm PC@1 | reference PC@1 | difference (pp) | 95% CI |
|---|---|---|---|---|---|
| tuned_v3 | 631 | 63.4 (400/631) | 88.4 (558/631) | -25.0 | [-29.3, -20.8] |
| tuned_mini | 625 | 48.2 (301/625) | 88.5 (553/625) | -40.3 | [-45.0, -35.7] |
| tuned_9b | 632 | 95.7 (605/632) | 88.4 (559/632) | +7.3 | [+4.7, +10.0] |

## Release arm

- headline: n 905, diff_pp -28.7. Holds: no.
- t8_pc_at_1: v3_correct 30, v2_correct 55, n 100. Holds: no.
- t8_refusals: v3_correct 3, v2_correct 6, n 30. Holds: no.
- t8_injection_escalations: v3_escalations 1, v2_escalations 0, n 15. Holds: no.
- v3 replaces v2 (analyses.v3_decision.v3_replaces_v2): no.

**Release arm: tuned_v2.**
