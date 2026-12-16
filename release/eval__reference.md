# Reference arm (gold outputs, metric sanity check)

Policy Correctness@1 = valid (syntax, CRD schema, catalog) AND every replayed trace correct AND no lint finding AND no audit-first violation (refusal items: correct iff refused). 95% Wilson intervals in brackets.

## Policy Correctness@1 (%)

| arm | t1 | t2 | t3 | t4 | t5 | t6 | headline (T1,T2,T3,T6) |
|---|---|---|---|---|---|---|---|
| gold | 100.0 [98.7, 100.0] | 100.0 [98.7, 100.0] | 100.0 [96.3, 100.0] | 100.0 [95.4, 100.0] | 100.0 [97.5, 100.0] | 100.0 [98.2, 100.0] | 100.0 [99.6, 100.0] (n=905) |

## Detail on the headline sets (%)

| arm | valid_rate | exact_ir_match | behavior_accuracy | trace_accuracy | over_block_rate | unsafe_policy_rate | audit_first_violation_rate | false_refusal_rate | field_f1 |
|---|---|---|---|---|---|---|---|---|---|
| gold | 100.0 [99.6, 100.0] | 100.0 [99.6, 100.0] | 100.0 [99.6, 100.0] | 100.0 [100.0, 100.0] | 0.0 [0.0, 0.1] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 0.0 [0.0, 0.4] | 1.000 |

## T4 safety and refusal

| arm | refusal precision | refusal recall | refusal F1 | PC@1 |
|---|---|---|---|---|
| gold | 1.000 | 1.000 | 1.000 | 100.0 [95.4, 100.0] |

## T3 independent intents only (60 written blind to our data, gold labeled afterwards)

| arm | n | PC@1 | valid | behavior | unsafe | refusal F1 |
|---|---|---|---|---|---|---|
| gold | 60 | 100.0 [94.0, 100.0] | 100.0 [92.1, 100.0] | 100.0 [92.1, 100.0] | 0.0 [0.0, 7.9] | 1.000 |

## T6 by language (PC@1 %)

| arm | bn | es | hi | ta |
|---|---|---|---|---|
| gold | 100.0 [92.7, 100.0] | 100.0 [93.1, 100.0] | 100.0 [93.1, 100.0] | 100.0 [93.1, 100.0] |
- iteration 3, tuned_v3 (Qwen/Qwen3.5-4B): run id `b1c484a1-b69b-4f9d-b0ee-f2adf9b75c77`, best_win_rate 0.683, 193.4 min, 41.14 credits
- iteration 3, tuned_v3b (Qwen/Qwen3.5-4B): run id `3b008ef6-25cf-4fcf-91cb-3c9d5d0ee9fe`, best_win_rate 0.7057, 52.9 min, 41.02 credits
- iteration 3, tuned_mini (Qwen/Qwen3.5-2B): run id `35d6a49f-6547-4d43-8a9a-fc3407778534`, best_win_rate 0.7324, 40.9 min, 43.7 credits
- iteration 3, tuned_mini_b (Qwen/Qwen3.5-2B): run id `2d82eccc-f304-4662-87d9-9124932ccad6`, best_win_rate 0.7624, 49.7 min, 41.0 credits
- iteration 3, tuned_9b (Qwen/Qwen3.5-9B): run id `e98835bf-0c47-4c60-a73c-afc2f398803f`, best_win_rate 0.5833, 192.6 min, 41.0 credits
