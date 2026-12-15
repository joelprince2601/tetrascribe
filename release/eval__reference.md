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
