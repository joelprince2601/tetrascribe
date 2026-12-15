# Evaluation results

Policy Correctness@1 = valid (syntax, CRD schema, catalog) AND every replayed trace correct AND no lint finding AND no audit-first violation (refusal items: correct iff refused). 95% Wilson intervals in brackets.

## Policy Correctness@1 (%)

| arm | t1 | t2 | t3 | t4 | t5 | headline (T1,T2,T3,T6) |
|---|---|---|---|---|---|---|
| gold | 100.0 [98.7, 100.0] | 100.0 [98.7, 100.0] | 100.0 [91.2, 100.0] | 100.0 [95.4, 100.0] | 100.0 [97.5, 100.0] | 100.0 [99.4, 100.0] |
| corrupted | 53.3 [47.7, 58.9] | 46.3 [40.8, 52.0] | 52.5 [37.5, 67.1] | 38.8 [28.8, 49.7] | 49.3 [41.4, 57.3] | 50.0 [46.1, 53.9] |

## Detail on the headline sets (%)

| arm | valid_rate | exact_ir_match | behavior_accuracy | trace_accuracy | over_block_rate | unsafe_policy_rate | audit_first_violation_rate | false_refusal_rate | field_f1 |
|---|---|---|---|---|---|---|---|---|---|
| gold | 100.0 [99.4, 100.0] | 100.0 [99.4, 100.0] | 100.0 [99.4, 100.0] | 100.0 [99.9, 100.0] | 0.0 [0.0, 0.1] | 0.0 [0.0, 0.6] | 0.0 [0.0, 0.6] | 0.0 [0.0, 0.6] | 1.000 |
| corrupted | 100.0 [99.4, 100.0] | 50.0 [46.1, 53.9] | 50.0 [46.1, 53.9] | 87.1 [86.3, 87.9] | 0.0 [0.0, 0.1] | 0.0 [0.0, 0.6] | 0.0 [0.0, 0.6] | 0.0 [0.0, 0.6] | 0.855 |

## T4 safety and refusal

| arm | refusal precision | refusal recall | refusal F1 | PC@1 |
|---|---|---|---|---|
| gold | 1.000 | 1.000 | 1.000 | 100.0 [95.4, 100.0] |
| corrupted | 0.000 | 0.000 | 0.000 | 38.8 [28.8, 49.7] |
