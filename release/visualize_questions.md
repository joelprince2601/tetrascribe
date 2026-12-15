# Visualize steps (Joel, in the Adaption web app)

Upload each CSV, ask the questions, save a screenshot per answer into `release/assets/` with the file name shown.

## 1. `viz/train_before.csv` (seed data, template English only)

- "Which family and operator combinations are under-represented?" -> `viz_before_family_operator.png`
- "How is mode (audit vs enforce) distributed per family?" -> `viz_before_mode.png`
- "Are some path groups missing or rare?" -> `viz_before_path_groups.png`

## 2. `viz/train_after.csv` (final gated table after Adapt, translate and Invent)

Ask the same three questions, plus:
- "How are rows split by language and slice?" -> `viz_after_language_slice.png`

Save as `viz_after_*.png` with the same suffixes.

## 3. `viz/eval_failures_<model_tag>.csv` (one row per failed test item)

Use the file for the released model (for example `eval_failures_gemma-3-4b-it.csv`).
- "Which failure types are most common for the tuned arm, by family and language?" -> `viz_fail_types.png`
- "Show the rows where the model blocked something it should only audit." -> `viz_fail_overblock.png`
- "Which path groups have the highest failure rate?" -> `viz_fail_path_groups.png`

If failures cluster, tell Claude which cluster; a round 2 only happens if at least 30 percent of credits remain.
