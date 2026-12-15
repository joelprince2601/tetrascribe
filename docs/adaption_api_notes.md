# Adaption SDK notes (verified 14 Dec 2026, SDK 0.21.0)

Source: official docs (docs.adaptionlabs.ai, llms-full.txt), Python API reference and the SDK source. Items marked UNCONFIRMED are not stated anywhere official and are checked in our pilot.

## Corrections to PROJECT.md section 3.2

| PROJECT.md said | Verified |
|---|---|
| `adaption>=0.9.0` | Needs `>=0.21.0`. `adapt` arrived in 0.14, `invent` 0.10, `translate` 0.12, `expand=` on adapt 0.18 |
| Adapt can rewrite only the prompt | No such switch. Adapt always generates a new `enhanced_completion`. We train on `enhanced_prompt` + our original completion, joined on the original prompt column, which survives under its own name |
| Blueprint rules: API or UI? | API: `brand_controls={"blueprint": str, "length": ..., "safety_categories": [...], "hallucination_mitigation": bool}` on `adapt` only. Document uploads are web-app only |
| Expand = `translate` / `localize` | `translate(dataset_id, languages=["hi","ta","bn","es"], sample_rate=...)` creates a NEW dataset with source rows + translated rows. ISO 639-1 codes. Rows paired by `translation_join_id`; `target_language_code` per row |
| `invent` returns `dataset_id`, `estimated_credits_consumed` | Returns `.id`; estimate fields are `estimated_credits` and `available_credits` |
| AutoScientist has estimate | No estimate mode. No `epochs` arg: use `hyperparams={"n_epochs": n}`; `training_type` (lora / full) is inside hyperparams |
| `datasets.publish` pushes to HF / Kaggle | Returns HTTP 501 (not implemented). We publish with our own scripts |
| Visualize API | None. Web app only (launched 8 Dec 2026) |
| `get_best_launch_config` under autoscientist | It is `client.datasets.get_best_launch_config(dataset_id)` |

## Gotchas we code around

- `datasets.wait_for_completion` also returns on `awaiting_input` (a fresh upload waiting for adapt). Always check `.status`.
- `adapt(..., estimate=True)` is not side-effect free: it saves `column_mapping`, recipes and brand controls on the dataset.
- `job_specification.max_rows` takes a random sample, then exact duplicates are removed.
- Row order is not preserved. Join on content (original prompt text), never on row index.
- No credit-balance endpoint. `invent(domains=[<code>], rows=1, estimate=True).available_credits` reads it without charging; we use it before and after each stage to record actual spend.
- `adapt` returns `dataset_id`: poll `run.dataset_id or dataset_id`.
- Raw uploads (`processing_mode="raw"`, `column_mapping={"prompt":..., "completion":...}`) are training-ready; never call `adapt` on them. For raw datasets leave AutoScientist `column_mapping` unset.
- `batch_size` stays `"max"`. `lora_r` power of 2 up to 64, `lora_alpha` 1x or 2x `lora_r`.
- AutoScientist SFT minimum is 1,000 effective rows. `augmentation_domain_rows` / `augmentation_general_rows` default 0 and draw from a curated pool at training time.
- Download: `client.datasets.download(id, file_format="jsonl").write_to_file(path)`; parquet arrives as `.tar.gz` of shards.
- Checkpoint: `client.autoscientist.with_streaming_response.download(run.id)` -> `.tgz` with the best iteration. LoRA checkpoints contain `adapter_config.json`, `adapter_model.safetensors`, tokenizer files.

## Calls we use

```python
from adaption import Adaption
c = Adaption()  # ADAPTION_API_KEY

# upload for adaptation (prompt rephrase)
up = c.datasets.upload_file("seed_intents.csv")
c.datasets.adapt(up.dataset_id,
    column_mapping={"prompt": "prompt", "completion": "completion"},
    recipe_specification={"recipes": {"prompt_rephrase": True, "deduplication": True, "reasoning_traces": False}},
    brand_controls={"blueprint": BLUEPRINT, "length": "concise"},
    job_specification={"max_rows": N}, estimate=True)

# multilingual expand
raw = c.datasets.upload_file("expand_src.csv", processing_mode="raw", column_mapping={"prompt": "prompt", "completion": "completion"})
c.datasets.translate(raw.dataset_id, languages=["hi", "ta", "bn", "es"], sample_rate=1.0, estimate=True)

# refusal slice
c.datasets.invent(dataset_prompt=REFUSAL_SPEC, rows=300, estimate=True)

# training
final = c.datasets.upload_file("train.csv", processing_mode="raw", column_mapping={"prompt": "prompt", "completion": "completion"})
run = c.autoscientist.create(dataset_id=final.dataset_id, model="google/gemma-3-4b-it",
    hyperparams={"n_epochs": 3, "training_type": "lora"}, augmentation_domain_rows=0, augmentation_general_rows=N_GENERAL)
```

## Supported text models (docs, 14 Dec 2026)

`google/gemma-3-4b-it` (4B, lora/full), `meta-llama/Llama-3.2-3B-Instruct` (3B, lora/full), `Qwen/Qwen3.5-0.8B` (0.8B, lora), `mistralai/Mistral-7B-Instruct-v0.2` (7B, lora), `openai/gpt-oss-20b` (20B, lora), plus larger models. `list_models()` at run time is authoritative. Licences are not stated in the docs; check each model's HF card. Observed 2026-12-15: `list_models()` did NOT offer `google/gemma-3-4b-it` or `Qwen/Qwen3.5-0.8B`; it offered `Qwen/Qwen3.5-2B`, `Qwen/Qwen3.5-4B`, `Qwen/Qwen3.5-9B`, `google/gemma-3-4b-pt`, `Qwen/Qwen3-4B-Base` and others. Final model is therefore `Qwen/Qwen3.5-4B`, pilot `Qwen/Qwen3.5-2B`.
