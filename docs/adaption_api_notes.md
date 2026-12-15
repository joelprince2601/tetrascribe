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

## Launch rate limit (observed 2026-12-15, not documented anywhere in the public docs)

- After about 16 POSTs to `adapt` / `translate` / `invent` in roughly 25 minutes (3 real launches, the rest
  `estimate=True` calls, including our balance probe, which is an invent estimate), a launch returned
  `429 Rate limit exceeded for launch requests. Retry after 2230 seconds.` Once the window was exhausted, estimate
  calls were refused too, so estimates appear to count. Status and download GETs kept working.
- Refined after a second window (13:30 to 14:30): the window is a FIXED hour (both refusals pointed exactly at
  xx:30:15). `adapt` and `translate` share a budget of 5 requests per window, estimates and launches alike (window 1:
  est, launch, est, launch, est passed, the 6th was refused; window 2: the same pattern). After the budget is spent,
  estimates on those endpoints are refused too. `invent` has its own, larger budget (a launch went through right
  after a translate refusal, and a dozen invent estimates passed in window 1). Uploads and GETs are not limited.
  AutoScientist was not tested.
- Planning rule: one adapt or translate stage costs 2 requests (estimate plus launch), so at most 2 such stages per
  window. A retry after a 429 reuses its estimate.
- What the pipeline does about it:
  - every launch passes an idempotency key (`job_specification.idempotency_key` on adapt, `idempotency_key` on
    translate, invent and `autoscientist.create`), so a retry can never start a second paid job
  - on a 429, `guarded()` sleeps for Retry-After outside the cross-process lock and retries (up to 4 times)
  - launch calls run with `max_retries=0`, so the SDK does not fire two more doomed requests after a 429
  - data stages skip the balance probe (`probe=False`) and record the estimate as the charge: in all three pilots the
    launch charge equalled the estimate exactly (1.0, 3.0, 6.0). `--stage balance` reconciles the ledger with one read
  - training keeps the before and after balance probes, because AutoScientist has no estimate
  - an upload whose launch was refused is reused on the next attempt, not uploaded again
- `get_preprocessing_credits` would be a GET balance read but returns 400 for non-document datasets. `datasets.get`
  has no cost fields.
