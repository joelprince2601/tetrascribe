PY ?= python

.PHONY: data test eval-debug eval report adaption-pilot release

data:            ## freeze eval sets, build gated + decontaminated seed data
	$(PY) -m tetrascribe.build

test:            ## unit tests, round-trip test
	$(PY) -m pytest -q

eval-debug:      ## 20-item CPU smoke eval of the rule-free baselines (needs a small HF model)
	$(PY) -m tetrascribe.eval.run_eval --arm base_zero --sets t1 --limit 20 --model Qwen/Qwen2.5-0.5B-Instruct

eval:            ## full eval of every arm with saved outputs (GPU)
	$(PY) -m tetrascribe.eval.run_eval --all

report:          ## metrics tables, CIs and charts from saved outputs
	$(PY) -m tetrascribe.eval.report

adaption-pilot:  ## estimate-only pilot of every Adaption stage (spends 0 credits)
	$(PY) -m tetrascribe.adaption_pipeline.run --stage all --estimate-only

release:         ## build model card, dataset card and upload bundles
	$(PY) -m tetrascribe.release
