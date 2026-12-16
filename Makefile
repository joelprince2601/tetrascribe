PY ?= python
BASE_GGUF ?= Qwen_Qwen3.5-4B-Q4_0.gguf
LORA_GGUF ?= tetrascribe-qwen3.5-4b-lora-f16.gguf

.PHONY: data test adaption-pilot eval-cpu eval-frontier report explorer release space

data:            ## freeze eval sets, build gated + decontaminated seed data
	$(PY) -m tetrascribe.build

test:            ## unit tests: verifier, gates, ledger, eval plumbing
	$(PY) -m pytest -q

adaption-pilot:  ## estimate-only pilot of every Adaption stage (spends 0 credits)
	$(PY) -m tetrascribe.adaption_pipeline.run --stage all --estimate-only

eval-cpu:        ## local arms on a CPU with llama.cpp (set LLAMA_BIN, BASE_GGUF, LORA_GGUF)
	$(PY) scripts/cpu_eval.py --gguf $(BASE_GGUF) --lora $(LORA_GGUF) --arms tuned
	$(PY) scripts/cpu_eval.py --gguf $(BASE_GGUF) --arms base_fewshot
	$(PY) scripts/cpu_eval.py --gguf $(BASE_GGUF) --arms base_zero --subset eval_sets/cpu_subset_small.json

eval-frontier:   ## Qwen3.5-397B reference arms on every test set through the Adaption chat API (needs ADAPTION_API_KEY; about 2.5 credits)
	$(PY) -m tetrascribe.eval.run_eval --arm frontier_fewshot --backend adaption --api-model qwen3.5-397b --reasoning-effort none --out-tag qwen3.5-4b
	$(PY) -m tetrascribe.eval.run_eval --arm frontier_zero --backend adaption --api-model qwen3.5-397b --reasoning-effort none --out-tag qwen3.5-4b

report:          ## metrics tables, CIs, paired tests, charts and the failure CSV from saved outputs
	$(PY) -m tetrascribe.eval.report

explorer:        ## docs/data.json for the results explorer (docs/index.html)
	$(PY) scripts/build_explorer.py

release:         ## model card, dataset card and the README proof-of-use table
	$(PY) -m tetrascribe.release

space:           ## stage the live demo Space (space/) into a temporary folder; publish.py hf-space pushes it
	$(PY) scripts/build_live_space.py --ref HEAD
