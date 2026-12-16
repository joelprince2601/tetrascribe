# Run TetraScribe in your browser

[`docs/run.html`](run.html) runs TetraScribe inside the page: a visitor types a request, the model writes a Tetragon
`TracingPolicy` on the visitor's own CPU, and the project's verifier, read-back and request guard check the answer, also
inside the page. There is no server and no API key; the request and the answer never leave the browser. It replaces a
hosted demo (Hugging Face Docker Spaces now need a paid plan).

## How it works

| Part | What runs |
|---|---|
| Model runtime | [wllama](https://github.com/ngxson/wllama) 4.1.0, which is llama.cpp b13358 compiled to WebAssembly, vendored unchanged in `docs/run/vendor/wllama-4.1.0/` with its MIT licence. The page loads nothing of it from a CDN. |
| Threads | Multi-threaded WebAssembly needs a cross-origin isolated page (COOP and COEP headers), which GitHub Pages cannot send. `docs/run-sw.js` is a service worker that adds them: it is [coi-serviceworker](https://github.com/gzuidhof/coi-serviceworker) 0.1.7 (MIT, vendored unchanged in `docs/run/vendor/coi-serviceworker-0.1.7/`) with its credentialless switch on, so the page gets `Cross-Origin-Embedder-Policy: credentialless` and cross-origin downloads still work. `docs/run/coi.js` registers it for `run.html` and `run/` only and reloads the page once. If the browser does not isolate the page, the model runs on one thread and the page says so and why. Cross-origin CORS requests (the model download) skip the service worker. |
| Model file | One GGUF with the LoRA merged in and quantized to Q6_K (below). wllama downloads it over several connections, resumes an interrupted download and keeps it in the browser's private file storage (OPFS), so a second visit downloads nothing. After a download the page checks the file's sha256 against `MODEL_SHA256` once (WebCrypto, or a streaming JavaScript SHA-256 if one buffer of the file's size cannot be allocated). A stored file that was checked against a different `MODEL_SHA256` is checked again, and deleted and downloaded again if it does not match. |
| Prompt | Exactly what the evaluation sends to the tuned model (`tetrascribe.eval.run_eval`, `OpenAIGenerator.one`, through `scripts/cpu_eval.py`'s llama-server): the request alone as the only user message, the model's own chat template with thinking off (wllama is loaded with `reasoning: false`, which is what llama-server's `--reasoning off` sets, and the request carries `chat_template_kwargs: {enable_thinking: false}`), `temperature` 0, `top_k` 1, at most 700 new tokens, `-ub 64`, one slot of 4,096 tokens, then the answer stripped of surrounding whitespace. The rendered prompt is `<\|im_start\|>user\n{request}<\|im_end\|>\n<\|im_start\|>assistant\n<think>\n\n</think>\n\n`. `tests/test_browser_model.py` reads these settings from `run_eval.py` and `cpu_eval.py` and fails if the page differs. |
| Verifier | The Studio's own worker (`docs/studio/worker.js`: Pyodide, `docs/py/tetrascribe.zip`, `docs/studio/studio.py`), started through `docs/run/py-worker.js` so the service worker serves it too. After each answer the page runs `analyze` (the five layers, the read-back, the lint and advice) and `guard` (the request guard) and shows them with the Studio's wording. "Open in Studio" carries the request and the answer in the Studio's share format (`#s=z.` and deflate-raw, base64url). |

`MODEL_URL` is the first line of code in [`docs/run/app.js`](run/app.js), followed by `MODEL_SHA256`, `MODEL_BYTES` and
`MODEL_LABEL`. A `?model=<url>` in the page address overrides `MODEL_URL` for testing; the page then says the file is
not the published one and shows its sha256 without comparing it. `?threads=N` sets the number of threads.

## The model file

| | |
|---|---|
| File | `browser/tetrascribe-mini-q6_k.gguf` in [JoelPrince26/tetrascribe-qwen3.5-4b](https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-4b/blob/main/browser/tetrascribe-mini-q6_k.gguf) (uploaded in commit `3d9c828f`) |
| Size and sha256 | 1,606,324,416 bytes; `ffacc7d63ba4be6843424d406005ab868c2624acb30dad8cd4a4b1894373de3b` |
| Base | bartowski's `Qwen_Qwen3.5-2B-Q8_0.gguf` |
| Adapter | the 2B LoRA of iteration 3's second run (Amendment 3), `tetrascribe-v3b-2b-lora-f16.gguf` (sha256 `841775e3...`, AutoScientist run `2d82eccc-f304-4662-87d9-9124932ccad6`, on the `v3-candidates` branch; [release/v3_candidates.json](../release/v3_candidates.json)) |
| Merge | 96 tensors merged (alpha 64 / rank 32, scale 2.0), 239 copied, then `llama-quantize` to Q6_K; 185 seconds on a laptop CPU |

**How good it is.** The same LoRA, evaluated the way every arm is (the Q4_0 base GGUF plus the f16 LoRA in llama.cpp,
on GitHub runners), scores 84.8% [82.3, 86.9] Policy Correctness@1 on the 905 headline items, 88.1% after one repair
round, 67 of 100 on T8 and 85.4% on T9. The 4B release scores 91.6% on the same headline, Qwen3.5-397B with worked
examples 63.4%. This file is the LoRA merged into the Q8_0 base and then quantized, which is not the evaluated
configuration, so its answers can differ from the measured ones. On 17 T1 items it gave the evaluated answer for 16.

**Why Q6_K and not Q4_0.** The first build of this LoRA was quantized to Q4_0 (1.24 GB, like the previous browser model).
It wrote `apiVersion: cilium.io/v1alpha` without the final `1` in two of the three example requests, in the page and in
llama-server alike, so both policies failed the syntax layer. The evaluated configuration never does this (0 of 1,700
outputs): it keeps the LoRA in f16 next to the Q4_0 base, while merging first puts the LoRA's change through the 4-bit
rounding. At Q6_K (1.61 GB, still under the 2 GiB a browser can hold in one buffer) all three example answers pass every layer,
and on 17 T1 items 16 answers match the evaluated configuration's byte for byte. The Q4_0 build was not published.

## Rebuild it, or swap in a new LoRA

```
python scripts/build_browser_model.py \
    --base D:/hackathon/tools/models/Qwen_Qwen3.5-2B-Q8_0.gguf \
    --lora <new-lora-f16.gguf> \
    --out  D:/hackathon/tools/models/browser/tetrascribe-mini-q6_k.gguf --type Q6_K \
    --app-js docs/run/app.js
```

It merges, quantizes, stops if the file is 2 GiB or larger, prints the size and sha256, writes `<out>.json` and
rewrites `MODEL_SHA256` and `MODEL_BYTES` in `app.js`. Edit `MODEL_LABEL` by hand to name the adapter. Then upload the
file to the path in `MODEL_URL` (the Hugging Face model repository, `browser/tetrascribe-mini-q6_k.gguf`). Visitors who
stored the old file get the new one: their stored copy no longer matches `MODEL_SHA256`.

Why the merge is in Python: llama.cpp's b13304 Windows release has no `llama-export-lora` binary. The script does what
`tools/export-lora/export-lora.cpp` does, step for step, with gguf-py from the same llama.cpp source tree: each base
tensor that has `.lora_a` and `.lora_b` is dequantized to F32, gets `alpha / rank * (B @ A)` added and is written as F16;
every other tensor and all metadata are copied, except the base's `quantize.imatrix.*` keys (they described the base's
own quantization) and with `tetrascribe.build` added (the base and adapter names and sha256). `llama-quantize
--allow-requantize ... <type>` (b13304; `--type`, Q4_0 by default, Q6_K for this file) then writes it; Q4_K_M is tried if Q4_0 fails. A unit test checks the
arithmetic on a small synthetic model.

## Measured

Measured on 17 December 2026 with `tests/browser_model_harness.py`: headless Chrome on a 4-core laptop CPU (Intel Core
i7-10610U), the page served without COOP or COEP headers as GitHub Pages serves it, the model from a second origin with
CORS and Range as Hugging Face serves it, a fresh browser profile.

| | |
|---|---|
| Isolation | the service worker isolated the page: multi-threaded, 4 threads |
| Start to ready | 27.6 seconds after a download from a local server: 8.7 s download, 14.0 s sha256 check (WebCrypto), 4.9 s load |
| Downloads besides the model | 10.9 MB of runtime and page files from the site, 6.7 MB of Pyodide from jsdelivr, 0.13 MB of web fonts |

The page's first three example requests, generated in the page and by llama-server (b13304) on the same file with the
evaluation's settings:

| request | prompt tokens (page, server) | answer tokens | page | llama-server, same CPU | same text | verifier, page and CLI |
|---|---|---|---|---|---|---|
| Alert when anything in pods labeled app=payments connects to 10.0.0.0/8 on port 5432 | 41, 41 | 177 | 80.2 s, 2.5 tokens/s (the first answer, a cold start) | 6.5 tokens/s | byte for byte | agree: passes every layer |
| app=web लेबल वाले पॉड में कोई भी प्रोसेस /etc/passwd पढ़े तो अलर्ट करो | 41, 41 | 189 | 44.8 s, 4.7 tokens/s | 6.5 tokens/s | byte for byte | agree: passes every layer |
| Kill any process in pods labeled app=api that runs /usr/bin/nc | 28, 28 | 142 | 39.5 s, 3.9 tokens/s | 6.8 tokens/s | byte for byte | agree: passes every layer |

The test allows a ranking swap between the two floating point implementations (WebAssembly SIMD in llama.cpp b13358
against x86 in b13304): the same prompt tokens, identical text up to the first difference, and the page's token among
the server's top two there. With this file none was needed. The previous browser model (the first iteration-3 2B, Q4_0)
diverged at token 170 and 213 of two answers, each time at a near tie.

## Tests

```
python -m pytest -q tests/test_browser_model.py
RUN_BROWSER_MODEL=D:/hackathon/tools/models/browser/tetrascribe-mini-q6_k.gguf python -m pytest -q tests/test_browser_model.py -k browser
```

The first runs static checks: `MODEL_URL` is the first constant, the vendored wllama and coi-serviceworker files are
the pinned releases (sha256 of each file), the page loads its runtime from the site only, the generation and load
settings are the evaluation's (read from `run_eval.py` and `cpu_eval.py`), every element the script uses exists, the
streaming SHA-256 agrees with `hashlib`, the merge arithmetic, and no long dashes. The second is the end-to-end check
described in `tests/browser_model_harness.py`: the page on a GitHub-Pages-like server, the model from a second origin,
three example requests compared byte for byte with llama-server, and the page's verifier compared with
`python -m tetrascribe.explain`.

## Limits

- **Accuracy.** Read the answer with its checks. The three examples above pass every layer, but the evaluated 2B is wrong
  on about 15% of headline items and refuses too little. For real use, run the 4B release (README, Colab or llama.cpp).
- **Speed.** About 4 to 5 tokens per second with 4 threads once warm, about two thirds of native llama.cpp on the same
  CPU; an answer takes 40 to 80 seconds. Without isolation (a browser that blocks the service worker) it runs on one thread, about 1.2 tokens
  per second, and the page says so.
- **Memory and storage.** The tab holds the 1.61 GB model in memory; the browser keeps a copy in its private storage
  until "Delete it from this browser" or the browser's site-data settings remove it.
- **What the page loads from elsewhere.** The model from Hugging Face, Pyodide from jsdelivr (as the Studio does) and web
  fonts from Google Fonts. The request and the answer are never sent anywhere.
