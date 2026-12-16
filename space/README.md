---
title: TetraScribe live
colorFrom: red
colorTo: gray
sdk: docker
app_port: 7860
license: apache-2.0
short_description: Type a security request, get a checked Tetragon policy
models:
  - JoelPrince26/tetrascribe-qwen3.5-4b
  - bartowski/Qwen_Qwen3.5-4B-GGUF
tags: [security, kubernetes, ebpf, tetragon]
---

# TetraScribe live

Type a runtime-security request in English, Hindi, Tamil, Bengali or Spanish, or paste a short JSON event log. The
released TetraScribe model writes a Tetragon `TracingPolicy` on this Space's CPU while you watch the tokens arrive.
Then the answer is checked:

- the five verifier layers: syntax, the Tetragon v1.8.0 CRD schema, the hook catalog, an event replay and a
  blast-radius lint;
- a plain-English read-back, built from the policy's own fields;
- the request guard, which compares the policy with what you asked for and lists where they disagree.

From the result you can copy the YAML, open it in the TetraScribe Studio, or ask for one repair round: the model gets
the request, its draft and the findings, and its new answer goes through the same checks, with a diff against the draft.

Treat every answer as a draft. Apply it in audit mode and review it before enforcing anything.

## What runs here

- **Model.** `Qwen_Qwen3.5-4B-Q4_0.gguf` from `bartowski/Qwen_Qwen3.5-4B-GGUF` (sha256 `3e977de3...0677a49b`) with the
  TetraScribe LoRA as a GGUF adapter, `gguf/tetrascribe-lora-f16.gguf` from `JoelPrince26/tetrascribe-qwen3.5-4b` at
  commit `55aae7c6` (sha256 `38974276...f144851a`, iteration 2). Both are downloaded when the container starts (2.9 GB)
  and their sha256 is checked; on a mismatch the model does not start and the page says why.
- **Server.** llama.cpp `b13304`, the Linux x64 CPU build that the CPU evaluation uses (`.github/workflows/eval.yml`),
  checked against the sha256 GitHub publishes for it. The evaluation's settings: the request alone as the user turn,
  greedy decoding (temperature 0, top-k 1), thinking off, `-ub 64 -cms 32`, at most 700 new tokens. One slot, listening
  on 127.0.0.1 only, so requests are answered one at a time.
- **Checks.** The `tetrascribe` package installed from GitHub at the commit in the `TETRASCRIBE_REF` build argument.

## Speed

On the free CPU tier (2 vCPUs) expect about a minute per answer, plus the time of any requests ahead of you; the page
shows your place in line and, once this Space has timed its own answers, their average.

Measured end to end (request sent to checked answer received), not on the Space but on a laptop: Intel Core i7-10610U,
llama-server limited to 2 threads to match the Space's 2 vCPUs, the same model files (same sha256), `boot.py` and
`app.py` as in the container, one request at a time.

| request | tokens | first token | end to end | verdict |
|---|---|---|---|---|
| Alert on any read of /etc/shadow in pods labeled app=web. | 188 | 3.6 s | 55.9 s | passes every layer, guard clear |
| app=api पॉड्स में /etc/passwd पढ़ने पर अलर्ट करें। (Hindi) | 189 | 4.9 s | 56.2 s | passes every layer, guard clear |
| Bloquea las conexiones TCP salientes al puerto 6443 desde pods con app=ci. (Spanish) | 145 | 7.1 s | 49.6 s | passes every layer, guard clear |

That is 3.0 to 3.4 tokens per second; the checks took under 0.05 s per answer. Other runs in the same session:

- Two requests sent at once from two addresses (the Tamil and Bengali examples): the first was answered in 61.8 s; the
  second was told it was number 1 in line, with an estimate that counted down from 56 s, started after 61.0 s and was
  answered after 107.3 s.
- A refusal ("Block DNS lookups to evil.example.com.") took 14.5 s: 35 tokens.
- While other programs kept every CPU of the machine busy, generation slowed to 1.3 to 1.4 tokens per second: an event
  log (134 prompt tokens) took 149.9 s for 190 tokens, a repair round (356 prompt tokens) 144.7 s for 197 tokens. A
  shared CPU can do the same here.
- That repair round was given a draft that killed when the request only asked for an alert, with the guard's finding.
  The repaired answer failed the CRD schema, the hook catalog and the blast-radius lint (it used `Override` on
  `tcp_connect`), and the page said so. A repair answer is a new draft, not a fix: check it like any other.

Long requests wait longer for their first token, because the model reads the whole request first. In a later run on
the same laptop, again with every CPU busy with other programs, llama-server read a short prompt at 3.8 tokens per
second, and a 1,970-character Hindi request (881 prompt tokens, near the 2,000-character limit) had no token after
3 minutes. The app stopped it with "The model took too long", and llama-server dropped the task. While a request is
being read, the stream sends a comment every 15 s and the request keeps its turn. Shorter requests are faster.

## Limits

Per address: 10 answers (generate or repair) per 30 minutes, 60 checks per minute, one request in line at a time.
Requests up to 2,000 characters, policies up to 32 KB, at most 12 requests waiting. All are environment variables in
`app.py` (`GEN_LIMIT`, `GEN_WINDOW_SECONDS`, `LIGHT_LIMIT`, `MAX_REQUEST_CHARS`, `MAX_POLICY_BYTES`, `QUEUE_MAX_WAITING`).

## API

JSON in, JSON out. `/api/generate` and `/api/repair` answer with server-sent events: `queue` (your position and an
estimate), `start`, one `token` per piece of text, then `result` (the checked answer) or `error`. Cross-origin calls are
allowed from `https://joelprince2601.github.io`.

| endpoint | body | answer |
|---|---|---|
| `GET /api/health` | | model state (starting, ready, failed), queue, limits, model provenance |
| `POST /api/generate` | `{"request"}` | event stream, then the policy with layers, findings, read-back, replay and guard |
| `POST /api/repair` | `{"request", "policy"}` | one repair round, the same event stream, plus the findings used and a diff against the draft |
| `POST /api/verify` | `{"policy", "request"}` (request optional) | the same checks without the model |
| `POST /api/guard` | `{"request", "policy"}` | the request guard's report |
| `POST /api/readback` | `{"policy"}` | the policy restated in English |
| `POST /api/diff` | `{"old", "new"}` | what changes between two policies, replayed on events |

```bash
curl -N -X POST https://joelprince26-tetrascribe-live.hf.space/api/generate \
  -H 'Content-Type: application/json' -d '{"request": "Alert on any read of /etc/shadow in pods labeled app=web."}'
```

## Privacy

Requests are answered and checked, then forgotten: nothing is written to disk. The app's log keeps only the request's
length, timings, the token count and the verdict, and llama-server's log only token counts and timings. Addresses are
held in memory for the rate limits and the line, and dropped within a minute after their limit window has passed.

## Run it without Docker

With the repository checked out and installed (`pip install -e . fastapi uvicorn httpx huggingface_hub`), a llama.cpp
b13304 `llama-server` and the two model files:

```bash
cd space
BASE_PATH=/path/Qwen_Qwen3.5-4B-Q4_0.gguf LORA_PATH=/path/tetrascribe-lora-f16.gguf \
  LLAMA_SERVER=/path/llama-server LLAMA_PORT=8081 BOOT_STATE=/tmp/ts_boot.json python boot.py &
TRUSTED_PROXY_HOPS=0 LLAMA_PORT=8081 BOOT_STATE=/tmp/ts_boot.json python -m uvicorn app:app --port 7860
```

`TRUSTED_PROXY_HOPS` is how many proxies in front of the app append to `X-Forwarded-For` (default 1, for one proxy).
With no proxy, set it to 0: otherwise a client can name any address in that header and get around the per-address
limits.

Code, data and the full evaluation: https://github.com/joelprince2601/tetrascribe
