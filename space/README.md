---
title: TetraScribe
emoji: 🛡️
colorFrom: indigo
colorTo: green
sdk: docker
app_port: 7860
license: apache-2.0
short_description: Security intent to verified Tetragon policy, on CPU
---

# TetraScribe live demo

Type a runtime-security request (English, Hindi, Tamil, Bengali or Spanish) or paste a JSON event log. A 4B model
(Qwen3.5-4B + TetraScribe LoRA, trained with Adaption AutoScientist) writes a Tetragon `TracingPolicy` on this Space's
CPU through llama.cpp. The answer is then checked by the TetraScribe verifier (syntax, pinned Tetragon CRD schema, hook
catalog, blast-radius lint), read back in plain English, and replayed on sample events.

The Space runs the Q4_K_M base GGUF for speed; the published evaluation used Q8_0. Generation takes about a minute on
the free CPU tier. Audit-first, review before applying, not for unattended production enforcement.

Code, data and evaluation: https://github.com/joelprince2601/tetrascribe
