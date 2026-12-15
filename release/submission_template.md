# TetraScribe: security intent to verified Tetragon policy

## The problem
Runtime security on Kubernetes now runs in the kernel: a Tetragon `TracingPolicy` can watch or kill a process the moment
it reads a secret or opens a socket. Writing one is hard, and a wrong one is dangerous:
- `Sigkill` on the wrong prefix takes production down.
- `Prefix "/etc"` also matches `/etcx`.
- `tcp_connect` cannot be overridden, so "block" there has to mean `Sigkill`.

General models are not safe here. Qwen3.5-397B, given our full output contract and four worked examples, is correct on
only {FRONTIER}% of our test items and refuses {FRONTIER_FR}% of valid requests. Without the examples it never produces a
usable Tetragon policy: it answers in prose or recommends other tools (Falco, NetworkPolicy, auditd).

## What we built
- TetraScribe, a 4B model (LoRA on Qwen3.5-4B, trained with Adaption AutoScientist). It turns a request in English, Hindi, Tamil, Bengali or Spanish, or a JSON log of suspicious events, into a Tetragon policy.
- A five-layer verifier that does not trust the model:
  1. syntax;
  2. the pinned Tetragon CRD schema;
  3. a catalog of real hooks;
  4. replay of positive, near-miss and benign events;
  5. a blast-radius lint.
- An audit-first default: the model enforces only when asked to kill or block, and refuses what is dangerous (kube-system, PID 1) or inexpressible (DNS, L7, UDP).

## Results (same items, greedy, thinking off, 95% intervals)
Policy Correctness@1 means valid, right verdict on every replayed event, and no lint finding. On the headline sets:
- **TetraScribe 4B: {TUNED}%**
- Qwen3.5-4B with a strong few-shot prompt: {BASE_FS}%
- Qwen3.5-397B with the same prompt: {FRONTIER}%

Other results:
- On 60 requests written blind to our data by an independent model instance: TetraScribe {T3B}%, the 397B {T3B_FRONTIER}%.
- Unsafe policies: {UNSAFE}%.
- Refusal F1 on the safety set: {REFUSAL_F1}.
- AutoScientist best_win_rate: {WIN_RATE}.

## How Adaption was used
- **Adapt** rephrased 1,800 template requests. **translate** added 4 languages (2,880 rows). **Invent** wrote 300 refusal requests.
- Adapt regenerates completions, so we kept only Adaption's prompts. Every completion comes from our deterministic renderer and passes the verifier.
- Our literal-and-verb gate is the interesting part. Of Adapt's rewrites:
  - 391 retargeted the request to other policy languages (NetworkPolicy, OPA, Falco);
  - 184 escalated "alert on" to "block";
  - 29 dropped "kill".

  Training on those rows would teach a model to escalate audits into kills. The gate removed them, keeping 1,232 of 1,800, 2,739 of 2,880 and 249 of 300.
- Final set: 7,446 rows, decontaminated against six test sets frozen before training.
- AutoScientist: a Qwen3.5-2B pilot, then a Qwen3.5-4B main run with 3 iterations.
- Every dataset and run id, and every credit, is in the README and ledger.json.

## Honest notes
- No GPU was available. Local arms ran on a laptop CPU in llama.cpp (Q4_0 base plus our LoRA as a GGUF adapter), on 420 items stratified and committed before any model ran.
- The base zero-shot arm ran on a pre-registered 60-item subset.
- One of our own bugs cost 64 credits. We counted CSV lines, not rows, and a pilot launched with 6,348 augmentation rows. It is documented and now guarded by a test.

## Links
- Live demo (CPU): https://huggingface.co/spaces/JoelPrince26/tetrascribe
- Results explorer: https://joelprince2601.github.io/tetrascribe/
- Model: https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-4b
- Dataset: https://huggingface.co/datasets/JoelPrince26/tetrascribe-data
- Kaggle: https://www.kaggle.com/datasets/joelprince1/tetrascribe-data and https://www.kaggle.com/models/joelprince1/tetrascribe
- Code: https://github.com/joelprince2601/tetrascribe

## Next
- More hooks (LSM BPF, uprobes) and multi-selector policies.
- Kernel-in-the-loop validation on a kind cluster.
- Native-speaker review of the multilingual sets.
