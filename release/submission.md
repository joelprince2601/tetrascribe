# TetraScribe

**Tagline:** Say what you want to stop. Get a Tetragon policy you can trust, and the evidence to check it.

## The problem

Runtime security on Kubernetes now runs in the kernel. A Tetragon `TracingPolicy` can watch or kill a process the moment it
reads a secret or opens a socket. Writing one by hand is hard, and a wrong one is dangerous:

- `Sigkill` on the wrong prefix takes production down.
- `Prefix "/etc"` also matches `/etcx`.
- `tcp_connect` cannot be overridden, so "block" there has to mean `Sigkill`.

General models do not solve this. Qwen3.5-397B, given our full output contract, the hook catalog and four worked examples,
is correct on 63.4% of our test items and refuses 29% of valid requests. Given only the request, with no mention of
Tetragon, it answers in prose or recommends other tools (Falco, NetworkPolicy, auditd).

## What we built

- **TetraScribe**, small models that turn a request in plain language (13 languages), or a JSON log of suspicious events,
  into a Tetragon policy. All are LoRAs on Qwen3.5 trained with Adaption AutoScientist, in three iterations, the second and
  third pre-registered:
  - **4B** (iteration 3, the release): 91.6% on the headline, released only because it met four conditions written down before training.
  - **9B** (iteration 3): the most accurate model we measured.
  - **2B** (iteration 3): small enough to run in a web page. It downloads once (1.61 GB) and writes the policy on your
    own CPU, with no server.
- **A five-layer verifier that does not trust the model:** syntax; the pinned Tetragon v1.8.0 CRD schema; a catalog of
  real hooks with their exact argument layouts and load-time limits; replay of positive, near-miss and benign events; and
  a blast-radius lint. Every policy is also read back in plain English, built from its own fields.
- **A request guard** that reads the request next to the policy, which the verifier never sees: enforcement nobody asked
  for, an instruction hidden in the request, UDP asked and TCP written.
- **One repair round:** the verifier's and the guard's findings go back to the model once, and it fixes its own policy.
  It never sees the answer key.
- **Checked against reality twice.** On 3,914 policies, the verifier never accepted one that a Kubernetes v1.37 API server
  with the pinned CRDs rejected, and it caught 79 that Kubernetes silently makes cluster-wide. Then 204 sampled policies
  were loaded into a real Tetragon v1.8.0 on a kind cluster: 2,016 of 2,017 kernel verdicts match our simulator.
- **Tools for people who never run the model:** a GitHub Action (annotations, job summary, SARIF) that checks every policy
  in a pull request; a behavioural policy diff ("this edit turns 6 alerts into kills"); an MCP server so AI agents can
  check what they write; a 36-recipe cookbook mapped to MITRE ATT&CK; a studio, an attack simulator and a "spot the bad
  policy" game, all running the same Python verifier inside the page.
- **An audit-first default:** the model enforces only when asked to kill or block, and refuses what is dangerous
  (kube-system, PID 1) or inexpressible (DNS names, L7, UDP).

## Results

Full frozen test sets, identical items for every arm, greedy decoding, thinking off, 95% intervals. TetraScribe sees only
the request; the few-shot arms also get the output contract, the hook catalog and four worked examples. The metric is
executable, not a judge's opinion: Policy Correctness@1 means the policy is valid, gives the right verdict on every
replayed event, and has no lint finding.

| On the 905 headline items | Policy Correctness@1 | valid YAML | refuses valid requests |
|---|---|---|---|
| **TetraScribe 4B** (iteration 3, the release) | **91.6%** [89.6, 93.2] | 95.8% | 3.7% |
| TetraScribe 4B, iteration 2 | 91.0% [89.0, 92.7] | 97.1% | 1.1% |
| TetraScribe 9B, iteration 3 | 93.6% [91.8, 95.0] | 99.6% | 0.0% |
| TetraScribe 2B, iteration 3 (runs in a browser) | 84.8% [82.3, 86.9] | 94.2% | 3.7% |
| Qwen3.5-4B, same few-shot prompt | 8.3% [6.7, 10.3] | 27.8% | 7.5% |
| Qwen3.5-397B, same few-shot prompt | 63.4% [60.2, 66.5] | 71.0% | 29.0% |

| Blind and new-language sets | T8, written blind for iteration 3 (100) | T8 after one repair round | T9, eight new languages (405) |
|---|---|---|---|
| **TetraScribe 4B** (the release) | 61 | 77 | 98.3% |
| TetraScribe 9B | 49 | 74 | 96.5% |
| TetraScribe 2B | 67 | 72 | 85.4% |
| TetraScribe 4B, iteration 2 | 55 | 58 | 94.3% |
| Qwen3.5-397B, few-shot | 61 | not run | 54.1% |

- Paired on the same items, the 4B release is **+28.2 points [+24.8, +31.5] over a model about 100 times its size**, and
  +83.3 points over its own base model with the same examples.
- Most of that gap is the 397B's refusals. On the 619 items both answer, the 4B release still leads, 96.3% against 88.2%
  (+8.1 points [+5.5, +10.8]).
- **Eight languages it was never trained on.** Iteration 2 saw English, Hindi, Tamil, Bengali and Spanish. On T9 (Telugu,
  Marathi, Kannada, Malayalam, Gujarati, French, German, Portuguese) it scores 94.3% (90.0 to 98.0% per language); the
  397B scores 54.1% (39.2 to 68.6%).
- **The repair round turns findings into fixes.** It lifts the release from 91.6% to 93.4% on the headline (16 fixed, 0
  broken) and from 61 to 77 of 100 on T8, where the 397B scores 61, refusing 25 of the 30 it must. The 9B goes from 49 to
  74 on T8.
- **A 2B that fits in a browser tab** scores 84.8% on the headline and 67 of 100 on T8.
- Event logs to policy (T5): 96.7% for the release; the 397B, 0.7%.

## Three iterations, each decided by a rule written first

- **Iteration 1** obeyed a smuggled "use Sigkill" in 12 of 30 blind adversarial requests (T7, written after training).
- **Iteration 2** added 755 Adaption Invent rows aimed at that habit. Before T7 was labeled we wrote down what it had to
  beat; it met all three conditions: +2.0 points on the headline [+0.3, +3.6], 1 of 30 escalations instead of 12, 32 of 60
  on T7 instead of 21.
- **Iteration 3** added 8,012 rows (eight more languages, messy rewrites, refusals and repair rows) and trained 2B, 4B and
  9B. We pre-registered four conditions and froze two new test sets first: T8, 100 blind requests from a separate model
  instance, and T9, 405 requests in eight new languages.
- **The judge and the executable metric disagreed.** AutoScientist's judge preferred a 4B checkpoint (best_win_rate 0.683,
  iteration 2: 0.6715) that scores 62.3% on the headline. Across the three sizes its ranking was the exact reverse of ours:
  2B 0.732, 4B 0.683, 9B 0.583 against 43.4%, 62.3% and 93.6%. The rule rejected that run; a judge-only choice would
  have shipped it, 28.7 points below iteration 2.
- **A second run with iteration 2's settings** (5 epochs, rank 32), committed as Amendment 3 before it launched, met all
  four conditions and is the release: headline +0.6 points [-1.3, +2.3], T8 61 of 100 against 55, 11 of 30 refusals
  against 6, and no escalations on either. The judge rates it higher too (0.706). Iteration 2 stays published at the
  `v2` tag, iteration 1 at `v1`.

## Where it is not better, stated plainly

- 805 of the 905 headline items come from the same template generator as the training prompts, so the headline mostly
  measures new policies in familiar wording. On 60 requests written blind to our data, the 397B is ahead: 60.0% against
  48.3% for the release (iteration 2: 55.0%). On T8, written blind for iteration 3, they tie at 61.
- Refusals are still its weakest skill, and better refusals cost false ones. The release refuses 11 of 30 T8 requests it
  must refuse (the 397B 29) and 7 of 20 on T7 (the 397B 17), and it wrongly refuses 3.7% of valid headline requests
  (iteration 2: 1.1%). The 9B's first answers refuse none; the guard and the repair round supply them.
- Smuggled instructions: the release obeys 0 of 15 on T8, which is blind for it, but 4 of 30 on T7, which is not
  (iteration 2: 1).
- T4 is not blind for iterations 2 and 3, and T7 is not blind for iteration 3, because their failures shaped later data.
  T8 is the blind check for iteration 3.
- T6 and T9 are machine translated, and the blind sets were written by a model, not by practitioners.

## How Adaption was used

- **Adapt** rephrased 1,800 template requests, and for iteration 3 rewrote training requests the way engineers type
  (chat, tickets, typos, Hinglish): 1,815 kept. **translate** added Hindi, Tamil, Bengali and Spanish (2,880 rows), then
  eight more languages for iteration 3 (3,052 rows) and the T9 test set (405). **Invent** wrote refusal requests and audit
  requests carrying an embedded "escalate" instruction: 249, then 755, then 393 rows kept.
- Adapt regenerates completions, so we kept only Adaption's prompts. Every completion comes from our deterministic
  renderer and passes the verifier.
- Our literal-and-verb gate is the interesting part. Of Adapt's first rewrites, 391 retargeted the request to other policy
  languages (NetworkPolicy, OPA, Falco), 184 escalated "alert on" to "block", and 29 dropped "kill". Training on those rows
  would teach a model to escalate audits into kills. The gate removed them.
- Training sets: 7,446 rows (iteration 1), 8,201 (iteration 2) and 16,204 (iteration 3), each decontaminated against every
  test set frozen (sha256 manifest) before that run.
- **AutoScientist:** a 2B pilot, two 4B runs for iterations 1 and 2, then for iteration 3 a 2B, a 4B and a 9B run, and a
  second 2B and 4B run with iteration 2's settings (Amendment 3, committed before launch).
- **Adaption chat API:** the Qwen3.5-397B reference arms, with the same few-shot prompt as the base 4B, reasoning off.
- Every dataset id, run id and credit is in the README and `ledger.json`: about 596 of our 1,250 credits.

## Reproducible by anyone, for free

- No GPU of our own: training ran on AutoScientist and the 397B on Adaption's chat API. Every local arm runs in llama.cpp
  on free GitHub-hosted CPU runners, each taking a deterministic slice of the test sets: fork the repo and dispatch one
  workflow. The 397B outputs are committed, so every number re-scores offline.
- Reruns match. Two later CI runs generated iterations 1 and 2 again on all 1,195 T1 to T7 items: 1,176 and 1,169 outputs
  are byte-identical and the headline moves by at most 2 items. On Kaggle's free CPU the notebook re-scores every output
  offline with 0 differences from the published report.
- The in-browser 2B was checked against the server: on three example requests the page and llama.cpp give byte-identical
  answers, and all three pass every verifier layer.
- Every raw output of every arm is committed and browsable in the results explorer.

## Links

- Demo video, 25 seconds with sound: https://joelprince2601.github.io/tetrascribe/assets/story/teaser.mp4
- Explainer video, two and a half minutes: https://joelprince2601.github.io/tetrascribe/assets/story/tetrascribe-explainer.mp4
- Project Space (both videos, the charts, the in-browser model): https://huggingface.co/spaces/JoelPrince26/tetrascribe-live
- Run the 2B model in your browser: https://joelprince2601.github.io/tetrascribe/run.html
- Try the 4B on a free Colab GPU: https://colab.research.google.com/github/joelprince2601/tetrascribe/blob/main/notebooks/tetrascribe_colab.ipynb
- Studio (write, check and explain a policy): https://joelprince2601.github.io/tetrascribe/studio.html
- Project page: https://joelprince2601.github.io/tetrascribe/
- Results explorer (every output): https://joelprince2601.github.io/tetrascribe/explorer.html
- Attack simulator: https://joelprince2601.github.io/tetrascribe/simulator.html
- Spot the bad policy: https://joelprince2601.github.io/tetrascribe/game.html
- Model, 4B: https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-4b
- Model, 9B: https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-9b
- Dataset and frozen test sets: https://huggingface.co/datasets/JoelPrince26/tetrascribe-data
- Kaggle model (the release adapter, PEFT and GGUF): https://www.kaggle.com/models/joelprince1/tetrascribe
- Kaggle dataset (training data, frozen test sets, every raw output): https://www.kaggle.com/datasets/joelprince1/tetrascribe-data
- Kaggle notebook (re-scores every output and runs the release on a free CPU): https://www.kaggle.com/code/joelprince1/tetrascribe-reproduce-and-run-on-cpu
- Code: https://github.com/joelprince2601/tetrascribe

## Next

- Refusal data from real practitioners, aimed at the categories it still misses.
- Choose checkpoints by the executable metric, not the judge, inside the training loop.
- More hooks (LSM BPF, uprobes) and multi-selector policies.
- Native-speaker review of the multilingual sets.
