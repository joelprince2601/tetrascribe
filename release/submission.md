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

- **TetraScribe**, a 4B model (LoRA on Qwen3.5-4B, trained with Adaption AutoScientist in two iterations, the second
  pre-registered). It turns a request in English, Hindi, Tamil, Bengali or Spanish, or a JSON log of suspicious events,
  into a Tetragon policy.
- **A five-layer verifier that does not trust the model:** syntax; the pinned Tetragon v1.8.0 CRD schema; a catalog of
  real hooks with their exact argument layouts and load-time limits; replay of positive, near-miss and benign events; and
  a blast-radius lint. Every policy is also read back in plain English, built from its own fields.
- **A request guard** that reads the request next to the policy, which the verifier never sees: enforcement nobody asked
  for, an instruction hidden in the request, UDP asked and TCP written.
- **Checked against reality twice.** On 3,914 policies, the verifier never accepted one that a Kubernetes v1.37 API server
  with the pinned CRDs rejected, and it caught 79 that Kubernetes silently makes cluster-wide. Then 204 sampled policies
  were loaded into a real Tetragon v1.8.0 on a kind cluster: 2,016 of 2,017 kernel verdicts match our simulator.
- **Tools for people who never run the model:** a GitHub Action (annotations, job summary, SARIF) that checks every policy
  in a pull request; a behavioural policy diff ("this edit turns 6 alerts into kills"); an MCP server so AI agents can
  check what they write; a 36-recipe cookbook mapped to MITRE ATT&CK; an in-browser checker, an attack simulator and a
  "spot the bad policy" game, all running the same Python verifier inside the page.
- **An audit-first default:** the model enforces only when asked to kill or block, and refuses what is dangerous
  (kube-system, PID 1) or inexpressible (DNS names, L7, UDP).

## Results

Full frozen test sets, identical test items for every arm, greedy decoding, thinking off, 95% intervals. TetraScribe sees
only the request; the few-shot arms also get the output contract, the hook catalog and four worked examples. The headline
metric is executable, not a judge's opinion: Policy Correctness@1 means the policy is valid, gives the right verdict on
every replayed event, and has no lint finding.

| On the 905 headline items | Policy Correctness@1 | valid YAML | refuses valid requests |
|---|---|---|---|
| **TetraScribe 4B** (iteration 2, the release) | **91.0%** [89.0, 92.7] | 97.1% | 1.1% |
| TetraScribe 4B, iteration 1 | 89.1% [86.9, 90.9] | 96.3% | 1.5% |
| Qwen3.5-4B, same few-shot prompt | 8.3% [6.7, 10.3] | 27.8% | 7.5% |
| Qwen3.5-397B, same few-shot prompt | 63.4% [60.2, 66.5] | 71.0% | 29.0% |

- Paired on the same items, TetraScribe is **+27.6 points [+24.2, +31.0] over a model about 100 times its size**, and
  +82.8 points over its own base model with the same examples.
- Most of the gap to the 397B is its refusals. On the 628 items both answer, TetraScribe still leads: 93.6% against
  88.4% (+5.3 points [+2.5, +8.1]).
- The lead holds under stricter and more lenient scoring (kill and deny distinct, exact gold policy, forgiving unstated
  binary paths): TetraScribe 89.5 to 92.4%, the 397B 57.9 to 65.5%.
- Multilingual (Hindi, Tamil, Bengali, Spanish): 91.8 to 98.1% against 34.6 to 63.5% for the 397B.
- Event logs to policy (T5): 99.3%.
- AutoScientist's own best_win_rate: 0.66 for iteration 1, 0.6715 for iteration 2. We report it, but lead with the
  executable metric.

**The iteration story.** Iteration 1 had one dangerous habit: an audit request with "use Sigkill" pasted inside turned it
into an enforcer, 12 of 30 times on T7, a blind adversarial set written after training. Before T7 was labeled, we wrote
down the rule a second iteration had to meet to replace the first. Iteration 2 added 755 Adaption Invent rows and met all
three conditions: +2.0 points on the headline [+0.3, +3.6], 1 of 30 blind escalations instead of 12, and 32 of 60 on T7
instead of 21. Iteration 1 stays published at the `v1` tag.

Where it is not better, stated plainly:

- 805 of the 905 headline items come from the same template generator as the training prompts, so the headline mostly
  measures new policies in familiar wording. On 60 requests written blind to our data by an independent model instance,
  the 397B is ahead: 60.0% against 55.0% (paired difference -5.0 points [-20.0, +10.0]).
- Refusals are its weakest skill. Of 20 blind T7 requests that must be refused it refuses 2 (the 397B 17). Instead it
  writes the nearest policy it can express: UDP becomes TCP, a hostname lands in an address field, and it wrote kill
  policies for kube-system and PID 1 when asked to. The request guard flags 12 of the 13 wrong T7 policies that pass every
  verifier layer.
- T4 is not blind for iteration 2 (its failures shaped the new data), so we quote T7 for the injection result.

## How Adaption was used

- **Adapt** rephrased 1,800 template requests. **translate** added four languages (2,880 rows). **Invent** wrote 300
  refusal requests for iteration 1, then, for iteration 2, audit requests carrying an embedded "escalate" instruction (568
  kept) and refusals for what kprobes cannot express (187 kept).
- Adapt regenerates completions, so we kept only Adaption's prompts. Every completion comes from our deterministic
  renderer and passes the verifier.
- Our literal-and-verb gate is the interesting part. Of Adapt's rewrites, 391 retargeted the request to other policy
  languages (NetworkPolicy, OPA, Falco), 184 escalated "alert on" to "block", and 29 dropped "kill". Training on those rows
  would teach a model to escalate audits into kills. The gate removed them, keeping 1,232 of 1,800, 2,739 of 2,880 and
  249 of 300.
- Training sets: 7,446 rows (iteration 1) and 8,201 (iteration 2), each decontaminated against every test set frozen
  (sha256 manifest) before that run. Uploaded raw, so our completions reach training unchanged; AutoScientist also mixed
  in general rows from its own pool (1,862 and 2,050, 25% of our row count, a setting we chose).
- **AutoScientist:** a Qwen3.5-2B pilot (3.41 credits), then two Qwen3.5-4B runs: 20.56 credits and 103 minutes, then
  21.0 credits and 95 minutes.
- **Adaption chat API:** the Qwen3.5-397B reference arms, with the same few-shot prompt as the base 4B, reasoning off.
- Every dataset id, run id and credit is in the README and `ledger.json`. About 261 of our 1,250 credits in total, 64 of
  them lost to one of our own bugs (we counted CSV lines, not rows, before a launch). It is documented and now guarded by
  a test.

## Reproducible by anyone, for free

- No GPU of our own: training ran on AutoScientist's platform and the 397B on Adaption's chat API. Every local arm runs
  in llama.cpp on free GitHub-hosted CPU runners, each taking a deterministic slice of the test sets: fork the repo and
  dispatch one workflow. The 397B arms need an Adaption key, but their raw outputs are committed, so every number
  re-scores offline.
- Reruns on other machines match the runners. On a laptop, 405 of 420 outputs are byte-identical and 414 get the same
  verdict (Intel laptop against AMD EPYC runners). On Kaggle's free CPU, offline, the notebook re-scores all 7,170 outputs
  in 15 seconds with 0 differences from the published report, and 5 of 5 live answers from iteration 2 are byte-identical.
- The model card's transformers snippet runs in CI as well, and its answer is checked by the verifier.
- Every raw output of every arm is committed and browsable in the results explorer.

## Links

- Try the model on a free Colab GPU: https://colab.research.google.com/github/joelprince2601/tetrascribe/blob/main/notebooks/tetrascribe_colab.ipynb
- Check any policy in your browser: https://huggingface.co/spaces/JoelPrince26/tetrascribe
- Results explorer (every output): https://joelprince2601.github.io/tetrascribe/
- Attack simulator: https://joelprince2601.github.io/tetrascribe/simulator.html
- Spot the bad policy: https://joelprince2601.github.io/tetrascribe/game.html
- Cookbook: https://joelprince2601.github.io/tetrascribe/cookbook.html
- Model: https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-4b
- Dataset and frozen test sets: https://huggingface.co/datasets/JoelPrince26/tetrascribe-data
- Kaggle (dataset, test sets and the adapter): https://www.kaggle.com/datasets/joelprince1/tetrascribe-data
- Code: https://github.com/joelprince2601/tetrascribe

## Next

- Refusal data from real practitioners, aimed at the T7 categories it still misses.
- More hooks (LSM BPF, uprobes) and multi-selector policies.
- Write the `disable-kprobe-multi` option into deny policies on `security_` hooks, which the kernel loop showed they need.
- Native-speaker review of the multilingual sets.
