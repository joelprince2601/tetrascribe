# TetraScribe

Plain-English security intent in, verified Tetragon `TracingPolicy` out.

TetraScribe is a small open-weights model (LoRA on `Qwen/Qwen3.5-4B`, trained with Adaption AutoScientist) that turns a
request such as "kill anything in app=db pods that writes under /etc" (in English, Hindi, Tamil, Bengali or Spanish), or a
short JSON log of suspicious runtime events, into a Tetragon TracingPolicy for eBPF-based Kubernetes runtime security. It is
audit-first, refuses dangerous or vague requests, and every output goes through a five-layer verifier before anyone applies it.

The headline metric is executable: does the policy do what the intent says, and nothing else, on replayed event traces.
It is not a judge model's opinion.

## Why this is hard

Runtime enforcement is where a wrong rule takes production down. A `Sigkill` on the wrong prefix kills every process that
touches `/etc`; `Prefix "/etc"` also matches `/etcx`; `tcp_connect` cannot be overridden; `Override` needs particular kernels.
TetraScribe encodes that knowledge in three places: the training data (correct by construction), the model, and a verifier
that does not trust the model.

## The verifier

`tetrascribe --file policy.yaml` or `from tetrascribe.verify import verify_text`

1. Syntax: one YAML document, `cilium.io/v1alpha1`, `TracingPolicy` or `TracingPolicyNamespaced`, DNS-1123 name.
2. Schema: the pinned Tetragon v1.8.0 CRD `openAPIV3Schema`, converted to strict JSON Schema (unknown fields fail).
3. Catalog: only hooks with an upstream example, with their exact argument layouts and allowed operators and actions.
4. Behavior: replays positive, near-miss and benign events through a simulator of the selector language and compares verdicts (`none`, `alert`, `block`).
5. Lint: blast radius and audit-first (enforcement on kube-system, PID 1, kubelet or runtime binaries, whole system directories without scope, unscoped allowlists, `0.0.0.0/0`, `Override` on hooks that cannot be overridden).

Simulator assumptions: one selector per hook in generated policies and first match wins when there are several, plain
string prefix and suffix tests (as Tetragon does), CIDR and port matching, pod labels and namespaces. It is a model of the
policy language, not of the kernel: no TOCTOU, no rate limits, no kernel version effects.

## Data pipeline

```
IR sampler -> deterministic renderer -> verifier gate -> seed rows (template English intents, event logs, refusals)
   -> Adaption Adapt (prompt rephrase, Blueprint rules)   -> prompt gate -> adapted English rows
   -> Adaption translate (hi, ta, bn, es)                 -> prompt gate -> multilingual rows
   -> Adaption Invent (refusal and ambiguity requests)    -> refusal gate -> refusal rows
merge, dedupe, decontaminate, freeze -> raw upload -> AutoScientist SFT -> checkpoint -> eval on frozen T1 to T6
```

Adapt regenerates the completion on every row it processes. We use only the rephrased and translated PROMPTS from Adaption.
Every completion in the training table comes from our deterministic renderer and passes the verifier gate. A rewritten
prompt is kept only if every path, binary, IP, CIDR, port, label and namespace survives and the verb still means the same
action (audit stays audit, kill stays kill, block stays block). The final table is uploaded with `processing_mode="raw"`, so
AutoScientist trains on exactly our completions.

### Adaption proof of use

<!-- ADAPTION_IDS -->
| stage | what | Adaption dataset id | run id | credits (estimate / actual) |
|---|---|---|---|---|
| (no Adaption stage has run yet) | | | | |
<!-- /ADAPTION_IDS -->

Blueprint rules: [release/blueprint_rules.md](release/blueprint_rules.md). Visualize steps and screenshots:
[release/visualize_questions.md](release/visualize_questions.md).

## Results

Results are reported per base model and never mixed: `release/eval_<model>.md`. Final model: `qwen3.5-4b`.
Pilot and fallback model: `qwen3.5-2b`. Every arm is evaluated with the Qwen thinking mode turned off.

## Reproduce

```bash
python -m venv .venv && .venv/bin/pip install -e ".[adaption,dev]"
make test                 # unit tests, render and parse-back round trip
make data                 # frozen eval sets + gated, decontaminated seed data
python -m tetrascribe.adaption_pipeline.run --stage adapt --max-rows 60   # pilot, estimate first
python -m tetrascribe.adaption_pipeline.run --stage merge
python -m tetrascribe.freeze
make eval report release
```

On Windows without `make`, run the `python -m ...` commands from the Makefile directly. Seeds are fixed. Tetragon is pinned
in [third_party/PINNED.md](third_party/PINNED.md); credit use is in `ledger.json` and every run in `runs.jsonl`.

## Safety notes

- Audit first: enforcement only when the request asks to kill, block, deny or prevent. Review before applying.
- `Override` needs `CONFIG_BPF_KPROBE_OVERRIDE=y`, works on syscalls and `ALLOW_ERROR_INJECTION` functions, and on `security_` hooks only from kernel 5.7.
- Tetragon documents TOCTOU risks for low-level hooks.
- Not for unattended production enforcement.

## License

Code: Apache-2.0. Data: synthetic, CC-BY-4.0. Tetragon CRDs and examples in `third_party/` are Apache-2.0. The base model
`Qwen/Qwen3.5-4B` and the released adapter are Apache-2.0.
