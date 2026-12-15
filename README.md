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
| adapt_pilot | Adapt pilot, prompt rephrase (Blueprint v1) | `5f88088d-dde3-40b2-bc1e-f9fa2493e75b` (source `5385faa9-b10e-40da-88db-fbf0fc13df41`) | `dataset-5f88088d-dde3-40b2-bc1e-f9fa2493e75b-1797318473615` | 1.0 / 1.0 |
| adapt_pilot2 | Adapt pilot, Blueprint v2 test (kept v1) | `78e14abf-1832-45d4-87ce-2cab52701944` (source `a2c37dac-a58d-43ec-b908-d8b4c68c1544`) | `dataset-78e14abf-1832-45d4-87ce-2cab52701944-1797321654546` | 1.0 / 1.0 |
| adapt | Adapt, prompt rephrase with Blueprint v1 | `039187b5-004c-4ab0-ae95-0f2513f13b54` (source `6210ebfc-3909-44f2-ac3c-6f99dd4be410`) | `dataset-039187b5-004c-4ab0-ae95-0f2513f13b54-1797325248394` | 18.0 / 18.0 |
| expand_pilot | translate pilot | `b8a2b76e-a8f0-4eed-84c3-f957be6a963e` (source `2200b67b-5011-4bca-b238-280380be7b35`) |  | 3.0 / 3.0 |
| expand | translate (Expand) hi, ta, bn, es | `47ed442d-2002-4a6f-be62-1a11beec224c` (source `0917b7f9-37df-4f23-87bc-19316c8da6f5`) |  | 29.0 / 29.0 |
| invent_pilot | Invent pilot, refusals | `e5dc1165-31f8-45e6-852d-31b72d66d951` |  | 6.0 / 6.0 |
| invent | Invent, refusal slice | `f6cf573f-f30d-4941-98fd-2e841893407a` |  | 30.0 / 30.0 |
| t6 | translate, T6 test set | `233e3037-bc2f-4361-8c82-4ee1d2d16200` (source `69034557-98b1-447f-8423-34e8d9f8e3d9`) |  | 2.0 / 2.0 |
| autoscientist_pilot | AutoScientist 2B pilot, cancelled (launched with 6,348 general rows by a row-count bug; no refund) | `351907fa-4e45-47c6-8b4c-7e34c874f9f5` | `ea8e3adc-7313-4c42-be44-147076110cd4` | no estimate API / 64.0 |
| autoscientist_pilot2 | AutoScientist SFT pilot, Qwen3.5-2B, 998 rows | `6277d63d-4dab-43e8-bbd6-500ead58fab6` | `cfab03ef-d23f-4e3f-ba42-0b159cc7bf77` | no estimate API / 3.41 |
| autoscientist | AutoScientist SFT main run, Qwen3.5-4B, 7,446 rows | `b3219cdb-a777-4f3f-b4bf-6dd6b808e1fc` | `c6f2298d-b1b3-41be-9609-4092eb3b459b` | no estimate API / 19.0 |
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
