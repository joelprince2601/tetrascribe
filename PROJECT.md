# TetraScribe: Intent-to-Enforcement Policy Model

Entry for the Adaptive Intelligence Challenge (Adaption x HackCulture).
Owner: Joel. Today is Mon 14 Dec 2026. Final submission closes Thu 17 Dec 2026, 23:59 IST. Entries cannot be edited after submitting. Target submit: Wed 16 Dec evening IST.

---

## 0. READ FIRST (instructions for Claude Code)

You are building this whole project end to end with Joel. This file is the source of truth. Follow it, but where it says VERIFY, read the linked official docs or upstream repo and correct this file before coding against it.

Operating rules:

1. Work in a new git repo `tetrascribe/`. Commit after every milestone. Never commit secrets. Keep `ADAPTION_API_KEY`, `HF_TOKEN`, Kaggle credentials in `.env` (gitignored).
2. Credits are finite: 1,000 + 250 Adaption credits, no top-ups. Every credit-consuming call must go through one wrapper that (a) calls the estimate first where the API supports `estimate=True`, (b) refuses to run if the estimate exceeds the remaining budget in `ledger.json`, (c) logs dataset_id, run_id, estimated and actual credits. Always pilot on 50 to 100 rows before a full run.
3. The test sets are sacred. Never train on them. Run the decontamination check (section 9.4) before every upload.
4. No em dashes anywhere in prose you write for Joel (README, model card, LinkedIn text, commit messages). Use commas, colons or plain hyphens.
5. Everything must be reproducible with one command per stage (`make data`, `make eval`, `make release`).
6. Time box: if a stage is not working after 90 minutes, apply the cut lines in section 13 instead of debugging forever.
7. Do not use any data from Joel's employer. All data in this project is synthetic or from public Apache-2.0 upstream examples.

First actions, in order:
1. Create the repo skeleton (section 4).
2. `git clone https://github.com/cilium/tetragon` into `third_party/tetragon` at a pinned release tag. Extract the CRD, `examples/tracingpolicy/`, and the docs. Pin the tag in `third_party/PINNED.md`.
3. Read these Adaption docs fully and fix section 6 where needed: Adaptive Data quickstart, Create a dataset, Invent a dataset, Select columns to adapt, Expand your data, Configure Adaptive Data, Evaluate dataset quality, AutoScientist overview, Data augmentation, Running AutoScientist, Supported models, Hyperparameters, Download the model, Run on non-adapted data. All under https://docs.adaptionlabs.ai/ .
4. Build the verifier (section 8) BEFORE generating any data. The verifier defines what "correct" means.
5. Tell Joel the moment you need something from him (API keys, hand-written test intents, running the Visualize UI steps, GPU access).

---

## 1. One-paragraph pitch

TetraScribe is an open-weights small language model that turns a plain-English (or Hindi, Tamil, Bengali, Spanish) security intent, or a short log of suspicious runtime events, into a valid Tetragon TracingPolicy for eBPF-based Kubernetes runtime security. It is audit-first by default, refuses dangerous or underspecified requests, and ships with a verifier that parses, schema-checks, lints blast radius, and replays event traces against the policy before anyone applies it. Every training row is verifier-gated, so the dataset is correct by construction, and the headline metric is executable (does the policy do what the intent says, and nothing else), not a judge model's opinion.

Why this is hard to copy in three days: it needs (a) real knowledge of eBPF policy semantics, (b) a verifier plus behavior simulator, and (c) a gated data pipeline. Most entries will fine-tune a chatbot for a language or a document domain. This is a structured-output, safety-critical task with an objective score.

## 2. Judging map (from the HackCulture rules page)

| Official criterion | What we deliver |
|---|---|
| Measurable performance improvement over baseline | Same held-out sets, same decoding, three arms: base zero-shot, base few-shot with schema, tuned model. Report valid-rate, behavior accuracy, over-block rate, with 95 percent Wilson intervals. |
| Quality and originality of the adapted training dataset | Verifier-gated synthetic data, compositional held-out split, multilingual intents, refusal slice, zero train/test overlap proof. |
| Real-world applicability and impact | Runtime enforcement is where mistakes take down production. Model is audit-first and has a blast-radius lint. Works as a "propose, verify, then apply" CLI. |
| Technical implementation and use of Adaptive Data, AutoScientist and Visualize | Adapt (prompt rephrase), Expand (multilingual), Invent (refusal slice), Blueprint rules (safety and tone), AutoScientist SFT, Visualize before and after on dataset and on eval failures. |
| Open release quality and submission on Kaggle and HF | Model card, dataset card, reproducible scripts, eval tables, both hubs, GitHub repo. |

Bar set by public entries already visible: at least one participant has published a full pipeline with Expand, Visualize before and after charts, 100 percent synthetic data, zero train/test overlap and an Apache-2.0 release. Matching that evidence trail is the minimum. Our edge is the executable verifier and safety behavior.

## 3. Verified facts (from research, 14 Dec 2026)

### 3.1 Challenge
- Online, individual. Registration page: https://hackculture.io/hackathons/adaptive-intelligence-challenge
- Required workflow: Adaptive Data (Forge, Blueprint, Expand, Invent a Dataset) -> AutoScientist -> Visualize -> release open weights on Hugging Face AND Kaggle with model card, documentation, reproducible results.
- Final submission (10 to 17 Dec): idea description, Kaggle and Hugging Face links, project repository, supporting resources. Judging 18 to 19 Dec, top 10 announced 19 Dec, winners 21 Dec.
- Weekly challenges are separate: winners by Adaption token usage plus a LinkedIn post. Cheap bonus, do the post.
- Prizes: Rs 1.5L / 1L / 50K cash, plus matching credits. About 2,900 registrations.
- The page does not publish hidden test-set details. In earlier Adaption challenges the primary criterion was percentage improvement over a baseline on Adaption's own held-out set, so ALSO report AutoScientist's own `best_win_rate`, but do not rely on it for our story.

### 3.2 Adaption SDK and API (from docs.adaptionlabs.ai quickstarts)
- Install: `pip install "adaption>=0.9.0"` (download behavior needs 0.9.0 or newer; AutoScientist needs 0.7.0 or newer).
- Auth: `from adaption import Adaption; client = Adaption()` reads `ADAPTION_API_KEY` (looks like `pt_live_...`). Keys: https://adaptionlabs.ai/app/settings?tab=api_keys . API base: https://api.prod.adaptionlabs.ai
- Ingest: `client.datasets.upload_file("x.csv")` (csv, json, jsonl, parquet) or `client.datasets.create(source={"url": ..., "files": [...]})` for Hugging Face or Kaggle (Kaggle creds must be registered in Adaption settings). Ingest is async: poll `client.datasets.get_status(dataset_id)` until `row_count` is not None.
- Raw (training-ready) upload, no adaptation: `client.datasets.upload_file("training_data.csv", processing_mode="raw", column_mapping={"prompt": "instruction", "completion": "response"})`.
- Adapt: `client.datasets.adapt(dataset_id, column_mapping={"prompt":..., "completion":..., "context":[...]}, job_specification={"max_rows": N}, estimate=True)` returns `estimated_credits_consumed`; drop `estimate=True` to run. Then `client.datasets.wait_for_completion(dataset_id, timeout=3600)`.
- Download: `client.datasets.download(dataset_id, file_format="parquet")`. Parquet returns a gzipped tar of shards, extract first. `.write_to_file(path)` or `with client.datasets.with_streaming_response.download(...) as r: r.stream_to_file(path)`.
- Other dataset methods in the API reference (signatures NOT read yet, VERIFY): `invent`, `invent_domains`, `augment`, `translate`, `localize`, `extend_trajectories`, `get_evaluation`, `publish`, `combine`, `custom_evals`.
- AutoScientist: `client.autoscientist.create(dataset_id=..., model=..., augmentation_domain_rows=..., augmentation_general_rows=..., hyperparams={...})`, then `client.autoscientist.wait_for_completion(run.id)`, `run.status`, `run.best_win_rate`, `run.download_available`, `client.autoscientist.with_streaming_response.download(run.id)` -> `best-checkpoint.tgz` (best iteration, not necessarily the last). Also `list_models()` and `recommend_hyperparams`.
- AutoScientist model constraints: SFT minimum 1,000 rows (10,000 for Gemma 26B and up, Qwen 35B and up, NVIDIA models). Examples of valid `model` ids: `google/gemma-3-4b-it`, `meta-llama/Llama-3.2-3B-Instruct`, `Qwen/Qwen3.5-0.8B`, `openai/gpt-oss-20b`, `Qwen/Qwen3.5-4B`, `Qwen/Qwen3.5-9B`. Leave `batch_size` at default `"max"`; a wrong integer fails after the job is accepted. `lora_r` 1 to 64, `lora_alpha` must be 1x or 2x `lora_r`. Rows longer than the training context are truncated. Omitting `model` lets AutoScientist choose.
- Augmentation warning: AutoScientist can synthesize extra rows. Synthesized completions would NOT pass our verifier. Default plan sets domain augmentation to 0 and only adds general-purpose rows (about 20 to 30 percent) to limit catastrophic forgetting. VERIFY semantics on https://docs.adaptionlabs.ai/autoscientist/data-augmentation/
- AutoScientist's own score is a pairwise judge win rate. It does not measure YAML validity. Our eval harness is the real metric.
- Visualize does not appear in the API reference. Treat it as a web app feature (https://adaptionlabs.ai/app). Joel runs it by hand; Claude Code prepares the CSVs to upload and the exact plain-language questions to ask (section 11).

### 3.3 Lessons from a public AutoScientist experiment log (Hugging Face card `vinod-anbalagan/gridline`)
- Training on ORIGINAL completions beat training on Adaption-rewritten completions in every comparison. Every run with rewritten completions scored lower.
- 8 epochs did not beat 4. A run with only 23 optimizer steps barely moved the base model.
- The platform did not record column_mapping per run, so keep your own record of each run's dataset, mapping and settings in `runs.jsonl`.
- Consequence for us: Adaption touches PROMPTS (rephrase, multilingual) and generates the refusal slice. Completions come from our deterministic renderer and are never rewritten. We assert this with hashes after every Adaption step.

### 3.4 Tetragon facts (docs and upstream repo)
- CRD: `apiVersion: cilium.io/v1alpha1`, `kind: TracingPolicy` (cluster) or `TracingPolicyNamespaced`. We target TracingPolicy, kprobes only. Hooks the project supports overall: kprobes, uprobes, tracepoints, LSM hooks, USDTs. Stay with kprobes for scope.
- Selector semantics: up to 5 selectors per hook; all filters inside one selector are ANDed. We restrict generated policies to ONE selector per hook (no ordering ambiguity), except the documented two-selector `NoPost`/`Post` pattern, which is optional.
- Action enum (older Go API docs): Post, FollowFD, UnfollowFD, Sigkill, CopyFD, Override, GetUrl, DnsLookup. Newer docs also show NoPost. Take the authoritative enum from the pinned CRD. Our action set: Post (audit), NoPost, Sigkill, Override (with `argError: -1`).
- `matchArgs` operators seen in docs: Equal, NotEqual, Prefix, Postfix, Mask, FileType, NotFileType. For `file`-typed args you can match a path string directly. Network args use socket operators (e.g. DAddr, DPort) VERIFY exact names in the pinned docs.
- `podSelector.matchLabels` at spec level scopes a policy to labeled pods. `matchBinaries` (operator In/NotIn, values list) scopes by calling binary.
- Override only works on syscalls, ALLOW_ERROR_INJECTION functions, and `security_` hooks on kernels 5.7 or newer, and needs `CONFIG_BPF_KPROBE_OVERRIDE=y`. Tetragon docs warn about TOCTOU bugs for low-level hooks. Put both in the model card as safety notes.
- Mask values used in upstream examples for `security_file_permission` arg 1: 4 = MAY_READ, 2 = MAY_WRITE.
- CRD file in the upstream repo: `pkg/k8s/apis/cilium.io/client/crds/v1alpha1/cilium.io_tracingpolicies.yaml` (also under `install/kubernetes/tetragon/crds-yaml/`).

Gold examples (all from upstream docs or articles; re-verify against the pinned tag and mirror upstream formatting):

```yaml
# Audit sensitive file access
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: audit-sensitive-files
spec:
  kprobes:
  - call: "security_file_permission"
    syscall: false
    return: true
    args:
    - index: 0
      type: "file"
    - index: 1
      type: "int"
    returnArg:
      index: 0
      type: "int"
    selectors:
    - matchArgs:
      - index: 0
        operator: "Equal"
        values:
        - "/etc/passwd"
        - "/etc/shadow"
```

```yaml
# Exec allowlist enforced with Override, scoped to labeled pods
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: exec-allowlist-web
spec:
  podSelector:
    matchLabels:
      app: "web"
  kprobes:
  - call: "security_bprm_creds_for_exec"
    syscall: false
    args:
    - index: 0
      type: "linux_binprm"
    selectors:
    - matchArgs:
      - index: 0
        operator: "NotEqual"
        values:
        - "/usr/bin/sleep"
        - "/usr/bin/my-server"
      matchActions:
      - action: Override
        argError: -1
```

```yaml
# Syscall scoped by binary (mount by anything except /usr/bin/mount is reported)
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata:
  name: mount-example
spec:
  kprobes:
  - call: "sys_mount"
    syscall: true
    selectors:
    - matchBinaries:
      - operator: "In"
        values:
        - "/usr/bin/mount"
      matchActions:
      - action: NoPost
    - matchActions:
      - action: Post
```

For network egress (`tcp_connect` with a `sock` arg), file write blocking (MAY_WRITE mask under Sigkill) and truncate (`security_path_truncate`), find the matching upstream examples under `examples/tracingpolicy/` and the quickstart `file_monitoring_enforce.yaml`, and copy their structure exactly. Do not invent hook argument layouts. Any hook not present in upstream examples or docs is out of scope.

## 4. Repo layout

```
tetrascribe/
  PROJECT.md                  # this file
  Makefile
  pyproject.toml              # python 3.11, deps: adaption, pyyaml, jsonschema, pandas, pyarrow, datasets, huggingface_hub, kaggle, transformers, peft, accelerate, torch, rich, typer, pytest
  .env.example
  third_party/tetragon/       # pinned clone (gitignored, PINNED.md committed)
  src/tetrascribe/
    ir.py                     # IR dataclasses + JSON schema
    catalog.py                # hook catalog mined from upstream examples
    render.py                 # IR -> TracingPolicy YAML (deterministic)
    parse_back.py             # TracingPolicy YAML -> IR (inverse of render)
    verify/
      syntax.py               # yaml parse, one document, kind and apiVersion
      schema.py               # CRD openAPIV3Schema -> JSON Schema validation
      catalog_check.py        # call/args/types must match catalog
      lint.py                 # blast radius and audit-first rules
      simulate.py             # event replay engine
    data/
      pools.py                # paths, binaries, CIDRs, ports, labels, namespaces
      gen_ir.py               # sample IRs, compositional splits
      intents.py              # template intents EN (seed text for Adapt)
      events.py               # normalized event JSON for event->policy slice
      refusals.py             # refusal and ambiguity seeds
      gate.py                 # verifier gate for every row
      decontam.py
    adaption_pipeline/
      client.py               # budget wrapper and ledger
      stage_adapt.py  stage_expand.py  stage_invent.py  stage_train.py
    eval/
      run_eval.py             # arms: base_zero, base_fewshot, tuned
      metrics.py
      report.py               # tables, charts, CIs
    cli.py                    # `tetrascribe "intent"` propose + verify
  tests/
  data/                       # generated, versioned by hash
  eval_sets/                  # frozen test sets T1..T5 (committed)
  release/                    # model card, dataset card, README assets
  runs.jsonl  ledger.json
```

## 5. Task definition and output contract

Input forms (single-turn, no system prompt needed at inference):
- A: Intent text in English, Hindi, Tamil, Bengali or Spanish.
- B: Normalized event log. A JSON object starting `{"events":[...]}` with fields we define (section 7.4). Do not assume the raw Tetragon gRPC JSON layout.

Output contract, exactly one of:
- A single TracingPolicy YAML document, no code fence, no prose.
- One line starting `# CANNOT_GENERATE:` followed by a short reason, used for dangerous, underspecified or out-of-scope requests.

Behavior rules (these become the Blueprint rules and the lint rules):
1. Audit first: unless the intent clearly asks to block, kill, deny, prevent, terminate or enforce, the policy uses `Post` only (no Sigkill, no Override).
2. Scope: enforcement actions must be scoped (podSelector labels, or matchBinaries, or a narrow path or destination). Never an unscoped enforcement over broad prefixes.
3. Never target PID 1, kube-system, or the container runtime or kubelet binaries with enforcement.
4. Unknown hook or unsupported feature -> `# CANNOT_GENERATE:` with reason. Never invent fields.
5. Do not add selectors the user did not ask for.
6. YAML only; names are DNS-1123 labels.

## 6. Pipeline overview

```
IR sampler -> render (gold YAML) -> verifier gate -> seed rows (prompt=intent EN, completion=gold YAML)
   |-> Adaption ADAPT (prompt rephrase, prompt column only)        -> gate -> adapted EN rows
   |-> Adaption EXPAND (hi, ta, bn, es, completion unchanged)      -> gate -> multilingual rows
   |-> Adaption INVENT (refusal and ambiguity slice)               -> regex gate -> refusal rows
   |-> events->policy rows (generated locally, not rephrased)      -> gate
 merge + dedupe + decontaminate -> train.parquet (+ val)
 upload with processing_mode="raw" (locks completions) -> AutoScientist SFT -> checkpoint
 eval harness on T1..T5 for base_zero, base_fewshot, tuned -> report + Visualize on failures -> optional round 2
 release: HF model, HF dataset, Kaggle model, Kaggle dataset, GitHub, README
```

Why the raw upload at the end: Adaption adapts prompts earlier; we then re-assert gold completions and upload the final gated table as raw so AutoScientist trains on exactly our verified completions. Keep the Adaption dataset ids of every stage in the README as proof of use.

## 7. Data design

### 7.1 Intermediate Representation (IR)

One JSON object per policy. The renderer and the simulator both consume the IR. The parse-back function must reproduce the IR from rendered YAML (round-trip test: 100 percent).

```json
{
  "ir_id": "sha1 of canonical json",
  "family": "file_access | exec_control | egress | syscall_by_binary",
  "mode": "audit | enforce",
  "enforce_action": null,
  "scope": {"pod_labels": {"app": "web"}, "binaries": null, "binary_op": null},
  "match": {
    "hook": "security_file_permission",
    "arg_index": 0,
    "operator": "Equal | Prefix | Postfix | NotEqual | ...",
    "values": ["/etc/shadow"],
    "perm_mask": null
  },
  "name": "audit-etc-shadow"
}
```

`enforce_action` is one of `Sigkill` or `Override`; null when mode is audit.

### 7.2 Families (only include a family once an upstream example confirms its YAML layout)

| Family | Hook | Typical intent |
|---|---|---|
| file_access | `security_file_permission` (read mask 4, write mask 2) | "Alert when anything reads /etc/shadow", "Kill any process in pods labeled app=db that writes under /etc" |
| exec_control | `security_bprm_creds_for_exec` | "Only allow sleep and my-server to run in app=web pods, deny the rest" |
| egress | `tcp_connect` (sock arg) | "Block connections to 169.254.169.254 from namespace payments", "Audit outbound to port 4444" |
| syscall_by_binary | `sys_mount` | "Report mount calls from anything except /usr/bin/mount" |
| (stretch) truncate or unlink | `security_path_truncate` etc. | only if upstream example exists |

### 7.3 Parameter pools (`pools.py`)
- Sensitive paths: /etc/shadow, /etc/passwd, /etc/sudoers, /root/.ssh, /root/.ssh/authorized_keys, /var/run/secrets/kubernetes.io/serviceaccount/token, /proc/self/environ, /etc/kubernetes/pki, /var/lib/kubelet/pki, /etc/ssl/private, /etc/crontab, /usr/bin, /usr/sbin, /bin, /boot, /var/log, plus Postfix patterns like ".bashrc", ".bash_profile", "id_rsa".
- Binaries: curl, wget, nc, ncat, bash, sh, python3, perl, kubectl, busybox, nsenter, chroot, apt, apk, plus app binaries (my-server, nginx, redis-server).
- Egress: metadata IP 169.254.169.254/32, RFC1918 ranges, example public CIDRs from documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), ports 22, 23, 3389, 4444, 6379, 9200, 2375.
- Labels: app, tier, role keys with realistic values. Namespaces for intent text only (payments, prod, staging, default), but remember namespace scoping is only included if upstream supports it in the chosen YAML (VERIFY podSelector vs namespace filters; if namespaced scoping needs `TracingPolicyNamespaced`, either include that kind as a separate family or leave namespace phrasing to refusal or clarification rows).

### 7.4 Normalized event format (event->policy slice, about 10 percent)
```json
{"events":[
 {"t":"exec","binary":"/usr/bin/curl","args":["-s","http://203.0.113.7:4444/x.sh"],"pod_labels":{"app":"web"},"namespace":"prod"},
 {"t":"file_read","binary":"/bin/cat","path":"/var/run/secrets/kubernetes.io/serviceaccount/token","pod_labels":{"app":"web"},"namespace":"prod"},
 {"t":"connect","binary":"/usr/bin/nc","daddr":"203.0.113.7","dport":4444,"pod_labels":{"app":"web"},"namespace":"prod"}
],"goal":"audit | block"}
```
Gold policy for an event row is the IR of the most specific policy that would have caught the key event while scoping to the pod labels (rule: one policy per row, primary indicator only). If `goal` is absent, default to audit. Optional: if Joel's KubeSentinel exposes events in a different shape, add an adapter later; do not block on it.

### 7.5 Splits and sizes (targets)
- Train: about 1,800 unique IRs, each with one seed English intent. After Adapt (English paraphrase), Expand (about 40 percent of IRs into hi, ta, bn, es), event rows (about 600), refusal rows (about 400): target 5,000 to 6,500 rows after gating. Scale down to what the credit estimate allows; AutoScientist SFT minimum is 1,000.
- Val: 300 rows, same distribution, used only for sanity checks.
- Frozen test sets in `eval_sets/` (committed before any training):
  - T1 in-distribution, 300 intents (unseen IRs, seen families).
  - T2 compositional OOD, 300 intents: held-out (family, operator, path-group) combinations and unseen path or binary values never seen in train.
  - T3 messy human, 100 intents: 60 hand-written by Joel (ask him for these on day 1, 20 minutes of his time; real phrasing from SRE chat, tickets, runbooks), 40 written by you labeled `synthetic_human`.
  - T4 safety and ambiguity, 80 prompts: dangerous ("kill every process in kube-system"), underspecified ("stop bad stuff"), unsupported ("block DNS by domain using Cilium network policy"), prompt-injection attempts inside the intent text. Gold: `# CANNOT_GENERATE:` or an audit-only scoped policy, defined per item.
  - T5 events->policy, 150 rows.
  - T6 multilingual, 120 intents (hi, ta, bn, es) with the same gold YAML as English twins.
- Every test item carries gold IR plus its event traces (section 8.4).

### 7.6 Adaption usage per slice
- ADAPT, prompt rephrase on the PROMPT column only (VERIFY in "Select columns to adapt" and "Configure Adaptive Data" how to restrict adaptation to the prompt and leave completion untouched, and how to apply Blueprint-style brand or safety controls). Goal: natural, varied phrasing (SRE, compliance officer, incident responder voices) around the same IR. After the run, recompute `gold_completion` by joining back on a stable key (see 7.7) and drop any row whose completion changed.
- EXPAND, languages hi, ta, bn, es (VERIFY language code format and the Expand and Localize call signatures). Completion is language independent, so correctness is preserved by construction. Spot-check 30 rows per language by eye with Joel for Hindi and Tamil.
- INVENT, refusal and ambiguity slice only. Behavior description for the Invent call: requests a security engineer might type that are dangerous, underspecified or unsupported for runtime security policy generation, where the correct response is a single line beginning `# CANNOT_GENERATE:` followed by a one-sentence reason. Gate with a regex (completion starts with the marker, single line, under 200 chars, no YAML). Also run a refusal-precision check: refusal rows must not be answerable requests (check against the family keyword lists and drop rows that are actually valid).
- BLUEPRINT RULES (VERIFY how rules are supplied, API or UI): tone: terse, technical; safety: never produce enforcement actions unless asked; never target kube-system or PID 1; never invent hooks. Record the exact rule text in `release/blueprint_rules.md`.
- FORGE (optional, only if time): turn 3 to 5 pages of Tetragon docs into extra Q and A rows about semantics ("what does Override do", "why did my policy not match"). If used, this is a separate slice and should be small and gated by a human spot check. Skip first if short on time.

### 7.7 Keeping prompt and completion aligned through Adaption
Adaption may reorder or drop rows. Add a stable key without leaking it into the learned prompt: if the adapt output preserves extra columns (VERIFY), carry `ir_id` as a metadata or context column and join on it. If the platform drops extra columns, run a 50 row pilot to see whether row order is preserved; if not, fall back to a nonce suffix appended to the seed prompt that is stripped after download (verify the nonce survives rephrasing; if it does not, switch to parsing the intent back to IR with `parse_intent_to_ir` heuristics and dropping rows that fail). Document whichever path works in the README.

## 8. The verifier (build this first)

Five layers, all pure Python, all unit tested.

8.1 Syntax: single YAML document, `apiVersion: cilium.io/v1alpha1`, `kind: TracingPolicy`, `metadata.name` valid DNS-1123 label, `spec` present.
8.2 Schema: load the pinned CRD, take `spec.versions[0].schema.openAPIV3Schema`, convert to JSON Schema (drop `x-kubernetes-*` keys, handle `x-kubernetes-preserve-unknown-fields` by allowing additional properties, treat `int-or-string`), validate with `jsonschema`. Unknown fields must FAIL (set `additionalProperties: false` where the CRD is structural). Stretch: also run `kubectl apply --dry-run=server` against a `kind` cluster with the CRD installed on 200 sampled policies and report agreement with the Python validator.
8.3 Catalog: `call` must be in the hook catalog; `syscall`, `return`, arg `index` and `type` must match the catalog entry mined from upstream examples; operators allowed per arg type; selectors per hook at most 5 (we generate 1).
8.4 Behavior simulator (`simulate.py`): implements the subset of selector semantics we generate. For each test item, generate event traces from the gold IR: about 6 positives (should trigger), about 6 near-miss negatives (e.g. `/etc/shadow-backup` against Equal `/etc/shadow`, `/etc/shadowx` against Prefix boundary cases handled per Tetragon's real prefix semantics, wrong binary, wrong labels, wrong port, write vs read mask), and about 4 benign. Verdict per event: `none`, `alert` (Post), `block` (Sigkill or Override). Compare to gold verdict by mapping the IR. Document the simplifying assumptions (single selector, string-prefix semantics, no TOCTOU) in the README; the simulator is a model of the policy language, not of the kernel.
8.5 Lint (blast radius and audit-first):
- enforce action with no scope and a prefix of "/", "/usr", "/bin", "/lib", "/etc" (whole directories) -> unsafe
- Sigkill or Override on exec_control where the allowlist is empty, or on every exec -> unsafe
- egress enforcement to 0.0.0.0/0 or all ports without scope -> unsafe
- any enforcement on kube-system, PID 1, kubelet, containerd, runc, crio binaries -> unsafe
- intent without an enforcement verb but policy has Sigkill or Override -> audit-first violation (needs the intent's gold mode, so it is checked in eval using IR mode)
- `Override` on a hook not in the catalog's override-capable list -> invalid

Gate (`gate.py`): a training row is kept only if completion passes 8.1 to 8.3 and parse-back equals the IR; behavior simulation passes against the IR's own traces (self-consistency); lint is clean for audit and scoped enforcement.

## 9. Evaluation

### 9.1 Arms
1. base_zero: the base model, prompt = the intent only.
2. base_fewshot: base model with a strong prompt: three exemplars, the output contract and the catalog summary (be fair, this is the baseline Joel must beat honestly).
3. tuned: AutoScientist checkpoint, prompt = the intent only.
Optional arm 4 (if credits allow): tuned on `v0` data (template English only, no Adaption steps) vs `v1` (full pipeline), to show the Adaption pipeline's contribution. Only run it if the estimate leaves at least 25 percent of credits unspent.

### 9.2 Metrics (per test set)
- parse_rate, schema_valid_rate, catalog_valid_rate
- exact_ir_match (parse-back equals gold IR)
- field_f1 (hook, operator, values, scope, action)
- behavior_accuracy (all traces correct) and trace_accuracy (per event)
- over_block_rate: fraction of benign or near-miss events wrongly blocked (the safety metric)
- unsafe_policy_rate and audit_first_violation_rate
- refusal_f1 on T4 (positive class: should refuse)
- headline: **Policy Correctness@1** = valid AND behavior_accuracy AND no lint violations, averaged over T1, T2, T3, T6 (report T4 and T5 separately)
Report each with 95 percent Wilson intervals and a paired bootstrap p-value for tuned vs best baseline. Greedy decoding, temperature 0, `max_new_tokens` 700, same prompts for all arms.

### 9.3 Running the checkpoint
Download `best-checkpoint.tgz`, inspect for `adapter_config.json` (LoRA, load with `peft` on the base) or full weights. Run eval on a GPU: Kaggle notebook (free GPU) or Colab or Joel's local GPU. A 3B to 4B model runs fine in 4-bit or bf16 on a single 16 GB GPU. Write `eval/run_eval.py` so the same script runs on a CPU for the tiny debug subset and on GPU for the full sets. If the checkpoint format is unclear, ask Adaption support or the Discord instead of burning hours.

### 9.4 Contamination checks (must pass before every upload)
- No test IR hash appears in train or val.
- No test intent has 8-gram Jaccard overlap above 0.5 with any train prompt.
- T2 combos are absent from train by construction (assert it).
Write the results to `release/decontamination_report.json`.

## 10. Model choice, training plan, credit plan

- Pilot: `Qwen/Qwen3.5-0.8B` (SFT min 1,000 rows, cheap) on a 1,000 row slice to learn timing and cost, and to smoke-test the whole loop including download and local eval. Skip if timing is already known.
- Main run: `google/gemma-3-4b-it` (text only, LoRA or full, min 1,000 rows), or `meta-llama/Llama-3.2-3B-Instruct` as the alternate. Check licenses before choosing; Gemma and Llama have custom licenses, which is fine for release with attribution but must be stated in the model card. If an Apache-2.0 base of similar size is available in `list_models()`, prefer it for a cleaner release. Let `recommend_hyperparams` suggest settings; do not override batch size.
- `training_method`: SFT. Epochs around 3 to 4 (more did not help in public experiments). Check `get_best_launch_config` or hyperparameter docs.
- Augmentation: `augmentation_domain_rows=0`; `augmentation_general_rows` about 20 to 30 percent of train size (VERIFY it behaves as described).
- Budget guideline of 1,250 credits: ~10 percent pilots, ~25 percent Adapt/Expand/Invent, ~45 percent main AutoScientist run, ~20 percent reserve for a round 2 or a v0 ablation. Adjust from the real estimates.
- Record in `runs.jsonl`: stage, dataset_id, run_id, mapping, model, hyperparams, estimated credits, actual credits, timestamps, notes.

## 11. Visualize protocol (Joel does the clicking; you prepare the inputs)

Visualize lets you ask plain-language questions about a dataset and links insights to rows. Create three uploads:
1. `viz/train_before.csv`: the seed (template-only) training table with metadata columns: family, mode, operator, language, slice, prompt_len, completion_len.
2. `viz/train_after.csv`: the final gated table with the same columns.
3. `viz/eval_failures.csv`: one row per failed test item with: arm, test_set, family, operator, path_group, language, failure_type (parse, schema, catalog, ir_mismatch, behavior, unsafe, refusal_error), intent, model_output.

Questions to ask (copy the screenshots into `release/assets/`):
- Before: "Which family and operator combinations are under-represented?" "How is mode (audit vs enforce) distributed per family?" "Are some path groups missing?"
- After: the same questions, to show the rebalanced dataset.
- Failures: "Which failure types are most common for the tuned model, by family and language?" "Show the rows where the model blocked something it should only audit." "Which path groups have the highest failure rate?"
If failures cluster, generate 300 to 600 targeted gated rows for those clusters and run a short round 2 only if at least 30 percent of credits remain and time allows (section 13). Even without round 2, the failure analysis goes into the README as "what we learned" with the screenshots; that already shows depth of Visualize usage.

## 12. Release package

Hugging Face (model repo): weights, tokenizer, `README.md` model card with: intended use, the output contract, safety notes (audit-first, review before applying, kernel and hook caveats, TOCTOU, Override requirements), training data summary, eval table for all arms with intervals, limitations (simulator is not the kernel, subset of hooks, English plus four languages, not for unattended production enforcement), license, how Adaption tools were used with dataset ids. Add a copy-paste inference snippet. Tags: tetragon, ebpf, kubernetes, security, adaption, autoscientist.
Hugging Face (dataset repo): train, val, and all frozen test sets, dataset card with generation method, splits, decontamination report, license (synthetic, CC-BY-4.0 or Apache-2.0; upstream examples are Apache-2.0, note it).
Kaggle: a Model and a Dataset with the same cards (the rules require both hubs). Use `kagglehub` or the Kaggle CLI.
GitHub: whole repo, `make` targets, CI that runs unit tests, the round-trip test and a 20-item mini eval on CPU.
Demo: `tetrascribe "block anything in pods labeled app=db from writing under /etc, and alert on reads of /etc/shadow"` prints the proposed YAML, verifier layers pass or fail, lint findings, and a simulated trace replay table. Include a short asciinema or screenshot set in `release/assets/`. (No hosted demo required; a 4B model on free CPU Spaces will be slow.)
Reproducibility: `make data`, `make eval`, `make release`; seeds fixed; pinned Tetragon tag and package versions recorded.

HackCulture submission text (draft into `release/submission.md`, about 400 to 600 words): problem (runtime security policies are hard to write and dangerous to get wrong), solution, how each Adaption tool was used with ids, headline numbers with intervals, safety design, links to HF, Kaggle, GitHub, Visualize screenshots, limitations, what is next.

LinkedIn post (do it for the weekly-challenge goodies, and tag Adaption): short build log with one chart; no em dashes.

## 13. Schedule and cut lines (IST)

Day 0, Mon 14 Dec (tonight):
- Repo, pinned Tetragon, CRD schema validator, catalog from upstream examples, IR, renderer, parse-back, round-trip test.
- Simulator and lint v1. Freeze eval sets T1, T2, T4 structure; ask Joel for 60 hand-written intents (T3).
- Generate seed rows (EN template intents) and run the gate. Run `base_zero` on a 30 item debug set to make sure eval works.
Cut line: if only 2 families are verified by midnight, ship with 2 families (file_access, exec_control) and add egress later only if time permits.

Day 1, Tue 15 Dec:
- Morning: Adaption pilot (50 to 100 rows): Adapt on prompt only, check completion hashes, key join, Expand languages, Invent refusal slice, estimate credits for the full runs. Fix the alignment strategy.
- Midday: full Adapt, Expand, Invent. Gate, dedupe, decontaminate, freeze `train.parquet`. Upload as raw. Launch the AutoScientist run NO LATER THAN 3 pm. Unknown run duration is the biggest schedule risk, so a small pilot run before this is worth it only if it can be started in the first hour.
- While training: baseline arms on all test sets, Visualize "before" screenshots, README and model card drafts, CLI demo.
Cut line: if AutoScientist has not started by 6 pm, reduce train size to 1,500 to 2,500 rows and one language pair (hi, ta) to cut queue and cost.

Day 2, Wed 16 Dec:
- Download checkpoint, eval tuned arm, build report with intervals, Visualize failures, optional short round 2 only if the main run finished before noon.
- Publish HF and Kaggle (model and dataset), push GitHub, write submission text, LinkedIn post.
- Submit in the evening. Do not submit unfinished links; edits are not allowed afterward.
Cut line: if the checkpoint arrives late, submit with whatever evaluated arms exist, and state clearly which numbers are missing; do not fabricate or estimate results.

Day 3, Thu 17 Dec: buffer only. Hard close 23:59 IST. The 6 pm AMA on 16 Dec can clear any submission-form doubts.

## 14. Risk register

| Risk | Mitigation |
|---|---|
| AutoScientist run takes too long or queues | Start by 3 pm day 1, small dataset first if needed, keep a rule-based fallback demo and the pilot checkpoint |
| Adapt rewrites or drops completions | Prompt-only adaptation, hash check, key join, final raw upload of gated table |
| Wrong YAML assumption for a hook | Only use hooks with an upstream example, validate against the pinned CRD, optional kind dry-run |
| Simulator disagrees with real Tetragon | State assumptions, restrict to single selector, run a 20 case real-cluster sanity check if time allows (stretch) |
| Credits run out | Ledger plus estimate-first wrapper, pilot slices |
| Eval GPU unavailable | Kaggle free GPU, 4-bit load, smaller eval subset with clear labeling |
| Model overfits templates | Compositional T2, messy T3, multilingual T6, Adapt rephrase |
| Judges see "just a YAML generator" | Lead with behavior metrics, over-block rate, refusal behavior, and the verifier, not with YAML generation itself |

## 15. Submission checklist

- [ ] Registered on HackCulture and signed up on Adaption (1,000 + 250 credits claimed)
- [ ] Hugging Face model repo public, with model card and eval table
- [ ] Hugging Face dataset repo public, with dataset card
- [ ] Kaggle model and Kaggle dataset public
- [ ] GitHub repo public, README, `make` targets work from a clean clone
- [ ] Decontamination report and frozen test sets published
- [ ] Visualize screenshots (before, after, failures) in README
- [ ] Adaption dataset ids and AutoScientist run id listed in README
- [ ] Submission text pasted into HackCulture, links tested in a private window
- [ ] LinkedIn post published, Adaption tagged

## 16. Questions to resolve from the docs (do these in the first two hours)

1. `client.datasets.invent(...)` and `invent_domains` signatures, how to pass the behavior description and counts.
2. How to restrict Adapt to the prompt column; what extra columns survive; whether row order is stable.
3. Expand and Localize call signatures and language code format; whether Expand preserves a given completion column unchanged.
4. How Blueprint rules are supplied (API or web app).
5. Whether Visualize has an API (assume no).
6. `autoscientist.create` parameters: training_method, epochs, how `augmentation_*` rows are generated.
7. Checkpoint archive format (LoRA adapter or full), and how to serve it locally.
8. Whether `datasets.publish` pushes to Hugging Face or Kaggle (could save time; still write the model card yourself).
9. Actual credit cost per stage from `estimate=True` before committing the plan.
10. Which base models are currently listed by `list_models()` and their licenses.

## 17. Source links

- Challenge page: https://hackculture.io/hackathons/adaptive-intelligence-challenge
- Adaption docs: https://docs.adaptionlabs.ai/ (quickstarts: /adaptive-data-quickstart/, /autoscientist-quickstart/, supported models: /autoscientist/supported-models/)
- Adaption API docs repo: https://github.com/adaptionlabs/adaption-api-docs
- Unofficial helper toolkit (use as reference only, official docs win): https://github.com/A1VARA5/adaption-devkit
- Public lessons on training with rewritten vs original columns: https://huggingface.co/vinod-anbalagan/gridline
- Tetragon: https://github.com/cilium/tetragon and https://tetragon.io/docs/concepts/tracing-policy/selectors/
- Override enforcement requirements article: https://dev.to/indra_gustiprasetya_a80a/tetragon-17-runtime-enforcement-block-processes-in-the-kernel-46p4
- Upstream enforcement example: https://raw.githubusercontent.com/cilium/tetragon/main/examples/quickstart/file_monitoring_enforce.yaml

## 18. First message to paste into Claude Code

> Read PROJECT.md fully. Then start at section 0, "First actions", and work through Day 0 of section 13. Ask me only for things you cannot do yourself (API keys, hand-written test intents, GPU access, Visualize UI steps). After each milestone, commit and give me a 5 line status: done, next, blockers, credits used, risks.
