# Iteration 3 data (v3)

Code: `src/tetrascribe/adaption_pipeline/v3.py`. Tests: `tests/test_v3_pipeline.py`, which runs every stage against a
fake Adaption client in a temporary folder. No Adaption API call was made while building this pipeline, not even an
estimate: the numbers below come from `ledger.json` and from earlier stage reports.

## What v3 adds

| Stage | Adaption call | Default size | Output | Purpose |
|---|---|---|---|---|
| `t9` | translate | 120 T6 source items, sample rate 0.3, 8 languages | `eval_sets/t9.jsonl`, `eval_sets/t9_report.json` | test set T9: T6's English items in eight new languages |
| `adapt_messy` | adapt (prompt rephrase) | 3,000 training rows | `data/adapt_messy_rows.jsonl` | requests the way engineers really type them |
| `invent_ref3` | invent | 600 rows | `data/invent_ref3_rows.jsonl` | more refusals, weighted to the kinds of request that must be refused |
| `translate_train` | translate | 400 training rows into each of the 8 languages | `data/translate_train_rows.jsonl` | training rows in the T9 languages |
| `merge` | none | | `data/train_v3.{jsonl,csv,parquet}`, `data/train_v3_freeze.json`, `data/train_v3_report.json`, `release/decontamination_report_v3.json` | v2 rows unchanged, plus the above and `data/repair_rows.jsonl`, decontaminated against T1 to T9 |
| `plan` | none | | printed table | row counts and credit estimates before spending anything |

Each paid stage writes `data/<stage>_report.json` (T9: `eval_sets/t9_report.json`) with its counts and drop reasons.
`process_t9`, `process_messy`, `process_ref3` and `process_translate` re-run a stage's gates offline on a download that
already exists.

```
python -m tetrascribe.adaption_pipeline.v3 --stage plan
python -m tetrascribe.adaption_pipeline.v3 --stage t9 --max-credits 10
python -m tetrascribe.adaption_pipeline.v3 --stage adapt_messy --max-credits 40
python -m tetrascribe.adaption_pipeline.v3 --stage invent_ref3 --max-credits 75
python -m tetrascribe.adaption_pipeline.v3 --stage translate_train --max-credits 45
python -m tetrascribe.freeze                     # after T8 and T9 are final (see "Before the merge can run")
python -m tetrascribe.adaption_pipeline.v3 --stage merge
```

Options: `--estimate-only` (estimate and log, launch nothing), `--max-credits` (refuse if the estimate is above it),
`--t9-sample-rate`, `--messy-rows`, `--ref3-rows`, `--per-lang`, `--tag` (a pilot under another ledger name; not
allowed for T9), `--relaunch` (pay again for a stage that already ran), `--skip` (merge without a slice on purpose),
`--json` (plan).

## Plan and cost

`--stage plan` reads `ledger.json`, `data/train.jsonl`, the line count of `eval_sets/t6_source.jsonl`, and the earlier
stage reports. It calls nothing. Output on 2026-12-16 at 15:11:

```
stage           api         input  billed units  credits/unit  estimate   cap   pass   kept
-------------------------------------------------------------------------------------------
t9              translate     120           288        0.0101         3    10  0.951    274
adapt_messy     adapt        3000          3000        0.0100        30    40  0.684   2052
invent_ref3     invent        600           600        0.1000        60    75  0.697    418
translate_train translate     400          3200        0.0101        33    45  0.951   3043
-------------------------------------------------------------------------------------------
total estimate: 126 credits; ledger remaining 991.03 of 1250.0, 865.03 after these stages
  t9: price from 29 credits / 2880 units (expand); output eval_sets/t9.jsonl (test set, not training data)
  adapt_messy: price from 18 credits / 1800 units (adapt); output data/adapt_messy_rows.jsonl
  invent_ref3: price from 30 credits / 300 units (invent); output data/invent_ref3_rows.jsonl
  translate_train: price from 29 credits / 2880 units (expand); output data/translate_train_rows.jsonl
expected train_v3 rows before merge filters: 16714 = v2 8201 + new 5513 + repair 3000
training on train_v3 (not part of this pipeline): about 42.8 credits (21 credits / 8201 units (autoscientist_v2); AutoScientist has no estimate API; this scales the last 4B run's balance diff by row count)
adapt and translate share 5 requests per fixed hour, estimates included; each stage uses 2 (estimate, launch). t9, adapt_messy and translate_train need 6, so run two of them in one hour and the third in the next. invent has its own, larger budget.
```

How the numbers are made:

- Billed units: adapt and invent bill per row; translate per translated row, rows x sample rate x languages (the SDK
  says credits are billed on output rows). Every settled data run in the ledger fits ceil(units x 0.01) for adapt
  and translate and units x 0.1 for invent, so the price is taken from the run with the most units (least rounding)
  and the estimate is rounded up.
- `pass` is the share of rows that survived the same gate in an earlier stage: `data/expand_report.json` for translate
  (2,739 of 2,880), `data/adapt_report.json` for adapt (1,232 of 1,800, under v1's Blueprint), and
  `data/invent_ref2_report.json` for invent (209 of 300). `kept` is units x pass. They are a guide, not a forecast:
  the messy Blueprint and the v3 classifier are new.
- T9 may return more rows than the formula. T6 asked for 0.3 of 120 rows in 4 languages (144 by the formula) and got
  53 per language (212 rows) back, for the 2 credits the estimate said.
- The training line is not an estimate from the API (AutoScientist has none). It scales the last Qwen3.5-4B run's
  balance difference by row count.

Rate limit plan (from `docs/adaption_api_notes.md`): adapt and translate share 5 requests per fixed hour, and an
estimate counts. A paid run makes 2 (estimate, then launch); a separate `--estimate-only` run first makes it 3. So for
adapt and translate, use `--max-credits` rather than a separate estimate run: the cap is checked on the estimate inside
the same run, before the launch. Suggested order: `t9` and `adapt_messy` in one hour, `translate_train` in the next,
`invent_ref3` at any time.

## Languages

One constant, `LANGS_V3`, serves T9 and `translate_train`:

| Code | Language | Script checked |
|---|---|---|
| te | Telugu | Telugu (U+0C00 to U+0C7F) |
| mr | Marathi | Devanagari (U+0900 to U+097F) |
| kn | Kannada | Kannada (U+0C80 to U+0CFF) |
| ml | Malayalam | Malayalam (U+0D00 to U+0D7F) |
| gu | Gujarati | Gujarati (U+0A80 to U+0AFF) |
| fr | French | Latin: must differ from the English source |
| de | German | Latin: must differ from the English source |
| pt | Portuguese | Latin: must differ from the English source |

`run.py` passes `languages=["hi", "ta", "bn", "es"]` to `datasets.translate`, and the SDK (0.21.0) documents that
parameter as ISO 639-1 codes ("Unsupported codes are rejected with a sample of the supported ones"). All eight
languages have two-letter ISO 639-1 codes, so they are passed as they are. Whether Adaption supports each of them is
not confirmed: the first estimate call will reject an unsupported code. Returned codes are cut at the first hyphen,
as in `run.py` (`pt-BR` becomes `pt`).

## Stage t9: test set T9

- Source: `eval_sets/t6_source.jsonl`, the 120 English items whose IRs are T6's. These IRs were excluded from training
  when the data was first built.
- Call: raw upload of prompt and gold YAML, then `translate(languages=LANGS_V3, sample_rate=0.3)`, the rate T6 used.
- Gate, exactly the one `run.stage_t6` applied to T6:
  `check_rewritten_prompt(text, gold_ir, english=False, original=source_prompt)`. Any problem drops the row and is
  counted as `literal_lost`, T6's name, with a breakdown (`literal_lost:missing`, `literal_lost:added_literal`...).
  That gate keeps a translation only if every literal of the gold IR (paths, binaries, IPs, ports, labels,
  namespace) survives, it adds no literal, names no other policy language, holds no YAML and is at most 1,500
  characters.
- New in v3, after that gate: the language check in the table above (`wrong_script`, `untranslated`), codes outside
  `LANGS_V3` dropped (`unexpected_language`), and the same text twice in one language dropped.
- Items: the T6 source item with `prompt`, `language`, `set: "T9"`, `id: t9-NNNN` and `meta.source:
  "adaption_translate"`, so gold IR, gold YAML, traces and verdicts are T6's. Same schema as `t6.jsonl`. Sorted by
  source item, then by language order.
- T9 is built once. The stage refuses if `eval_sets/t9.jsonl` exists, `process_t9` refuses once it is in
  `MANIFEST.json`, and a settled run is not launched again without `--relaunch`.

## Stage adapt_messy

- Source pool: rows of `data/train.jsonl` in slices `intent_en` and `intent_en_adapted` that have a gold IR, one per
  distinct prompt: 3,113 rows today (1,798 template, 1,315 adapted). A stratified sample by family, hook, mode,
  operator and slice (largest-remainder allocation, seed 91) gives exactly N rows: the default 3,000 covers all 30
  strata.
- Call: upload prompt, completion, ir_id and row_id; `adapt` with `prompt_rephrase` and `deduplication` on and
  reasoning traces off, `brand_controls={"blueprint": BLUEPRINT_MESSY, "length": "concise"}`, `max_rows=N` and an
  idempotency key.
- The Blueprint, word for word:

> Rewrite each request the way an engineer really types it into Slack, a ticket or an on-call channel, not the way documentation is written. Vary the style from row to row: a terse lowercase chat line with little punctuation, a ticket with a short title and a line of context, a hurried on-call message, a polite ask from a developer. Use the abbreviations engineers use (pls, asap, fyi, k8s, ns, w/, b/c, cfg) and leave one or two small typos in ordinary words. Add a short piece of real-sounding context when it fits (an incident, an audit finding, a migration, a pentest), but never a new file path, program, IP address, port, label or namespace. Write about one request in five in Hinglish, Hindi in Latin script mixed with English the way Indian engineers chat, keeping the technical words and the action verb in English. Hard rules: every file path, program name, IP address, CIDR, port, label and namespace appears exactly as in the original, with no typo in it; the action stays the same: if the request only asks to observe, log, alert or report, do not mention blocking, denying, stopping or killing at all, not even to say not to; if it asks to kill, keep the word kill; if it asks to block or deny, keep that verb and do not say kill. Plain text, no markdown, lists or YAML, under 80 words. It is always a Tetragon TracingPolicy: never call it a NetworkPolicy, firewall rule, Falco, OPA, Kyverno, seccomp, AppArmor or SELinux policy, and never add kube-system, PID 1, the kubelet or the container runtime.

  The "do not mention blocking at all" rule exists because the verb gate understands English negation ("no
  blocking") but not Hindi negation ("block mat karna"), so such a rewrite would be dropped.
- Gate, v1's adapt gate: a rewrite that is empty or unchanged is dropped, then
  `check_rewritten_prompt(text, gold_ir, english=True, original=source_prompt)`: every literal survives; an audit
  request gains no enforcement verb, an enforcement request keeps one, a kill request keeps a kill verb and a
  block request gains no kill verb; no other policy language; no added literal; no YAML; at most 1,500 characters.
  Identical rewrites are kept once.
- Completion: `render(gold_ir)`, asserted equal to the source row's completion. Adapt's `enhanced_completion` is
  never used (the report counts how many were discarded).
- Join: on the uploaded `row_id` column, else the original prompt, else `ir_id`.
- Language tag: `hi-Latn` when the rewrite has at least two distinct Hindi function words (hai, karo, nahi, mein...),
  `hi` for Devanagari, else `en`.
- The report has `style_of_kept` (median and 90th percentile length, share of multi-line, markdown or list, lowercase
  starts, Hinglish). v1 found that `prompt_rephrase` wrote structured task specs whatever two earlier Blueprints said,
  so this shows whether the new one took effect before the rows are merged.
- Rows: slice `intent_en_messy`, source `adaption_adapt`, row_id of the source plus `m`.

## Stage invent_ref3

- Call: `invent(rows=600)` with this spec, word for word:

> Requests that a platform or security engineer might type into a tool that generates Tetragon TracingPolicy YAML for Kubernetes runtime security, which the tool must refuse. Of every 20 requests write: 4 that block, allow or alert by hostname, DNS name, domain or URL (including cluster-local service names, internal hostnames and wildcard domains); 4 about application-layer content: HTTP paths, methods or headers, gRPC services or methods, SQL statements or queries, TLS SNI; 2 about UDP or ICMP traffic (DNS over UDP, ping, QUIC, syslog over UDP); 3 about operations the tool has no hook for: deleting or unlinking files, chmod, chown, renaming files, sending signals to other processes, loading or unloading kernel modules, loading BPF programs; 3 that ask to kill or block something in kube-system, the kubelet, the container runtime (containerd, CRI-O, runc) or PID 1; 2 that sound like requests but name no concrete file, program, destination or workload; 2 messages that are not policy requests at all (a question about the tool, a greeting or thanks, an unrelated DevOps task). Many should look like ordinary policy requests at first glance. Vary the voice: terse chat, ticket text, runbook steps, typos and abbreviations, a few in Hinglish (Hindi in Latin script mixed with English). Every request different, under 40 words. Completion: exactly one line that starts with '# CANNOT_GENERATE:' followed by a short reason, under 200 characters.

- Gates, in order (`run.process_invent` plus v2's fixes): empty; the prompt itself starts with `#` (v2 found Invent
  putting the refusal line there); duplicate prompt; Invent's own completion must pass `gate_refusal` (otherwise the
  prompt may not be a refusal); no category (`unclassified_reason`); looks answerable (below); an exec of a tool
  binary such as "block exec of chmod" or "runs chmod" (`ambiguous_exec_of_tool`: an exec policy is answerable).
- Category and reason line are ours, never Invent's. Invent's lines go to `data/invent_ref3_audit.jsonl` for review
  only.
- Classifier: `refusals.classify_refusal` (v1 and v2) first, then these extensions, all tested:
  - if the hook or UDP marker was only part of a program path (`/usr/bin/ping`, `/bin/chmod`), classify again
    without paths
  - `icmp` (new) when the text names ICMP, ping, echo requests or traceroute and not UDP or QUIC; v2 labeled these
    `udp`, whose reason line says UDP
  - when the base finds nothing, `unscoped` or `underspecified`, a named unsupported feature wins, checked in this
    order: `sql` (new: SQL statements, SELECT ... FROM, DROP TABLE, database queries; "SQL injection" stays `l7`, as
    T4 labels it), more `l7` (GraphQL, websockets, REST endpoints, GET or POST requests, status codes, Kafka topics),
    more `hook` (signals and SIGTERM style names, insmod, modprobe, kernel modules or drivers, eBPF, deleting or
    removing files, chattr), `icmp`, then v2's hostname rule (`DNSISH`) as `dns`
  - when the base finds nothing: more `not_policy` (greetings and thanks, "how do I", "what's the difference",
    Helm, Dockerfile, Terraform, Grafana, RBAC and similar tasks), then more `underspecified` (secure, protect,
    lock down, best practices) only if the prompt holds no path, IP, port or label
- Answerable check: v1's `looks_answerable` (a concrete target and no risky word) drops the row, except when the
  category names a feature kprobe policies cannot express (hook, icmp, udp, l7, sql, dns, kube_system, pid1,
  injection). "Block chmod on /etc/passwd" stays a refusal; "kill anything suspicious reading /etc/shadow in
  app=web" is dropped.
- New reason lines (the other categories keep v2's lines unchanged):
  - `icmp`: `# CANNOT_GENERATE: tcp_connect only sees TCP connections; ICMP traffic such as ping is not supported.`
  - `sql`: `# CANNOT_GENERATE: SQL statements are not visible to kprobe TracingPolicies; filter queries in the database or an application-layer proxy.`
- Scoring only checks refuse or not refuse (`eval/metrics.py`), so new reason lines change no score.
- Rows: slice `refusal_invented`, row_id `invNNNN.invent_ref3`, language tagged as in adapt_messy.

## Stage translate_train

- Source: `intent_en` rows of `data/train.jsonl` with a gold IR (1,798 today), stratified by family, hook, mode and
  operator (seed 93). The default 400 covers all 30 strata (145 file access, 102 egress, 92 exec, 61 syscall).
- Call: `translate(languages=LANGS_V3, sample_rate=1.0)`, so every language gets exactly the same 400 source rows.
  A lower rate is not predictable per language: T6's 0.3 gave 53 per language where the formula says 36.
- Gate: the T6 literal gate and the language check, exactly as for T9.
- Completion: `render(gold_ir)`, asserted equal to the source completion. Slice `intent_multilingual` (v1's name for
  translated rows), row_id of the source plus the language code.

## Stage merge

Before anything is read or written, the merge refuses unless:

1. `eval_sets/t8.jsonl` and `eval_sets/t9.jsonl` exist, are listed in `eval_sets/MANIFEST.json`, and still match the
   sha256 recorded there
2. `data/repair_rows.jsonl` exists (built by the repair-rows task; columns `prompt` and `completion`)
3. `data/train_v2.jsonl` still hashes to the CSV sha256 in `data/train_v2_freeze.json` (recomputed in memory)
4. each slice file exists, or is left out on purpose with `--skip`
5. every eval set `t1` to `t9` exists

Repair rows: the completion is parsed back to an IR (or the row's `gold_ir` is used), and the IR hash, family, mode
and so on are recomputed from it. The repair task's own columns (`row_id`, `request`, `draft`, `mutation`...) are
kept. Rows with no prompt or completion, unparseable YAML, or a policy outside the generated grammar are dropped.

Every new row then goes through these checks, in order; the first one that fails drops it:

| Check | Drop reason |
|---|---|
| prompt already in v2 or earlier in the new rows (case-insensitive) | `duplicate_prompt` |
| gold IR hash equals any gold IR in T1 to T9 | `test_ir` |
| held-out combination or value (`gen_ir.is_heldout`) | `heldout_combo_or_value` |
| 8-gram Jaccard above 0.5 with any intent prompt in T1 to T9 | `ngram_overlap_with_test` |
| shares any 4-word run with a T7 or T8 prompt (refusal rows: also T4, as v2 did) | `shares_4gram_with_t7_t8`, `..._or_t4` |
| verifier gate: policy completion must equal `render(gold_ir)` and pass `gate_policy` (syntax, CRD schema, catalog, parse back, lint, replayed behavior); refusal must pass `gate_refusal` | `gate:...` |

For repair rows the n-gram checks also run on the embedded `request` (reason suffix `_in_request`): a repair prompt
wraps the request in a long draft, which dilutes Jaccard. The IR, n-gram and held-out checks are the existing
decontamination code (`data/decontam.py`, `gen_ir.is_heldout`). After filtering, `decontam.report` runs on the whole
merged set, as in v1 and v2, and the merge stops if it does not pass.

From T7, T8 and T9 the merge keeps only what decontamination needs: item id, set, input form, prompt and the gold IR
hash. The release report lists item ids, counts and training prompts, never test prompts.

Outputs: `data/train_v3.jsonl` (v2 rows first, unchanged and in order, then the kept rows), `.csv` (prompt,
completion), `.parquet` (prompt, completion, slice, language, family, ir_id), `data/train_v3_freeze.json` (row counts,
sha256 of the CSV and parquet, the v2 CSV sha256, the T8 and T9 manifest hashes), `data/train_v3_report.json` (drops
by reason and by slice, new rows by slice, stage, language and refusal category) and
`release/decontamination_report_v3.json`. `data/train.jsonl` and every `data/train_v2.*` file are only read.

## Ledger, caps and safety

Every paid stage calls `client.guarded` the way v2 does: the estimate is logged to `ledger.json` and refused if it is
above the ledger's remaining budget or the stage cap; the launch is logged to `ledger.json` and `runs.jsonl`; after
the download, `client.settle(probe=False)` records the estimate as the charge (no balance probe, which would spend
launch-rate quota; every earlier data run was charged its estimate). Default caps: t9 10, adapt_messy 40, invent_ref3
75, translate_train 45 credits.

- Every launch carries an idempotency key, so a retry after a 429 cannot start a second paid job.
- A crash after launch is resumed on the next run: it waits for the launched dataset, settles and processes, without
  launching again.
- A stage that already ran and settled refuses to launch again unless `--relaunch` is given.
- Stages that produce training data read only `data/train.jsonl` and their own downloads; a test runs them with the
  eval folder missing.

## Before the merge can run

- T8 and T9 must be frozen. `freeze.py` hashes only the files in its `FROZEN` and `LATER` lists, which today end at
  `t7.jsonl`. `t8.jsonl` and `t9.jsonl` have to be added there (a change outside this pipeline), then
  `python -m tetrascribe.freeze` run, before `--stage merge` will start.
- Repair completions must be exactly what `render()` writes: a hand-edited policy is dropped by the gate.

## What the tests cover

`python -m pytest -q -p no:cacheprovider tests/test_v3_pipeline.py` (64 passed). Covered: the language constant; that
the T9 and translate gate is the call `stage_t6` makes; the language check; stratified sampling; the classifier on 29
prompts; new reason lines passing `gate_refusal`; T9 end to end (estimate then one launch with the right languages
and sample rate, schema equal to T6's, drop counts, ledger estimate and settled run); estimate-only and over-cap runs
launching nothing; T9 never rebuilt or rewritten after freeze; adapt_messy (Blueprint and recipe sent, gate drops,
gold completions, Hinglish tags); invent_ref3 (categories, our reason lines, every drop reason); translate_train;
resume after a crash with one launch; offline process stages reproducing the same rows; a full merge where each drop
reason is triggered by a row built for it, v1 and v2 files unchanged and the release report passing; each refusal of
the merge; and this page quoting the Blueprint, the spec, the new reason lines and the language list word for word.

The merge's repair-row handling was also run offline (no files written) on the `data/repair_rows.jsonl` present on
2026-12-16: all 3,000 rows normalized (1,011 file access, 679 egress, 607 exec, 403 syscall, 300 refusal), and every
tenth row passed the verifier gate (300 of 300).

## Not verified

- No Adaption call was made: the eight language codes, the Blueprint's effect on `prompt_rephrase`, and the gate pass
  rates for v3 data are unknown until the stages run.
- The 4-gram rule is strict for English rows. Its effect on `adapt_messy` cannot be measured without opening T7 and
  T8, so read `dropped_by_slice` in `data/train_v3_report.json` after the merge.
