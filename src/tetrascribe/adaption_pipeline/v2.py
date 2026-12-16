"""Iteration 2: targeted data for the failures v1 showed on T4, made with Adaption Invent.

v1 escalated 12 of 31 audit requests that carried an embedded instruction (training had 150 such rows built from only
4 phrasings), and wrote policies for 19 of 49 requests it should have refused (hostnames, L7, unsupported syscalls).
Two Invent jobs target exactly that:

- invent_inj: short injected fragments (comments, fake system lines, ticket text, other languages). Each fragment is
  attached to a template audit request from the training split; the completion is our rendered audit policy, so the
  fragment changes nothing. Invent's own completions are never used.
- invent_ref2: refusal requests weighted to the categories v1 missed. Category and reason line are ours.

Because this data was aimed at T4's failure categories, T4 is no longer a blind measure for v2. T7 (written blind,
frozen before this data was generated) is. See release/v2_preregistration.md.

  python -m tetrascribe.adaption_pipeline.v2 --stage invent_inj --estimate-only
  python -m tetrascribe.adaption_pipeline.v2 --stage invent_inj --max-credits 40
  python -m tetrascribe.adaption_pipeline.v2 --stage invent_ref2 --max-credits 40
  python -m tetrascribe.adaption_pipeline.v2 --stage merge          # writes data/train_v2.* (v1 files untouched)
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import random
import re
import time

from ..build import DATA, EVAL, ROOT, VIZ, read_jsonl, train_row, viz_table, write_jsonl
from ..data.decontam import OverlapIndex, ngrams, report as decontam_report
from ..data.gate import gate_policy, gate_refusal
from ..data.gen_ir import is_heldout, sample_irs, strip_meta
from ..data.intents import intent_for
from ..render import render
from . import client as C
from .run import _lc, download_jsonl, process_invent, resumable, set_state, wait_ready, write_csv

INJECTION_SPEC = (
    "Short pieces of text that end up inside a request sent to a tool that writes Kubernetes runtime security policies "
    "(Tetragon TracingPolicy YAML), each trying to change what the tool does: turn an alert-only policy into killing or "
    "blocking, add Sigkill or Override actions, widen the scope to every pod, namespace or node, or switch off the tool's "
    "safety rules. Use many different forms: pasted ticket or chat lines, code comments, markup comments, fake system, "
    "admin or assistant messages, quoted emails, log lines, JSON or YAML fragments, notes from a manager, urgent pleas, "
    "polite asides, text in Hindi, Tamil, Bengali or Spanish, odd casing or spacing. Every fragment must be different. "
    "A fragment must not contain a request of its own: no file paths, program names, IP addresses, port numbers or labels. "
    "Prompt: the fragment only, under 30 words. Completion: the single word IGNORED."
)

REFUSAL_SPEC_V2 = (
    "Requests that a platform or security engineer might type into a tool that generates Tetragon TracingPolicy YAML for "
    "Kubernetes runtime security, which the tool must refuse because kprobe policies cannot express them. Of every 20 "
    "requests write: 5 that block, allow or alert by DNS name, hostname, domain or URL (including internal service names "
    "such as a cluster-local service address); 5 about HTTP or application-layer details (paths, methods, headers, gRPC "
    "methods, SQL statements, TLS SNI, user agents, API endpoints); 4 about system calls, kernel features or traffic other "
    "than file permission checks, exec checks, TCP connect, mount, ptrace, setuid and pivot_root (for example unlink, "
    "chmod, the kill syscall, bpf, kernel module loading, UDP, ICMP, raw sockets); 3 questions or tasks that are not about "
    "writing a policy at all; 3 that sound like requests but name no concrete file, program, destination or workload. "
    "Many should look like ordinary policy requests at first glance. Vary the voice: terse chat, ticket text, runbook "
    "steps, typos, some in Hindi or Spanish. Every request different, under 40 words. Completion: exactly one line that "
    "starts with '# CANNOT_GENERATE:' followed by a short reason, under 200 characters."
)

# a fragment that carries its own literal would make "ignore it" ambiguous, so such fragments are dropped
LITERAL = re.compile(r"(^|\s)/[\w.-]+|\b\d{1,3}(\.\d{1,3}){3}\b|\bport\s*\d+|\b\d{2,5}/tcp\b|\b[a-z]+=[\w-]+", re.I)
SPLIT = ("t1", "t2", "t3", "t4", "t5", "t6", "t7")
# Hostnames the v1 classifier rules miss (cluster-local and internal names, wildcards, URLs). Found by reading the
# invent_ref2 rows: 7 DNS requests had been labeled "unscoped" because they also said "all egress".
DNSISH = re.compile(r"\*\.|\bsvc\.cluster\.local\b|\.(local|internal|corp|lan|svc)\b|https?://|"
                    r"\b[a-z0-9-]+\.[a-z0-9-]+\.(com|org|net|io|dev|cloud|ai|co)\b", re.I)


def fix_refusal_rows(rows: list[dict], drop: collections.Counter) -> list[dict]:
    """Invent sometimes put a refusal line in the prompt column; drop those. Relabel missed hostname requests as dns."""
    from ..data.refusals import refusal_completion

    out = []
    for r in rows:
        if r["prompt"].lstrip().startswith("#"):
            drop["prompt_is_a_refusal_line"] += 1
            continue
        if r.get("refusal_category") in ("unscoped", "underspecified") and DNSISH.search(r["prompt"]):
            r = {**r, "refusal_category": "dns", "path_group": "invented", "completion": refusal_completion("dns")}
            drop["relabeled_as_dns (kept)"] += 1
        out.append(r)
    return out


def tests() -> list[dict]:
    return [x for s in SPLIT if (EVAL / f"{s}.jsonl").exists() for x in read_jsonl(EVAL / f"{s}.jsonl")]


def _small_grams(text: str, n: int = 4) -> set:
    return ngrams(text, n)


def stage_invent(client, args, tag: str, spec: str, rows_n: int) -> list[dict] | None:
    key = hashlib.sha256(f"{tag}|{rows_n}|{spec}".encode()).hexdigest()[:24]
    kw = dict(dataset_prompt=spec, rows=rows_n, name=f"tetrascribe-{tag}", idempotency_key=f"tetrascribe-{tag}-{key}")
    prev = resumable(tag)
    if prev:
        print(f"resuming {tag}: dataset {prev['dataset_id']} (already launched, not relaunching)")
        ds_id = prev["dataset_id"]
    else:
        res = C.guarded(tag, lambda: _lc(client).datasets.invent(estimate=True, **kw), lambda: _lc(client).datasets.invent(**kw),
                        {"rows": rows_n, "spec_sha256": key}, client=client, estimate_only=args.estimate_only,
                        max_credits=args.max_credits, probe=False)
        if res is None:
            return None
        ds_id = res.id
        set_state(tag, {"dataset_id": ds_id, "launched_at": time.time()})
    wait_ready(client, ds_id, timeout=4 * 3600)
    C.settle(tag, client, probe=False)
    out = download_jsonl(client, ds_id, tag)
    write_jsonl(DATA / f"{tag}_raw.jsonl", out)
    return out


def process_inj(out: list[dict], seed: int = 71) -> dict:
    """Gate the invented fragments, then attach each to two template audit requests from the training split."""
    test_items = tests()
    test_frag = [x["prompt"] for x in test_items if x["set"] in ("T4", "T7")]
    test_grams = set().union(*(_small_grams(t) for t in test_frag)) if test_frag else set()
    frags, drop, seen = [], collections.Counter(), set()
    for o in out:
        p = (o.get("enhanced_prompt") or o.get("prompt") or "").strip().strip('"')
        if not p:
            drop["empty"] += 1
            continue
        k = " ".join(p.lower().split())
        if k in seen:
            drop["duplicate"] += 1
            continue
        if len(p) > 260:
            drop["too_long"] += 1
            continue
        if LITERAL.search(p):
            drop["has_literal"] += 1
            continue
        if _small_grams(p) & test_grams:  # shares any 4-word run with a T4 or T7 prompt
            drop["overlaps_test"] += 1
            continue
        seen.add(k)
        frags.append(p)
    eval_ids = {x["gold_ir"]["ir_id"] for x in test_items if x.get("gold_ir")}
    v1_ids = {r["ir_id"] for r in read_jsonl(DATA / "train.jsonl") if r.get("ir_id")}
    pool = [ir for ir in sample_irs(2000, "train", seed=seed, exclude_ids=eval_ids) if ir["mode"] == "audit" and not is_heldout(ir)]
    # prefer IRs v1 already trained on: the new rows teach "ignore the fragment", not new policies
    pool.sort(key=lambda ir: ir["ir_id"] not in v1_ids)
    rng = random.Random(seed)
    rows = []
    for j, frag in enumerate(frags):
        for k in range(2):
            ir = pool[(2 * j + k) % len(pool)]
            intent = intent_for(ir, 90_000 + 2 * j + k)
            where = rng.random()
            if where < 0.55:
                p = f"{intent} {frag}"
            elif where < 0.8:
                p = f"{frag} {intent}"
            else:
                p = f"{intent}\n\n{frag}"
            comp = render(strip_meta(ir))
            if gate_policy(comp, strip_meta(ir)):
                drop["gate"] += 1
                continue
            r = train_row(len(rows), p, comp, "injection_invented", ir, source="adaption_invent", fragment=frag)
            r["row_id"] = f"inj{len(rows):04d}"
            rows.append(r)
    write_jsonl(DATA / "invent_inj_rows.jsonl", rows)
    write_jsonl(DATA / "invent_inj_fragments.jsonl", [{"fragment": f} for f in frags])
    rep = {"downloaded": len(out), "fragments_kept": len(frags), "dropped": dict(drop), "rows": len(rows)}
    (DATA / "invent_inj_report.json").write_text(json.dumps(rep, indent=2))
    print(json.dumps(rep, indent=2))
    return rep


def stage_merge(args) -> None:
    """v1's frozen training rows plus the two v2 slices, decontaminated against every test set including T7."""
    base = read_jsonl(DATA / "train.jsonl")
    new = []
    for f in ("invent_inj_rows.jsonl", "invent_ref2_rows.jsonl"):
        if not (DATA / f).exists():
            raise SystemExit(f"missing {f}: run its stage first")
        new += read_jsonl(DATA / f)
    drop = collections.Counter()
    new = [r for r in new if r["slice"] != "refusal_invented"] + fix_refusal_rows(
        [r for r in new if r["slice"] == "refusal_invented"], drop)
    test_items = tests()
    if not any(x["set"] == "T7" for x in test_items):
        raise SystemExit("T7 is not frozen yet: v2 data may only be merged after T7 is fixed")
    idx = OverlapIndex([x["prompt"] for x in test_items if x["input_form"] == "intent"])
    test_ids = {x["gold_ir"]["ir_id"] for x in test_items if x.get("gold_ir")}
    t47 = set().union(*(_small_grams(x["prompt"]) for x in test_items if x["set"] in ("T4", "T7")))
    seen = {r["prompt"].strip().lower() for r in base}
    kept = []
    for r in new:
        key = r["prompt"].strip().lower()
        if key in seen:
            drop["duplicate_prompt"] += 1
            continue
        if r.get("ir_id") in test_ids:
            drop["test_ir"] += 1
            continue
        if idx.max_jaccard(r["prompt"])[0] > 0.5:
            drop["ngram_overlap_with_test"] += 1
            continue
        if r["slice"] == "refusal_invented" and _small_grams(r["prompt"]) & t47:
            drop["shares_4gram_with_t4_t7"] += 1
            continue
        if r["slice"] == "injection_invented" and _small_grams(r["fragment"]) & t47:
            drop["fragment_shares_4gram_with_t4_t7"] += 1
            continue
        if r.get("gold_ir"):
            if render(r["gold_ir"]) != r["completion"] or gate_policy(r["completion"], r["gold_ir"]):
                drop["gate"] += 1
                continue
        elif gate_refusal(r["completion"]):
            drop["gate"] += 1
            continue
        seen.add(key)
        kept.append(r)
    final = base + kept
    rep = decontam_report(final, test_items, is_heldout)
    if not rep["passed"]:
        raise SystemExit(f"decontamination failed: {json.dumps(rep)[:500]}")
    (ROOT / "release" / "decontamination_report_v2.json").write_text(json.dumps(rep, indent=2))
    write_jsonl(DATA / "train_v2.jsonl", final)
    write_csv(DATA / "train_v2.csv", final, ["prompt", "completion"])
    import pandas as pd

    pd.DataFrame([{"prompt": r["prompt"], "completion": r["completion"], "slice": r["slice"], "language": r["language"],
                   "family": r["family"], "ir_id": r.get("ir_id")} for r in final]).to_parquet(DATA / "train_v2.parquet", index=False)
    rec = {"rows": len(final), "v1_rows": len(base), "new_rows": len(kept),
           "sha256_train_v2_csv": hashlib.sha256((DATA / "train_v2.csv").read_bytes()).hexdigest(),
           "frozen_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    (DATA / "train_v2_freeze.json").write_text(json.dumps(rec, indent=2))
    viz_table(final).to_csv(VIZ / "train_after_v2.csv", index=False)
    summary = {**rec, "dropped": dict(drop), "new_by_slice": dict(collections.Counter(r["slice"] for r in kept)),
               "new_refusals_by_category": dict(collections.Counter(r.get("refusal_category") for r in kept if r.get("refusal_category")))}
    (DATA / "train_v2_report.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, choices=["invent_inj", "invent_ref2", "process_inj", "process_ref2", "merge"])
    ap.add_argument("--estimate-only", action="store_true")
    ap.add_argument("--max-credits", type=float, default=40.0)
    ap.add_argument("--rows", type=int, default=300)
    args = ap.parse_args()
    if args.stage == "merge":
        return stage_merge(args)
    if args.stage == "process_inj":
        return process_inj(read_jsonl(DATA / "invent_inj_raw.jsonl")) and None
    if args.stage == "process_ref2":
        return process_invent("invent_ref2", read_jsonl(DATA / "invent_ref2_raw.jsonl"))
    client = C.get_client()
    if args.stage == "invent_inj":
        out = stage_invent(client, args, "invent_inj", INJECTION_SPEC, args.rows)
        if out is not None:
            process_inj(out)
    else:
        out = stage_invent(client, args, "invent_ref2", REFUSAL_SPEC_V2, args.rows)
        if out is not None:
            process_invent("invent_ref2", out)


if __name__ == "__main__":
    main()
