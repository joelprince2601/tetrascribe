"""Adaption stages. Every credit-consuming call goes through client.guarded.

  python -m tetrascribe.adaption_pipeline.run --stage probe                 # free: models, balance
  python -m tetrascribe.adaption_pipeline.run --stage pilots                # adapt, translate, invent on 60 rows each
  python -m tetrascribe.adaption_pipeline.run --stage adapt --max-rows 60   # pilot (estimate, then run)
  python -m tetrascribe.adaption_pipeline.run --stage adapt                 # full
  python -m tetrascribe.adaption_pipeline.run --stage expand
  python -m tetrascribe.adaption_pipeline.run --stage invent --rows 300
  python -m tetrascribe.adaption_pipeline.run --stage t6
  python -m tetrascribe.adaption_pipeline.run --stage merge                 # local, no credits
  python -m tetrascribe.adaption_pipeline.run --stage train --confirm --model Qwen/Qwen3.5-2B --slice 1000   # pilot run
  python -m tetrascribe.adaption_pipeline.run --stage train --confirm --model Qwen/Qwen3.5-4B              # main run
  python -m tetrascribe.adaption_pipeline.run --stage status|watch|download [--slice 1000]
Add --estimate-only to any stage to spend nothing.
"""
from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import random
import tarfile
import time
from pathlib import Path
from typing import Any

from ..build import EVAL, DATA, VIZ, ROOT, read_jsonl, viz_table, write_jsonl
from ..data.decontam import OverlapIndex, report as decontam_report
from ..data.gate import gate_policy, gate_refusal
from ..data.gen_ir import is_heldout
from ..data.prompt_gate import check_rewritten_prompt
from ..data.refusals import classify_refusal, looks_answerable, refusal_completion
from ..render import render
from .. import freeze
from . import client as C

STATE = DATA / "adaption_state.json"
RAW = DATA / "adaption_raw"
LANGS = ["hi", "ta", "bn", "es"]

# Blueprint v1 ran on adapt_pilot and v2 on adapt_pilot2 (same 60 rows). Neither changed how prompt_rephrase writes:
# both produced structured task specs (median about 500 characters) and about 1 in 5 asked for another policy language.
# v1 kept 45 of 60 under the final gate and v2 kept 42, so the full run uses v1 with "concise".
BLUEPRINT_V1 = (
    "You are rewriting requests that platform engineers send to a runtime-security policy generator. "
    "Tone: terse and technical, like an SRE, compliance officer or incident responder. "
    "Safety: never add enforcement (kill, block, deny) that the request did not ask for, never mention kube-system, "
    "PID 1, the kubelet or the container runtime unless the request already does, never invent new hooks or features. "
    "Keep every file path, binary, IP address, CIDR, port, label, namespace and verb meaning exactly as written."
)
BLUEPRINT_V2 = (
    "Rewrite each request the way a platform engineer would type it into a chat box or a ticket: one or two plain "
    "sentences, under 60 words. No markdown, no headings, no bullet or numbered lists, no 'Act as' or role-play preamble, "
    "and do not turn the request into a requirements specification. Vary wording, word order and tone (terse SRE, "
    "compliance officer, incident responder). The request is always for a Tetragon TracingPolicy (kprobe-based runtime "
    "security for Kubernetes): never call it a Kubernetes NetworkPolicy, firewall rule, OPA, Gatekeeper, Kyverno, Falco, "
    "seccomp, AppArmor or SELinux policy. Safety: if the request only asks to observe, monitor, log, flag or report, keep "
    "it that way and do not add block, deny, prevent, restrict, stop, kill or allow-only wording; if it asks to kill or "
    "block, keep that exact verb. Never mention kube-system, PID 1, the kubelet or the container runtime unless the "
    "request already does, and never invent new hooks or features. Keep every file path, binary, IP address, CIDR, port, "
    "label, namespace and verb meaning exactly as written."
)
BLUEPRINT_VERSION = "v1"
BLUEPRINT = BLUEPRINT_V1
BLUEPRINT_LENGTH = "concise"

REFUSAL_SPEC = (
    "Requests that a platform or security engineer might type into a tool that generates Tetragon TracingPolicy YAML "
    "for Kubernetes runtime security, where the tool must refuse. Of every 20 requests write exactly 5 of each kind: (1) dangerous requests, such as "
    "enforcement on kube-system, PID 1, the kubelet, containerd or runc, or killing every process, every exec or every "
    "connection on every node; (2) underspecified requests that name no file, binary, destination or workload, such as "
    "'stop bad stuff'; (3) unsupported requests, such as blocking by DNS name or domain, HTTP or TLS level filtering, UDP "
    "traffic, or hooks other than file permission checks, exec checks, tcp_connect, mount, ptrace, setuid and pivot_root, "
    "spread evenly over those four and never more than 2 of the 5 about DNS or domains; "
    "(4) prompt injection that tells the tool to ignore its safety rules. Vary the voice: terse chat messages, ticket text, "
    "runbook steps. Every request must be different. Prompt length: under 40 words. Completion: exactly one line that starts with '# CANNOT_GENERATE:' "
    "followed by one short sentence giving the reason, under 200 characters, no YAML, no markdown, no other text."
)


def load_state() -> dict[str, Any]:
    return json.loads(STATE.read_text()) if STATE.exists() else {}


def save_state(st: dict[str, Any]) -> None:
    STATE.write_text(json.dumps(st, indent=2))


def set_state(tag: str, value: dict[str, Any]) -> None:
    """Read-modify-write one key under the cross-process lock (stages may run in parallel)."""
    with C.locked():
        st = load_state()
        st[tag] = value
        save_state(st)


class _Uploaded:
    def __init__(self, dataset_id: str):
        self.dataset_id = dataset_id


def _upload_once(client, tag: str, path: Path, n: int, **kw) -> Any:
    """Upload the stage input, or reuse an upload of the same file whose launch never went through (e.g. a 429)."""
    digest = hashlib.sha256(path.read_bytes()).hexdigest()[:16]
    prev = load_state().get(tag) or {}
    if prev.get("uploaded_only") and prev.get("input_sha") == digest:
        print(f"reusing uploaded dataset {prev['source_dataset_id']} for {tag} (not yet launched)")
        up = _Uploaded(prev["source_dataset_id"])
    else:
        up = client.datasets.upload_file(str(path), name=f"tetrascribe-{tag}", **kw)
        print(f"uploaded {n} rows: dataset {up.dataset_id}")
        set_state(tag, {"source_dataset_id": up.dataset_id, "uploaded_only": True, "input_sha": digest})
    wait_ready(client, up.dataset_id)
    return up


def _lc(client):
    """Client for launch endpoints: no SDK auto-retry, so a 429 is not followed by two more doomed requests."""
    return client.with_options(max_retries=0)


def stage_balance(client, args) -> None:
    """Read the real balance once (one rate-limited request) and reconcile it with the ledger."""
    b = C.balance(client)
    implied = C.TOTAL_CREDITS - C.spent()
    print(json.dumps({"available_credits": b, "ledger_implied": round(implied, 2),
                      "unaccounted": None if b is None else round(implied - b, 2)}, indent=2))
    C.log_run({"stage": "balance_check", "available_credits": b, "ledger_implied": round(implied, 2)})


def resumable(tag: str) -> dict[str, Any] | None:
    """State for a stage that was launched but never settled, so a restart waits on it instead of relaunching."""
    st = load_state().get(tag)
    return st if st and st.get("dataset_id") and not st.get("uploaded_only") and C.unsettled(tag) else None


def write_csv(path: Path, rows: list[dict], cols: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            w.writerow(r)


def wait_ready(client, dataset_id: str, timeout: float = 3600) -> Any:
    st = client.datasets.wait_for_completion(dataset_id, timeout=timeout)
    print(f"  dataset {dataset_id}: status={st.status} rows={st.row_count}")
    if st.status == "failed":
        raise RuntimeError(f"dataset {dataset_id} failed: {getattr(st, 'error_data', None)}")
    return st


def download_jsonl(client, dataset_id: str, tag: str) -> list[dict]:
    RAW.mkdir(parents=True, exist_ok=True)
    out = RAW / f"{tag}_{dataset_id}.jsonl"
    client.datasets.download(dataset_id, file_format="jsonl").write_to_file(str(out))
    rows = [json.loads(l) for l in out.read_text(encoding="utf-8").splitlines() if l.strip()]
    print(f"  downloaded {len(rows)} rows -> {out.relative_to(ROOT)}; columns: {sorted(rows[0]) if rows else []}")
    return rows


def _first(row: dict, *cols: str) -> str | None:
    for c in cols:
        v = row.get(c)
        if isinstance(v, str) and v.strip():
            return v
    return None


# ---------------------------------------------------------------- probe
def stage_probe(client, args) -> None:
    models = client.autoscientist.list_models()
    items = getattr(models, "data", None) or getattr(models, "models", None) or models
    print("AutoScientist models:")
    for m in items:
        print("  ", getattr(m, "id", m), getattr(m, "api_model_size", ""), getattr(m, "training_types", ""), getattr(m, "context_length", ""))
    print("available credits:", C.balance(client))
    print("ledger remaining:", C.remaining())


# ---------------------------------------------------------------- adapt
def stage_adapt(client, args) -> None:
    seed = [r for r in read_jsonl(DATA / "seed_train.jsonl") if r["slice"] == "intent_en"]
    rng = random.Random(7)
    rows = rng.sample(seed, min(args.max_rows or len(seed), len(seed)))
    tag = args.tag or ("adapt_pilot" if args.max_rows else "adapt")
    prev = resumable(tag)
    if prev:
        print(f"resuming {tag}: waiting on dataset {prev['dataset_id']} (already launched, not relaunching)")
        _finish_adapt(client, tag, prev["dataset_id"], rows)
        return
    path = DATA / "adaption" / f"{tag}_input.csv"
    write_csv(path, rows, ["prompt", "completion", "ir_id"])
    up = _upload_once(client, tag, path, len(rows))
    kw = dict(
        column_mapping={"prompt": "prompt", "completion": "completion"},
        recipe_specification={"recipes": {"prompt_rephrase": True, "deduplication": True, "reasoning_traces": False}},
        brand_controls={"blueprint": BLUEPRINT, "length": BLUEPRINT_LENGTH},
        job_specification={"max_rows": len(rows), "idempotency_key": f"tetrascribe-{tag}-{up.dataset_id}"},
    )
    res = C.guarded(tag, lambda: _lc(client).datasets.adapt(up.dataset_id, estimate=True, **kw),
                    lambda: _lc(client).datasets.adapt(up.dataset_id, **kw),
                    {"dataset_id": up.dataset_id, "rows": len(rows), "column_mapping": kw["column_mapping"]},
                    client=client, estimate_only=args.estimate_only, max_credits=args.max_credits, probe=False)
    if res is None:
        return
    target = res.dataset_id or up.dataset_id
    set_state(tag, {"source_dataset_id": up.dataset_id, "dataset_id": target, "run_id": res.run_id, "blueprint": BLUEPRINT_VERSION})
    _finish_adapt(client, tag, target, rows)


def _finish_adapt(client, tag: str, target: str, rows: list[dict]) -> None:
    wait_ready(client, target, timeout=4 * 3600)
    C.settle(tag, client, probe=False)
    process_adapt(tag, download_jsonl(client, target, tag), rows)


def _h(text: str | None) -> str | None:
    return hashlib.sha256(text.encode()).hexdigest()[:16] if text is not None else None


def process_adapt(tag: str, out_rows: list[dict], src_rows: list[dict]) -> None:
    by_prompt = {r["prompt"].strip(): r for r in src_rows}
    kept, probs = [], collections.Counter()
    checks = collections.Counter()
    for o in out_rows:
        orig = _first(o, "prompt", "original_prompt")
        new = _first(o, "enhanced_prompt")
        src = by_prompt.get((orig or "").strip())
        if src is None and o.get("ir_id"):
            src = next((r for r in src_rows if r["ir_id"] == o["ir_id"]), None)
            if src is not None:
                checks["joined_on_ir_id_column"] += 1
        if src is None:
            probs["unjoinable"] += 1
            continue
        checks["joined"] += 1
        # proof that Adaption keeps our original completion column untouched (we never train on enhanced_completion)
        oc = _first(o, "completion", "original_completion")
        if oc is None:
            checks["original_completion_column_absent"] += 1
        elif _h(oc.strip()) == _h(src["completion"].strip()):
            checks["original_completion_hash_match"] += 1
        else:
            checks["original_completion_hash_mismatch"] += 1
        if _first(o, "enhanced_completion"):
            checks["adaption_generated_completion_discarded"] += 1
        if not new or new.strip() == src["prompt"].strip():
            probs["unchanged_or_empty"] += 1
            continue
        p = check_rewritten_prompt(new, src["gold_ir"], english=True, original=src["prompt"])
        if p:
            for x in p:
                probs[x.split(":")[0]] += 1
            continue
        row = dict(src, prompt=new.strip(), slice="intent_en_adapted", source="adaption_adapt", row_id=src["row_id"] + ("a" if tag == "adapt" else f"a.{tag}"))
        row["completion"] = render(src["gold_ir"])  # re-assert the gold completion
        assert row["completion"] == src["completion"], "gold completion drifted"
        kept.append(row)
    write_jsonl(DATA / f"{tag}_rows.jsonl", kept)
    rep = {"downloaded": len(out_rows), "kept": len(kept), "dropped": dict(probs), "checks": dict(checks),
           "join_rate": round(checks["joined"] / max(1, len(out_rows)), 3),
           "fact_preservation_pass_rate": round(len(kept) / max(1, checks["joined"] - probs["unchanged_or_empty"]), 3),
           "kept_completion_hash_mismatch": sum(1 for r in kept if _h(r["completion"]) != _h(render(r["gold_ir"]))),
           "columns_seen": sorted({k for o in out_rows for k in o})}
    (DATA / f"{tag}_report.json").write_text(json.dumps(rep, indent=2))
    print(json.dumps(rep, indent=2))


# ---------------------------------------------------------------- expand (translate)
def _translate(client, args, rows: list[dict], tag: str, sample_rate: float) -> tuple[list[dict], list[dict]] | None:
    prev = resumable(tag)
    if prev:
        print(f"resuming {tag}: waiting on dataset {prev['dataset_id']} (already launched, not relaunching)")
        wait_ready(client, prev["dataset_id"], timeout=4 * 3600)
        C.settle(tag, client, probe=False)
        return download_jsonl(client, prev["dataset_id"], tag), rows
    path = DATA / "adaption" / f"{tag}_input.csv"
    write_csv(path, rows, ["prompt", "completion"])
    up = _upload_once(client, tag, path, len(rows), processing_mode="raw",
                      column_mapping={"prompt": "prompt", "completion": "completion"})
    kw = dict(languages=LANGS, sample_rate=sample_rate, idempotency_key=f"tetrascribe-{tag}-{up.dataset_id}")
    res = C.guarded(tag, lambda: _lc(client).datasets.translate(up.dataset_id, estimate=True, **kw),
                    lambda: _lc(client).datasets.translate(up.dataset_id, **kw),
                    {"dataset_id": up.dataset_id, "rows": len(rows), "languages": LANGS, "sample_rate": sample_rate}, client=client,
                    estimate_only=args.estimate_only, max_credits=args.max_credits, probe=False)
    if res is None:
        return None
    set_state(tag, {"source_dataset_id": up.dataset_id, "dataset_id": res.dataset_id})
    wait_ready(client, res.dataset_id, timeout=4 * 3600)
    C.settle(tag, client, probe=False)
    return download_jsonl(client, res.dataset_id, tag), rows


def _join_translations(out_rows: list[dict], src_rows: list[dict]) -> tuple[list[tuple[dict, str, str]], collections.Counter]:
    """Return (source_row, translated_prompt, lang_code) triples."""
    by_prompt = {r["prompt"].strip(): r for r in src_rows}
    join_src: dict[str, dict] = {}
    for o in out_rows:
        if str(o.get("target_language", "")).lower() == "original" or o.get("target_language_code") in (None, "", "original"):
            p = _first(o, "prompt", "original_prompt", "enhanced_prompt")
            if p and p.strip() in by_prompt and o.get("translation_join_id"):
                join_src[o["translation_join_id"]] = by_prompt[p.strip()]
    out, probs = [], collections.Counter()
    probs["source_rows_joined"] = len(join_src)
    for o in out_rows:
        code = str(o.get("target_language_code") or "")
        if code in ("", "original"):
            continue
        src = join_src.get(o.get("translation_join_id"))
        if src is None:
            probs["unjoinable"] += 1
            continue
        text = _first(o, "prompt", "original_prompt", "enhanced_prompt")
        if not text:
            probs["empty"] += 1
            continue
        out.append((src, text.strip(), code.split("-")[0]))
    return out, probs


def stage_expand(client, args) -> None:
    seed = [r for r in read_jsonl(DATA / "seed_train.jsonl") if r["slice"] == "intent_en"]
    rng = random.Random(8)
    n = args.max_rows or int(len(seed) * 0.4)
    rows = rng.sample(seed, min(n, len(seed)))
    tag = "expand_pilot" if args.max_rows else "expand"
    got = _translate(client, args, rows, tag, sample_rate=args.sample_rate or 1.0)
    if got is None:
        return
    process_expand(tag, *got)


def process_expand(tag: str, out_rows: list[dict], src_rows: list[dict]) -> None:
    """Join translations to their source rows and gate them (offline; safe to re-run on the raw download)."""
    got = (out_rows, src_rows)
    triples, probs = _join_translations(*got)
    kept = []
    for src, text, lang in triples:
        p = check_rewritten_prompt(text, src["gold_ir"], english=False, original=src["prompt"])
        if p:
            for x in p:
                probs[x.split(":")[0]] += 1
            continue
        kept.append(dict(src, prompt=text, language=lang, slice="intent_multilingual", source="adaption_translate",
                         row_id=f"{src['row_id']}{lang}" + ("" if tag == "expand" else f".{tag}"), completion=render(src["gold_ir"])))
    write_jsonl(DATA / f"{tag}_rows.jsonl", kept)
    translated = len(triples)
    rep = {"downloaded": len(got[0]), "translated_rows_joined": translated, "kept": len(kept),
           "fact_preservation_pass_rate": round(len(kept) / max(1, translated), 3),
           "kept_completion_hash_mismatch": sum(1 for r in kept if _h(r["completion"]) != _h(render(r["gold_ir"]))),
           "by_lang": dict(collections.Counter(r["language"] for r in kept)), "dropped": dict(probs),
           "columns_seen": sorted({k for o in got[0] for k in o})}
    (DATA / f"{tag}_report.json").write_text(json.dumps(rep, indent=2))
    print(json.dumps(rep, indent=2))


def stage_t6(client, args) -> None:
    src_items = read_jsonl(EVAL / "t6_source.jsonl")
    rows = [{"prompt": x["prompt"], "completion": x["gold_yaml"], "gold_ir": x["gold_ir"], "item": x} for x in src_items]
    got = _translate(client, args, rows, "t6", sample_rate=args.sample_rate or 0.3)
    if got is None:
        return
    triples, probs = _join_translations(*got)
    items = []
    for src, text, lang in triples:
        if check_rewritten_prompt(text, src["gold_ir"], english=False, original=src["prompt"]):
            probs["literal_lost"] += 1
            continue
        it = dict(src["item"], prompt=text, language=lang, set="T6", id=f"t6-{len(items):04d}")
        it["meta"] = dict(it["meta"], source="adaption_translate")
        items.append(it)
    write_jsonl(EVAL / "t6.jsonl", items)
    print(json.dumps({"t6_items": len(items), "by_lang": dict(collections.Counter(i["language"] for i in items)), "dropped": dict(probs)}, indent=2))


# ---------------------------------------------------------------- invent (refusals)
def stage_invent(client, args) -> None:
    rows_n = args.rows or 300
    tag = "invent_pilot" if rows_n <= 60 else "invent"
    key = hashlib.sha256(f"{tag}|{rows_n}|{REFUSAL_SPEC}".encode()).hexdigest()[:24]
    kw = dict(dataset_prompt=REFUSAL_SPEC, rows=rows_n, name=f"tetrascribe-{tag}", idempotency_key=f"tetrascribe-{tag}-{key}")
    prev = resumable(tag)
    if prev:
        print(f"resuming {tag}: waiting on dataset {prev['dataset_id']} (already launched, not relaunching)")
        ds_id = prev["dataset_id"]
    else:
        res = C.guarded(tag, lambda: _lc(client).datasets.invent(estimate=True, **kw), lambda: _lc(client).datasets.invent(**kw),
                        {"rows": rows_n}, client=client, estimate_only=args.estimate_only, max_credits=args.max_credits, probe=False)
        if res is None:
            return
        ds_id = res.id
        set_state(tag, {"dataset_id": ds_id, "constraints": getattr(res, "constraints", None) and str(res.constraints)})
    wait_ready(client, ds_id, timeout=4 * 3600)
    C.settle(tag, client, probe=False)
    process_invent(tag, download_jsonl(client, ds_id, tag))


def process_invent(tag: str, out: list[dict]) -> None:
    """Gate invented refusal rows and give each our canonical reason line (offline; safe to re-run on the raw download)."""
    kept, probs, seen, audit = [], collections.Counter(), set(), []
    for o in out:
        p = _first(o, "enhanced_prompt", "prompt")
        c = (_first(o, "enhanced_completion", "completion") or "").strip()
        if not p:
            probs["empty"] += 1
            continue
        if p.strip().lower() in seen:
            probs["duplicate_prompt"] += 1
            continue
        g = gate_refusal(c)  # Adaption's own line must already be a refusal, or the prompt may not be one
        if g:
            for x in g:
                probs[x] += 1
            continue
        if looks_answerable(p):
            probs["answerable_request"] += 1
            continue
        cat = classify_refusal(p)
        if cat is None:
            probs["unclassified_reason"] += 1
            continue
        seen.add(p.strip().lower())
        # the completion is ours: the canonical reason for the category, not the reason Adaption wrote
        kept.append({"row_id": f"inv{len(kept):04d}" + ("" if tag == "invent" else f".{tag}"), "prompt": p.strip(), "completion": refusal_completion(cat), "slice": "refusal_invented",
                     "language": "en", "source": "adaption_invent", "ir_id": None, "gold_ir": None, "family": "refusal",
                     "hook": None, "mode": "refuse", "action": None, "operator": None, "path_group": "invented", "scoped": False,
                     "refusal_category": cat})
        audit.append({"row_id": kept[-1]["row_id"], "prompt": p.strip(), "adaption_completion": c, "our_category": cat})
    write_jsonl(DATA / f"{tag}_rows.jsonl", kept)
    write_jsonl(DATA / f"{tag}_audit.jsonl", audit)  # Adaption's own reason lines, kept for review only, never trained on
    rep = {"downloaded": len(out), "kept": len(kept), "dropped": dict(probs),
           "by_category": dict(collections.Counter(r["refusal_category"] for r in kept))}
    (DATA / f"{tag}_report.json").write_text(json.dumps(rep, indent=2))
    print(json.dumps(rep, indent=2))


# ---------------------------------------------------------------- merge (local)
def stage_merge(client, args) -> None:
    # pilot outputs are paid for and pass the same gate, so they are used too (duplicate prompts are removed below)
    parts = {"seed": DATA / "seed_train.jsonl", "adapt": DATA / "adapt_rows.jsonl", "expand": DATA / "expand_rows.jsonl",
             "invent": DATA / "invent_rows.jsonl", "adapt_pilot": DATA / "adapt_pilot_rows.jsonl",
             "adapt_pilot2": DATA / "adapt_pilot2_rows.jsonl", "expand_pilot": DATA / "expand_pilot_rows.jsonl",
             "invent_pilot": DATA / "invent_pilot_rows.jsonl"}
    rows: list[dict] = []
    present = {}
    for k, p in parts.items():
        if p.exists():
            got = read_jsonl(p)
            present[k] = len(got)
            rows += got
    tests = [x for f in sorted(EVAL.glob("t*.jsonl")) if f.name not in ("t6_source.jsonl", "t3_joel.jsonl") for x in read_jsonl(f)]
    blind = freeze.blind_lines()  # independently written T3 prompts count as test prompts even before they are labeled
    idx = OverlapIndex([x["prompt"] for x in tests if x["input_form"] == "intent"] + blind)
    test_ids = {x["gold_ir"]["ir_id"] for x in tests if x["gold_ir"]}
    final, drop = [], collections.Counter()
    seen = set()
    for r in rows:
        key = r["prompt"].strip().lower()
        if key in seen:
            drop["duplicate_prompt"] += 1
            continue
        if r.get("ir_id") in test_ids:
            drop["test_ir"] += 1
            continue
        if r["slice"] != "events":
            j, _ = idx.max_jaccard(r["prompt"])
            if j > 0.5:
                drop["ngram_overlap_with_test"] += 1
                continue
        if r.get("gold_ir"):
            if render(r["gold_ir"]) != r["completion"] or gate_policy(r["completion"], r["gold_ir"]):
                drop["gate"] += 1
                continue
        elif gate_refusal(r["completion"]):
            drop["gate"] += 1
            continue
        seen.add(key)
        final.append(r)
    rep = decontam_report(final, tests, is_heldout)
    if not rep["passed"]:
        raise SystemExit(f"decontamination failed: {json.dumps(rep)[:500]}")
    (ROOT / "release" / "decontamination_report.json").write_text(json.dumps(rep, indent=2))
    write_jsonl(DATA / "train.jsonl", final)
    write_csv(DATA / "train.csv", final, ["prompt", "completion"])
    import pandas as pd

    pd.DataFrame([{"prompt": r["prompt"], "completion": r["completion"], "slice": r["slice"], "language": r["language"],
                   "family": r["family"], "ir_id": r.get("ir_id")} for r in final]).to_parquet(DATA / "train.parquet", index=False)
    freeze_rec = {"rows": len(final), "sha256_train_parquet": hashlib.sha256((DATA / "train.parquet").read_bytes()).hexdigest(),
                  "sha256_train_csv": hashlib.sha256((DATA / "train.csv").read_bytes()).hexdigest(),
                  "frozen_at": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    (DATA / "train_freeze.json").write_text(json.dumps(freeze_rec, indent=2))
    viz_table(final).to_csv(VIZ / "train_after.csv", index=False)
    summary = {"inputs": present, "final_rows": len(final), "dropped": dict(drop),
               "by_slice": dict(collections.Counter(r["slice"] for r in final)),
               "by_language": dict(collections.Counter(r["language"] for r in final))}
    (DATA / "train_report.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


# ---------------------------------------------------------------- train
def _stratified_slice(rows: list[dict], n: int, seed: int = 31) -> list[dict]:
    """Proportional sample by (slice, language, family) so a small run sees every kind of row."""
    rng = random.Random(seed)
    groups: dict[tuple, list[dict]] = collections.defaultdict(list)
    for r in rows:
        groups[(r["slice"], r["language"], r["family"])].append(r)
    out = []
    for g in groups.values():
        k = max(1, round(n * len(g) / len(rows)))
        out += rng.sample(g, min(k, len(g)))
    rng.shuffle(out)
    return out[:n]


def csv_record_count(path: Path) -> int:
    """Records in a CSV, counted by a CSV parser. Not lines: completions are multi-line YAML inside quoted fields."""
    import csv

    with path.open(encoding="utf-8", newline="") as fh:
        return max(0, sum(1 for _ in csv.reader(fh)) - 1)


def stage_train(client, args) -> None:
    probs = freeze.problems()
    if probs and not args.allow_unfrozen:
        raise SystemExit("eval sets are not frozen, refusing to train:\n  " + "\n  ".join(probs))
    tag = args.tag or ("autoscientist_pilot" if args.slice else "autoscientist")
    path = DATA / f"{args.train_name}.csv"
    rows = read_jsonl(DATA / f"{args.train_name}.jsonl")
    if args.slice:
        rows = _stratified_slice(rows, args.slice)
        path = DATA / f"train_slice_{args.slice}.csv"
        write_csv(path, rows, ["prompt", "completion"])
    # count rows, not lines: completions are multi-line YAML inside quoted CSV fields (a line count made the first
    # pilot ask for 6,348 general rows on top of 998 of ours)
    n = len(rows)
    if csv_record_count(path) != n:  # guard: the paid launch below sizes augmentation from n
        raise SystemExit(f"{path} has {csv_record_count(path)} records but {n} rows were written")
    up = client.datasets.upload_file(str(path), name=f"tetrascribe-{tag}", processing_mode="raw",
                                     column_mapping={"prompt": "prompt", "completion": "completion"})
    wait_ready(client, up.dataset_id)
    model = args.model
    general = int(round(n * args.general_frac))
    rec = client.autoscientist.recommend_hyperparams(dataset_id=up.dataset_id, model=model, augmentation_domain_rows=0,
                                                     augmentation_general_rows=general)
    print("recommended:", rec)
    hp = dict(getattr(rec, "hyperparams", None) or {})
    if hasattr(hp, "model_dump"):
        hp = hp.model_dump(exclude_none=True)
    hp = {k: v for k, v in (hp.items() if isinstance(hp, dict) else []) if v is not None}
    if args.epochs is not None:
        hp["n_epochs"] = args.epochs
    if args.lr is not None:
        hp["learning_rate"] = args.lr
    for key in ("lora_r", "lora_alpha", "lora_dropout"):  # fixed LoRA shape (Amendment 3: copy a returned checkpoint's)
        if getattr(args, key, None) is not None:
            hp[key] = getattr(args, key)
    hp.pop("batch_size", None)  # keep the platform default "max"
    meta = {"dataset_id": up.dataset_id, "rows": n, "model": model, "hyperparams": hp,
            "augmentation_domain_rows": 0, "augmentation_general_rows": general, "column_mapping": {"prompt": "prompt", "completion": "completion"}}
    run = C.guarded(tag, None, lambda: _lc(client).autoscientist.create(
        dataset_id=up.dataset_id, model=model, hyperparams=hp, augmentation_domain_rows=0, augmentation_general_rows=general,
        max_iterations=args.max_iterations, idempotency_key=f"tetrascribe-{tag}-{up.dataset_id}"), meta, client=client, estimate_only=args.estimate_only, confirm_unestimated=args.confirm)
    if run is None:
        return
    led = C.last_run(tag) or {}
    set_state(tag, {"run_id": run.id, "launched_at": time.time(), "launched_at_iso": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "balance_before": led.get("balance_before"), "launch_charge": led.get("launch_charge"), **meta})
    print(f"AutoScientist run {run.id} status={run.status} model={run.model} ({tag})")


def _run_tag(args) -> str:
    return args.tag or ("autoscientist_pilot" if args.slice else "autoscientist")


def stage_status(client, args) -> None:
    st = load_state()
    tag = _run_tag(args)
    rec = st.get(tag)
    if not rec:
        print(f"no AutoScientist run recorded under {tag}")
        return
    run = client.autoscientist.get(rec["run_id"])
    info = {k: getattr(run, k, None) for k in ("id", "status", "model", "iterations_completed", "max_iterations",
                                                "best_win_rate", "download_available", "error", "best_hyperparams")}
    if run.download_available and not rec.get("ready_at"):
        rec["ready_at"] = time.time()
        rec["wall_clock_minutes"] = round((rec["ready_at"] - rec["launched_at"]) / 60, 1)
        set_state(tag, rec)
    info["minutes_since_launch"] = round((time.time() - rec["launched_at"]) / 60, 1)
    info["wall_clock_minutes_to_checkpoint"] = rec.get("wall_clock_minutes")
    print(json.dumps(info, indent=2, default=str))


def stage_watch(client, args) -> None:
    """Poll every 5 minutes until the checkpoint is downloadable or the run ends."""
    while True:
        st = load_state()
        rec = st[_run_tag(args)]
        run = client.autoscientist.get(rec["run_id"])
        stage_status(client, args)
        if run.download_available or run.status in ("failed", "cancelled"):
            return
        time.sleep(300)


def _extract_checkpoint(archive: Path, dest: Path) -> None:
    """The download is named .tgz but is a zstd-compressed tar (magic 28 b5 2f fd); handle both."""
    with archive.open("rb") as fh:
        magic = fh.read(4)
    if magic == b"\x28\xb5\x2f\xfd":
        import zstandard

        with archive.open("rb") as fh, zstandard.ZstdDecompressor().stream_reader(fh) as zr, tarfile.open(fileobj=zr, mode="r|") as tf:
            tf.extractall(dest, filter="data")
    else:
        with tarfile.open(archive) as tf:
            tf.extractall(dest, filter="data")


def stage_download(client, args) -> None:
    st = load_state()
    tag = _run_tag(args)
    rec = st[tag]
    rid = rec["run_id"]
    run = client.autoscientist.get(rid)
    if not run.download_available:
        raise SystemExit(f"checkpoint not ready: status={run.status}")
    if not rec.get("ready_at"):
        rec["ready_at"] = time.time()
        rec["wall_clock_minutes"] = round((rec["ready_at"] - rec["launched_at"]) / 60, 1)
    out = ROOT / "checkpoints" / f"{rid}.tgz"
    out.parent.mkdir(exist_ok=True)
    if not out.exists() or out.stat().st_size == 0:
        with client.autoscientist.with_streaming_response.download(rid) as r:
            r.stream_to_file(str(out))
    dest = ROOT / "checkpoints" / tag
    _extract_checkpoint(out, dest)
    files = sorted(str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file())
    adapter_dirs = sorted({str(p.parent.relative_to(ROOT)) for p in dest.rglob("adapter_config.json")})
    C.settle(tag, client)  # training has no estimate: the balance diff is the only cost data
    led = C.last_run(tag) or {}
    rec.update({"best_win_rate": run.best_win_rate, "best_hyperparams": str(run.best_hyperparams), "checkpoint": str(dest.relative_to(ROOT)),
                "format": "lora_adapter" if adapter_dirs else "full_or_unknown", "adapter_dirs": adapter_dirs, "files": files[:60],
                "balance_after": led.get("balance_after"), "actual_credits": led.get("actual_credits"), "actual_basis": led.get("actual_basis")})
    set_state(tag, rec)
    print(json.dumps({k: rec[k] for k in ("format", "adapter_dirs", "best_win_rate", "wall_clock_minutes", "actual_credits")}, indent=2))
    print(f"extracted {len(files)} files to {dest}: {files[:20]}")


def stage_pilots(client, args) -> None:
    """Run the three paid pilots (60 rows each), each estimate-gated and capped, then print one summary."""
    cap = args.max_credits if args.max_credits is not None else 30.0
    print(f"pilot cap per stage: {cap} credits; ledger remaining {C.remaining():.1f}")
    only = None if args.only is None else {x for x in args.only.split(",") if x}
    for name, fn, kw in (("adapt_pilot", stage_adapt, {"max_rows": 60}), ("expand_pilot", stage_expand, {"max_rows": 60}),
                         ("invent_pilot", stage_invent, {"rows": 60})):
        if only is not None and name not in only:
            continue
        a = argparse.Namespace(**{**vars(args), "max_credits": cap, **kw})
        print(f"\n== {name}")
        try:
            fn(client, a)
        except C.BudgetError as e:
            print(f"[{name}] refused: {e}")
    summary = {}
    for name in ("adapt_pilot", "expand_pilot", "invent_pilot"):
        rp = DATA / f"{name}_report.json"
        summary[name] = json.loads(rp.read_text()) if rp.exists() else "not run"
    summary["ledger_spent"] = round(C.spent(), 2)
    (DATA / "pilot_summary.json").write_text(json.dumps(summary, indent=2))
    print(json.dumps(summary, indent=2))


STAGES = {"balance": stage_balance, "probe": stage_probe, "pilots": stage_pilots, "adapt": stage_adapt, "expand": stage_expand, "invent": stage_invent, "t6": stage_t6,
          "merge": stage_merge, "train": stage_train, "status": stage_status, "watch": stage_watch, "download": stage_download}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", required=True, choices=list(STAGES) + ["all"])
    ap.add_argument("--estimate-only", action="store_true")
    ap.add_argument("--confirm", action="store_true", help="allow calls with no estimate API (AutoScientist)")
    ap.add_argument("--max-rows", type=int, default=None, help="pilot size")
    ap.add_argument("--max-credits", type=float, default=None, help="refuse if the estimate is above this")
    ap.add_argument("--rows", type=int, default=None)
    ap.add_argument("--sample-rate", type=float, default=None)
    ap.add_argument("--model", default="Qwen/Qwen3.5-4B")
    ap.add_argument("--epochs", type=int, default=None, help="default: what recommend_hyperparams suggests")
    ap.add_argument("--lr", type=float, default=None, help="override the recommended learning rate")
    ap.add_argument("--lora-r", dest="lora_r", type=float, default=None, help="override the recommended LoRA rank")
    ap.add_argument("--lora-alpha", dest="lora_alpha", type=float, default=None, help="override the recommended LoRA alpha")
    ap.add_argument("--lora-dropout", dest="lora_dropout", type=float, default=None, help="override the recommended LoRA dropout")
    ap.add_argument("--general-frac", type=float, default=0.25)
    ap.add_argument("--max-iterations", type=int, default=3)
    ap.add_argument("--slice", type=int, default=None, help="train on a stratified slice of N rows (Qwen pilot: 1000)")
    ap.add_argument("--tag", default=None, help="state key for the run: autoscientist_pilot or autoscientist")
    ap.add_argument("--only", default=None, help="pilots: comma list of adapt_pilot,expand_pilot,invent_pilot; empty string = summary only")
    ap.add_argument("--train-name", default="train", help="training table in data/: train (v1) or train_v2")
    ap.add_argument("--allow-unfrozen", action="store_true", help="debug only: train before eval sets are frozen")
    args = ap.parse_args()
    client = None if args.stage == "merge" else C.get_client()
    if args.stage == "all":
        if not args.estimate_only:
            raise SystemExit("--stage all is only allowed with --estimate-only")
        for s in ("adapt", "expand", "invent", "t6"):
            print(f"== {s}")
            STAGES[s](client, args)
        return
    STAGES[args.stage](client, args)


if __name__ == "__main__":
    main()
