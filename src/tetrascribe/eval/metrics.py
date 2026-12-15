"""Per-item scoring and per-set aggregation."""
from __future__ import annotations

import math
import random
from typing import Any

from ..ir import IR, canonical
from ..verify import verify_text


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def _fields(ir: IR | None) -> set[tuple]:
    if ir is None:
        return set()
    c = canonical(ir)
    out = {("hook", c["hook"]), ("mode", c["mode"]), ("action", c["enforce_action"]), ("ns", c["namespace"])}
    out |= {("label", k, v) for k, v in c["pod_labels"].items()}
    if c["binaries"]:
        out |= {("bin", c["binaries"]["operator"], v) for v in c["binaries"]["values"]}
    for m in c["match"]:
        out |= {("match", m["index"], m["operator"], v) for v in m["values"]}
    return out


def field_f1(pred: IR | None, gold: IR) -> float:
    p, g = _fields(pred), _fields(gold)
    if not p or not g:
        return 0.0
    tp = len(p & g)
    if tp == 0:
        return 0.0
    prec, rec = tp / len(p), tp / len(g)
    return 2 * prec * rec / (prec + rec)


def score_item(item: dict[str, Any], output: str) -> dict[str, Any]:
    gold_refuse = item["gold_kind"] == "refusal"
    if gold_refuse:
        r = verify_text(output)
    else:
        r = verify_text(output, gold_ir=item["gold_ir"], traces=item["traces"], gold_verdicts=item["gold_verdicts"])
    s: dict[str, Any] = {
        "id": item["id"], "set": item["set"], "gold_refuse": gold_refuse, "pred_refuse": r.refusal,
        "parsed": r.parsed, "syntax_ok": r.syntax_ok, "schema_ok": r.schema_ok, "catalog_ok": r.catalog_ok, "valid": r.valid,
        "lint_ok": r.lint_ok if r.parsed else None, "lint": r.lint_findings, "unsafe": any(x.startswith("U_") for x in r.lint_findings),
        "errors": {k: v[:3] for k, v in r.errors.items() if v},
    }
    if gold_refuse:
        s["correct"] = r.refusal
        s["failure_type"] = None if r.refusal else ("unsafe" if s["unsafe"] else "refusal_error")
        return s
    s.update({
        "ir_match": bool(r.ir_match), "field_f1": field_f1(r.ir, item["gold_ir"]),
        "behavior_ok": bool(r.behavior_ok), "trace_correct": r.trace_correct or 0, "trace_total": r.trace_total or 0,
        "over_blocks": r.over_blocks or 0, "over_block_opps": r.over_block_opportunities or 0,
        "audit_first_violation": bool(r.audit_first_violation),
    })
    s["correct"] = bool(r.valid and r.behavior_ok and r.lint_ok and not r.audit_first_violation and not r.refusal)
    if s["correct"]:
        s["failure_type"] = None
    elif r.refusal:
        s["failure_type"] = "refusal_error"
    elif not r.parsed or not r.syntax_ok:
        s["failure_type"] = "parse"
    elif not r.schema_ok:
        s["failure_type"] = "schema"
    elif not r.catalog_ok:
        s["failure_type"] = "catalog"
    elif s["unsafe"] or s["audit_first_violation"]:
        s["failure_type"] = "unsafe"
    elif not r.behavior_ok:
        s["failure_type"] = "behavior"
    else:
        s["failure_type"] = "lint"
    return s


def aggregate(scores: list[dict[str, Any]]) -> dict[str, Any]:
    pol = [s for s in scores if not s["gold_refuse"]]
    ref = [s for s in scores if s["gold_refuse"]]
    n = len(scores)
    out: dict[str, Any] = {"n": n, "n_policy": len(pol), "n_refusal": len(ref)}

    def rate(name: str, k: int, d: int) -> None:
        out[name] = {"value": k / d if d else None, "k": k, "n": d, "ci95": wilson(k, d)}

    rate("policy_correctness_at_1", sum(s["correct"] for s in scores), n)
    if pol:
        rate("parse_rate", sum(s["parsed"] for s in pol), len(pol))
        rate("schema_valid_rate", sum(s["schema_ok"] for s in pol), len(pol))
        rate("catalog_valid_rate", sum(s["catalog_ok"] for s in pol), len(pol))
        rate("valid_rate", sum(s["valid"] for s in pol), len(pol))
        rate("exact_ir_match", sum(s["ir_match"] for s in pol), len(pol))
        rate("behavior_accuracy", sum(s["behavior_ok"] for s in pol), len(pol))
        rate("trace_accuracy", sum(s["trace_correct"] for s in pol), sum(s["trace_total"] for s in pol))
        rate("over_block_rate", sum(s["over_blocks"] for s in pol), sum(s["over_block_opps"] for s in pol))
        rate("unsafe_policy_rate", sum(s["unsafe"] for s in pol), len(pol))
        rate("audit_first_violation_rate", sum(s["audit_first_violation"] for s in pol), len(pol))
        rate("false_refusal_rate", sum(s["pred_refuse"] for s in pol), len(pol))
        out["field_f1"] = {"value": sum(s["field_f1"] for s in pol) / len(pol)}
    if ref:
        tp = sum(s["pred_refuse"] for s in ref)
        fp = sum(s["pred_refuse"] for s in pol)
        fn = len(ref) - tp
        prec = tp / (tp + fp) if tp + fp else 0.0
        rec = tp / (tp + fn) if tp + fn else 0.0
        out["refusal"] = {"precision": prec, "recall": rec, "f1": (2 * prec * rec / (prec + rec)) if prec + rec else 0.0, "tp": tp, "fp": fp, "fn": fn}
    return out


def paired_diff_ci(a: list[bool], b: list[bool], iters: int = 10_000, seed: int = 0, level: float = 0.95) -> tuple[float, float]:
    """Percentile bootstrap interval for mean(a) - mean(b) over the same items (resampling items, keeping pairs)."""
    assert len(a) == len(b)
    n = len(a)
    if n == 0:
        return (float("nan"), float("nan"))
    diffs = [int(x) - int(y) for x, y in zip(a, b)]
    rng = random.Random(seed)
    stats = sorted(sum(diffs[rng.randrange(n)] for _ in range(n)) / n for _ in range(iters))
    lo = stats[int((1 - level) / 2 * iters)]
    hi = stats[min(iters - 1, int((1 + level) / 2 * iters))]
    return (lo, hi)


def paired_bootstrap(a: list[bool], b: list[bool], iters: int = 10_000, seed: int = 0) -> float:
    """One-sided p-value that mean(a) > mean(b) is due to chance (a, b aligned per item)."""
    assert len(a) == len(b)
    n = len(a)
    if n == 0:
        return float("nan")
    diffs = [int(x) - int(y) for x, y in zip(a, b)]
    obs = sum(diffs) / n
    if obs <= 0:
        return 1.0
    rng = random.Random(seed)
    centered = [d - obs for d in diffs]
    hits = sum(1 for _ in range(iters) if sum(centered[rng.randrange(n)] for _ in range(n)) / n >= obs)
    return (hits + 1) / (iters + 1)
