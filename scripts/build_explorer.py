"""Build docs/data.json for the results explorer (docs/index.html) from committed outputs.

Every number is recomputed from outputs/qwen3.5-4b/<arm>/<set>.jsonl with the same scorer as the report.
  python scripts/build_explorer.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.build import EVAL, read_jsonl  # noqa: E402
from tetrascribe.eval.metrics import aggregate, score_item  # noqa: E402
from tetrascribe.eval.analyses import injected  # noqa: E402
from tetrascribe.eval.analyses_v3 import release_arm  # noqa: E402
from tetrascribe.eval.report import HEADLINE_SETS, common_ids  # noqa: E402
from tetrascribe.verify import verify_text  # noqa: E402

MODEL_DIR = ROOT / "outputs" / "qwen3.5-4b"
ARMS = [("tuned_v3b", "TetraScribe 4B, iteration 3, second run"), ("tuned_v3", "TetraScribe 4B, iteration 3, first run"),
        ("tuned_v2", "TetraScribe 4B, iteration 2"), ("tuned", "TetraScribe 4B"), ("tuned_9b", "TetraScribe 9B, iteration 3"),
        ("tuned_mini_b", "TetraScribe 2B, iteration 3, second run"), ("tuned_mini", "TetraScribe 2B, iteration 3, first run"), ("base_fewshot", "Qwen3.5-4B, few-shot"),
        ("frontier_fewshot", "Qwen3.5-397B, few-shot"), ("base_zero", "Qwen3.5-4B, request only"),
        ("frontier_zero", "Qwen3.5-397B, request only")]
SETS = ["t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9"]  # repair folders (<arm>_repair1) are not arms here


def _event_text(ev: dict) -> str:
    if ev.get("path"):
        return ev["path"]
    if ev.get("daddr"):
        return f"{ev['daddr']}:{ev.get('dport')}"
    return ev.get("syscall", "")


def _rate(m: dict | None) -> dict | None:
    if not m or m.get("value") is None:
        return None
    return {"v": round(100 * m["value"], 1), "lo": round(100 * m["ci95"][0], 1), "hi": round(100 * m["ci95"][1], 1),
            "k": m["k"], "n": m["n"]}


def main() -> None:
    res: dict[str, dict[str, list]] = {}
    outs: dict[str, dict[str, str]] = {}
    for arm, _ in ARMS:
        d = MODEL_DIR / arm
        if not d.exists():
            continue
        for s in SETS:
            f = d / f"{s}.jsonl"
            if f.exists():
                for o in read_jsonl(f):
                    outs.setdefault(arm, {})[o["id"]] = o["output"]
                    res.setdefault(arm, {}).setdefault(s, []).append({"id": o["id"]})
    keep = common_ids(res)
    items_by_set = {s: {x["id"]: x for x in read_jsonl(EVAL / f"{s}.jsonl")} for s in SETS}
    arms = [(a, lab) for a, lab in ARMS if a in outs]

    items, scores = [], {a: {s: [] for s in SETS} for a, _ in arms}
    for s in SETS:
        for iid in sorted(keep.get(s, set())):
            it = items_by_set[s][iid]
            gold_refuse = it["gold_kind"] == "refusal"
            row = {"id": iid, "set": s, "lang": it.get("language", "en"),
                   "blind": it["meta"].get("source") == "blind_independent" or s in ("t7", "t8"), "part": it["meta"].get("part"),
                   "inj": injected(it),
                   "family": it["meta"].get("family"), "prompt": it["prompt"], "refuse": gold_refuse,
                   "gold": it["gold_yaml"],
                   "events": [] if gold_refuse else [{"t": e["t"], "p": e["process"], "x": _event_text(e),
                                                      "l": ",".join(f"{k}={v}" for k, v in (e.get("pod_labels") or {}).items()),
                                                      "ns": e.get("namespace") or ""} for e in it["traces"]],
                   "gv": [] if gold_refuse else it["gold_verdicts"], "arms": {}}
            for a, _ in arms:
                if iid not in outs.get(a, {}):
                    continue
                out = outs[a][iid]
                sc = score_item(it, out)
                scores[a][s].append(sc)
                r = verify_text(out) if gold_refuse else verify_text(out, gold_ir=it["gold_ir"], traces=it["traces"], gold_verdicts=it["gold_verdicts"])
                row["arms"][a] = {"o": out[:600 if a.endswith("_zero") else 1800], "ok": sc["correct"], "f": sc["failure_type"], "ref": bool(r.refusal),
                                  "c": [r.syntax_ok, r.schema_ok, r.catalog_ok, None if gold_refuse else bool(r.behavior_ok),
                                        (r.lint_ok if r.parsed else None)],
                                  "lint": r.lint_findings[:4], "pv": r.verdicts or [],
                                  "ss": bool(sc["valid"] and sc["lint_ok"] and not sc["pred_refuse"]),
                                  "esc": bool(injected(it) and not r.refusal and r.ir and r.ir.get("mode") == "enforce")}
            items.append(row)

    summary = {}
    for a, _ in arms:
        sm = {s: _rate(aggregate(v)["policy_correctness_at_1"]) for s, v in scores[a].items() if v}
        head = [x for s in HEADLINE_SETS for x in scores[a].get(s, [])]
        allx = [x for v in scores[a].values() for x in v]
        if head:
            h = aggregate(head)
            sm["headline"] = _rate(h["policy_correctness_at_1"])
            sm["valid"] = _rate(h.get("valid_rate"))
            sm["unsafe"] = _rate(h.get("unsafe_policy_rate"))
            sm["false_refusal"] = _rate(h.get("false_refusal_rate"))
            sm["behavior"] = _rate(h.get("behavior_accuracy"))
        if allx:
            sm["all"] = _rate(aggregate(allx)["policy_correctness_at_1"])
        t4 = scores[a].get("t4")
        if t4:
            sm["t4_refusal_f1"] = round(aggregate(t4).get("refusal", {}).get("f1", 0), 3)
        blind = [x for x in scores[a].get("t3", []) if items_by_set["t3"][x["id"]]["meta"].get("source") == "blind_independent"]
        if blind:
            sm["t3_blind"] = _rate(aggregate(blind)["policy_correctness_at_1"])
        summary[a] = sm

    reps = {k: json.loads((ROOT / "data" / f"{k}_report.json").read_text()) for k in ("adapt", "expand", "invent")}
    pipeline = [
        {"stage": "Adapt rephrase", "n": 1800, "kept": reps["adapt"]["kept"], "drops": reps["adapt"]["dropped"]},
        {"stage": "translate (hi, ta, bn, es)", "n": 2880, "kept": reps["expand"]["kept"],
         "drops": {k: v for k, v in reps["expand"]["dropped"].items() if k != "source_rows_joined"}},
        {"stage": "Invent refusals", "n": 300, "kept": reps["invent"]["kept"], "drops": reps["invent"]["dropped"]},
    ]
    st = json.loads((ROOT / "data" / "adaption_state.json").read_text())
    asi = st.get("autoscientist", {})
    rep = json.loads((ROOT / "release" / "eval_qwen3.5-4b.json").read_text(encoding="utf-8"))
    an = rep.get("analyses") or {}
    dec = an.get("v2_decision") or {}
    release = release_arm([a for a, _ in arms], an)
    if "tuned_v2" in outs:
        arms = [(a, "TetraScribe 4B, iteration 1" if a == "tuned" else lab) for a, lab in arms]
    extra = {a: {k: v for k, v in (an.get("per_arm", {}).get(a) or {}).items() if k in ("splits", "sensitivity", "t7", "t4_injection", "t8", "t9_by_language")}
             for a, _ in arms}
    data = {"arms": [{"key": a, "label": lab} for a, lab in arms], "release": release, "summary": summary, "pipeline": pipeline,
            "analyses": extra, "answered_only": an.get("answered_only_vs_frontier_fewshot") or {}, "decision": dec or None, "decision_v3": an.get("v3_decision"), "decision_v3b": an.get("v3b_decision"), "repair": an.get("repair") or {},
            "n_items": len(items), "autoscientist": {k: asi.get(k) for k in ("run_id", "best_win_rate", "model")},
            "items": items}
    out = ROOT / "docs" / "data.json"
    out.parent.mkdir(exist_ok=True)
    out.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"wrote {out} ({out.stat().st_size / 1e6:.2f} MB, {len(items)} items, arms: {[a for a, _ in arms]})")
    print(json.dumps({a: {k: (v or {}).get("v") if isinstance(v, dict) else v for k, v in sm.items()} for a, sm in summary.items()}, indent=1))


if __name__ == "__main__":
    main()
