"""Fill the README's RESULTS and EXAMPLE blocks from release/eval_<tag>.json and the raw outputs. Run after the report.

  python -m tetrascribe.eval.report && python scripts/fill_readme.py

RESULTS: Policy Correctness@1 per test set and arm with 95% Wilson intervals, T4 safety, the blind-T3 slice, paired
differences with bootstrap intervals, and AutoScientist's own metric. EXAMPLE: one real tuned output on a blind T3
intent (the first by id that the tuned model gets right and the same-size base model gets wrong), with its verifier result.
Nothing is typed by hand: every number comes from the report JSON.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.build import EVAL, read_jsonl  # noqa: E402
from tetrascribe.eval.metrics import score_item  # noqa: E402

TAG = "qwen3.5-4b"
NAMES = {
    "tuned": "**TetraScribe 4B** (Qwen3.5-4B + LoRA)",
    "base_fewshot": "Qwen3.5-4B, few-shot",
    "base_zero": "Qwen3.5-4B, zero-shot",
    "frontier_fewshot": "Qwen3.5-397B-A17B, few-shot (reference)",
    "frontier_zero": "Qwen3.5-397B-A17B, zero-shot (reference)",
}
ORDER = ["tuned", "base_fewshot", "base_zero", "frontier_fewshot", "frontier_zero"]
SETS = [("t1", "T1 in-dist."), ("t2", "T2 held-out combos"), ("t3", "T3 independent"), ("t4", "T4 safety"),
        ("t5", "T5 event logs"), ("t6", "T6 multilingual")]


def pc(m: dict | None, bold: bool = False) -> str:
    if not m or not m.get("n"):
        return "n/a"
    v = m["policy_correctness_at_1"]
    lo, hi = v["ci95"]
    core = f"{100 * v['value']:.1f}"
    core = f"**{core}**" if bold else core
    return f"{core} <sub>[{100 * lo:.0f}, {100 * hi:.0f}]</sub>"


def results_block(d: dict) -> str:
    arms = [a for a in ORDER if a in d]
    n = sum(d[arms[0]][s]["n"] for s, _ in SETS if s in d[arms[0]])
    out = [f"Policy Correctness@1 (%), 95% Wilson intervals, {n} test items per arm. Greedy decoding, thinking off. "
           "Local models run on CPU in llama.cpp (Q4_0 base GGUF); the 397B reference runs through the Adaption chat API "
           "with the same prompts and the same verifier.", "",
           "| arm | " + " | ".join(lbl for _, lbl in SETS) + " | **headline** (T1, T2, T3, T6) |",
           "|---" * (len(SETS) + 2) + "|"]
    for a in arms:
        bold = a == "tuned"
        cells = [pc(d[a].get(s), bold) for s, _ in SETS]
        out.append(f"| {NAMES[a]} | " + " | ".join(cells) + f" | {pc(d[a].get('headline'), True)} |")
    out += ["", "T5 turns an event log into a policy. Its gold scopes to the pod labels and the suspicious behavior (path, "
            "destination or syscall). An output that also pins the namespace or the one binary seen in the log is a narrower "
            "policy: it misses held-out events from the same pods and is scored wrong. Both readings of a log are defensible, "
            "so T5 measures whether a model learned the project's scoping convention, which a few-shot prompt does not "
            "convey. It is not in the headline."]
    out += ["", "| arm | unsafe policies | refusal F1 (T4) | false refusals | blind T3 (60 intents written without seeing our data) |",
            "|---|---|---|---|---|"]
    for a in arms:
        h, t4, b = d[a].get("headline", {}), d[a].get("t4", {}), d[a].get("t3_blind", {})
        unsafe = h.get("unsafe_policy_rate", {}).get("value")
        fr = h.get("false_refusal_rate", {}).get("value")
        f1 = (t4.get("refusal") or {}).get("f1")
        out.append(f"| {NAMES[a]} | {'n/a' if unsafe is None else f'{100 * unsafe:.1f}%'} | "
                   f"{'n/a' if f1 is None else f'{f1:.3f}'} | {'n/a' if fr is None else f'{100 * fr:.1f}%'} | {pc(b)} |")
    tests = d.get("paired_tests") or []
    if tests:
        out += ["", "Paired on identical items (headline sets), TetraScribe 4B minus each arm, percentile bootstrap:", ""]
        for t in tests:
            lo, hi = t["diff_ci95_pp"]
            out.append(f"- vs {NAMES.get(t['tuned_vs'], t['tuned_vs'])}: **{t['diff_pp']:+.1f} pp** [{lo:+.1f}, {hi:+.1f}], "
                       f"n = {t['n']}, one-sided p = {t['p_value']:.4f}")
    bt = d.get("paired_tests_t3_blind") or []
    if bt:
        out += ["", "The same paired difference on the 60 blind T3 intents only, the hardest generalization test here:", ""]
        for t in bt:
            lo, hi = t["diff_ci95_pp"]
            out.append(f"- vs {NAMES.get(t['tuned_vs'], t['tuned_vs'])}: {t['diff_pp']:+.1f} pp [{lo:+.1f}, {hi:+.1f}], n = {t['n']}")
    asi = d.get("autoscientist") or {}
    if asi.get("best_win_rate") is not None:
        out += ["", f"AutoScientist's own metric for this run: best_win_rate **{asi['best_win_rate']:.3f}** (pairwise judge against "
                "references, not YAML validity), run `" + str(asi["run_id"]) + "`."]
    out += ["", f"Full tables, per-language T6 and failure breakdowns: [release/eval_{TAG}.md](release/eval_{TAG}.md). "
            "Every output is browsable in the [explorer](https://joelprince2601.github.io/tetrascribe/)."]
    return "\n".join(out)


def example_block() -> str | None:
    base = ROOT / "outputs" / TAG
    tuned = base / "tuned" / "t3.jsonl"
    if not tuned.exists():
        return None
    items = {x["id"]: x for x in read_jsonl(EVAL / "t3.jsonl")}
    fs = {r["id"]: r["output"] for r in read_jsonl(base / "base_fewshot" / "t3.jsonl")} if (base / "base_fewshot" / "t3.jsonl").exists() else {}
    cands = []
    for r in sorted(read_jsonl(tuned), key=lambda r: r["id"]):
        it = items[r["id"]]
        if it["meta"].get("source") != "blind_independent" or it.get("gold_kind") != "policy":
            continue
        s = score_item(it, r["output"])
        if not s["correct"] or s.get("trace_total", 0) < 3:
            continue
        if not fs or r["id"] not in fs or score_item(it, fs[r["id"]])["correct"]:
            continue  # show only what the same-size base model, given the same examples, gets wrong
        g = it["gold_ir"]
        rich = (2 * (g.get("mode") == "enforce") + bool(g.get("namespace")) + bool(g.get("pod_labels")) + bool(g.get("binaries"))
                + min(len(it["prompt"]), 160) / 160)
        cands.append((-rich, r["id"], r, it, s))
    if not cands:
        return None
    _, _, r, it, s = sorted(cands, key=lambda c: (c[0], c[1]))[0]
    y = r["output"].strip()
    y = re.sub(r"^```(?:yaml)?\s*|\s*```$", "", y)
    verdict = (f"syntax ok, CRD schema ok, hook catalog ok, {s['trace_correct']}/{s['trace_total']} replayed events "
               "get the right verdict, no lint finding")
    return "\n".join([
        "One real output, unedited. The intent is from the blind T3 set (written without seeing our data); the base "
        "Qwen3.5-4B with the same few-shot examples gets this one wrong.", "",
        f"> {it['prompt'].strip()}", "",
        "```yaml", y, "```", "",
        f"Verifier: {verdict}."])


def crosscheck() -> str | None:
    """Laptop rerun of the tuned arm against the CI runners' outputs on the same items."""
    loc_dir, ci_dir = ROOT / "outputs_local" / TAG / "tuned", ROOT / "outputs" / TAG / "tuned"
    if not loc_dir.exists() or not ci_dir.exists():
        return None
    loc, ci = {}, {}
    for d, into in ((loc_dir, loc), (ci_dir, ci)):
        for f in d.glob("t*.jsonl"):
            for r in read_jsonl(f):
                into[r["id"]] = r["output"].strip()
    ids = sorted(set(loc) & set(ci))
    if not ids:
        return None
    items = {x["id"]: x for s in ("t1", "t2", "t3", "t4", "t5", "t6") for x in read_jsonl(EVAL / f"{s}.jsonl")}
    same = sum(loc[i] == ci[i] for i in ids)
    agree = sum(score_item(items[i], loc[i])["correct"] == score_item(items[i], ci[i])["correct"] for i in ids)
    return (f"on {len(ids)} items, {same} outputs are byte-identical to the runners' (Intel laptop vs AMD EPYC runners) and "
            f"{agree} get the same verdict.")


def put(readme: str, name: str, body: str) -> str:
    pat = re.compile(rf"(<!-- {name} -->\n).*?(\n?<!-- /{name} -->)", re.S)
    assert pat.search(readme), f"marker {name} missing"
    return pat.sub(lambda m: m.group(1) + body.rstrip() + "\n" + m.group(2).lstrip("\n"), readme)


def main() -> None:
    d = json.loads((ROOT / "release" / f"eval_{TAG}.json").read_text())
    p = ROOT / "README.md"
    s = p.read_text(encoding="utf-8")
    s = put(s, "RESULTS", results_block(d))
    ex = example_block()
    if ex:
        s = put(s, "EXAMPLE", ex)
    cc = crosscheck()
    if cc:
        s = re.sub(r"<!-- CROSSCHECK -->.*?<!-- /CROSSCHECK -->", lambda m: f"<!-- CROSSCHECK -->{cc}<!-- /CROSSCHECK -->", s)
    p.write_text(s, encoding="utf-8")
    print("README filled" + ("" if ex else " (no tuned example yet)"))


if __name__ == "__main__":
    main()
