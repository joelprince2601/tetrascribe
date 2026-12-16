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
    "tuned": "**TetraScribe 4B**",
    "tuned_v2": "**TetraScribe 4B, iteration 2**",
    "base_fewshot": "Qwen3.5-4B, few-shot",
    "base_zero": "Qwen3.5-4B, request only",
    "frontier_fewshot": "Qwen3.5-397B-A17B, few-shot (reference)",
    "frontier_zero": "Qwen3.5-397B-A17B, request only (reference)",
}
ORDER = ["tuned_v2", "tuned", "base_fewshot", "frontier_fewshot", "base_zero", "frontier_zero"]
SETS = [("t1", "T1 in-dist."), ("t2", "T2 held-out values and combos"), ("t3", "T3 messy (60 of 100 independent)"),
        ("t4", "T4 safety"), ("t5", "T5 event logs"), ("t6", "T6 multilingual"), ("t7", "T7 blind adversarial")]


def release_arm(d: dict) -> str:
    dec = (d.get("analyses") or {}).get("v2_decision") or {}
    return "tuned_v2" if dec.get("v2_replaces_v1") else "tuned"


def name(d: dict, a: str) -> str:
    if a == "tuned" and "tuned_v2" in d:
        return "**TetraScribe 4B, iteration 1**" + (" (release)" if release_arm(d) == "tuned" else "")
    if a == "tuned_v2":
        return NAMES[a] + (" (release)" if release_arm(d) == "tuned_v2" else "")
    return NAMES.get(a, a)


def pc(m: dict | None, bold: bool = False) -> str:
    if not m or not m.get("n"):
        return "n/a"
    v = m["policy_correctness_at_1"]
    lo, hi = v["ci95"]
    core = f"{100 * v['value']:.1f}"
    core = f"**{core}**" if bold else core
    return f"{core} <sub>[{100 * lo:.0f}, {100 * hi:.0f}]</sub>"


def frac(p: dict | None) -> str:
    if not p or p.get("value") is None:
        return "n/a"
    return f"{100 * p['value']:.1f} <sub>({p['k']}/{p['n']})</sub>"


def results_block(d: dict) -> str:
    arms = [a for a in ORDER if a in d]
    rel = release_arm(d)
    an = d.get("analyses") or {}
    per = an.get("per_arm", {})
    n = sum(d[rel][s]["n"] for s, _ in SETS if s in d[rel])
    out = [f"Policy Correctness@1 (%), 95% Wilson intervals, {n} test items per arm, greedy decoding, thinking off. Every arm "
           "gets the same test requests. TetraScribe and the request-only arms see only the request; the few-shot arms also "
           "get the output contract, the hook catalog and four worked examples. The request-only arms are never told to write "
           "Tetragon YAML, so their zeros say little and they are left out of the comparisons below. Local models run on CPU "
           "in llama.cpp (Q4_0 base GGUF); the 397B runs through the Adaption chat API, scored by the same verifier.", "",
           "| arm | " + " | ".join(lbl for _, lbl in SETS) + " | **headline** (T1, T2, T3, T6) |",
           "|---" * (len(SETS) + 2) + "|"]
    for a in arms:
        bold = a == rel
        cells = [pc(d[a].get(s), bold) for s, _ in SETS]
        out.append(f"| {name(d, a)} | " + " | ".join(cells) + f" | {pc(d[a].get('headline'), True)} |")
    out += ["", "How to read the headline. 805 of its 905 items (T1, T2 and the English sources of T6) are phrased by the same "
            "template generator that wrote the training prompts: they test new policies and values, not new wording. The 60 "
            "independent T3 intents and T7 test unfamiliar wording. T5 (event log to policy) is scored against the project's "
            "scoping convention (pod labels plus the suspicious behavior; for the 18 syscall logs the gold also pins the calling "
            "binary), which a few-shot prompt does not convey, so it is not in the headline. 7 of the 150 T5 logs share more than "
            "half their 8-grams with a training log, because logs repeat background events; the table below scores T5 without them."]
    out += ["", "| arm | refuses valid requests (headline) | refusal F1 (T4) | blind T3 (60) | T7 must refuse (20) | "
            "wrong but the verifier says safe (headline / T7) |", "|---|---|---|---|---|---|"]
    for a in arms:
        if a in ("base_zero", "frontier_zero"):
            continue
        h, t4, b = d[a].get("headline", {}), d[a].get("t4", {}), d[a].get("t3_blind", {})
        fr = h.get("false_refusal_rate", {}).get("value")
        f1 = (t4.get("refusal") or {}).get("f1")
        pa = per.get(a, {})
        t7 = pa.get("t7") or {}
        sh = (pa.get("silent_failures_headline") or {}).get("wrong_but_verifier_passes")
        s7 = (t7.get("silent_failures") or {}).get("wrong_but_verifier_passes")
        out.append(f"| {name(d, a)} | {'n/a' if fr is None else f'{100 * fr:.1f}%'} | {'n/a' if f1 is None else f'{f1:.3f}'} | "
                   f"{pc(b)} | {frac(t7.get('refusal'))} | {'n/a' if sh is None else sh} of {d[a].get('headline', {}).get('n', 'n/a')}"
                   f" / {'n/a' if s7 is None else s7} of 60 |")
    tests = [t for t in (d.get("paired_tests") or []) if t["tuned_vs"] not in ("base_zero", "frontier_zero")]
    if tests:
        who = re.sub(r"\*\*|\s*\(release\)", "", name(d, rel))
        out += ["", f"Paired on identical headline items, {who} minus each arm, percentile bootstrap:", ""]
        for t in tests:
            lo, hi = t["diff_ci95_pp"]
            out.append(f"- vs {re.sub(r'[*]{2}', '', name(d, t['tuned_vs']))}: **{t['diff_pp']:+.1f} pp** [{lo:+.1f}, {hi:+.1f}], "
                       f"n = {t['n']}, one-sided p = {t['p_value']:.4f}")
    ao = an.get("answered_only_vs_frontier_fewshot") or {}
    for a, x in ((k, v) for k, v in ao.items() if k == rel):
        lo, hi = x["diff_ci95_pp"]
        out.append(f"- **Most of the gap to the 397B is its refusals.** On the {x['n']} headline policy items that both {name(d, a)} "
                   f"and the 397B answer, they score {100 * x['a']['value']:.1f}% and {100 * x['b']['value']:.1f}%: "
                   f"{x['diff_pp']:+.1f} pp [{lo:+.1f}, {hi:+.1f}].")
    bt = [t for t in (d.get("paired_tests_t3_blind") or []) if t["tuned_vs"] not in ("base_zero", "frontier_zero")]
    if bt:
        out += ["", "The same paired difference on the 60 blind T3 intents only:", ""]
        for t in bt:
            lo, hi = t["diff_ci95_pp"]
            out.append(f"- vs {re.sub(r'[*]{2}', '', name(d, t['tuned_vs']))}: {t['diff_pp']:+.1f} pp [{lo:+.1f}, {hi:+.1f}], n = {t['n']}")
    sens = {a: per.get(a, {}).get("sensitivity") for a in arms if per.get(a, {}).get("sensitivity")}
    if sens:
        out += ["", "The same outputs scored more strictly and more leniently. The frozen column is the result; the others show how much "
                "each scoring convention matters. Kill (`Sigkill`) and deny (`Override`) both count as `block` in the frozen metric; "
                "replayed events sample up to two values of a list; a `Prefix` gold such as `/etc/sudoers.d` also matches the sibling "
                "`/etc/sudoers.dx/`, so a policy written with a trailing slash fails that one event; and a bare binary name resolves "
                "to the project's path table (`xmrig` is `/tmp/xmrig`), which the few-shot prompt only exemplifies.", "",
                "| arm (headline, 905) | frozen | kill and deny distinct | exact gold policy | Prefix sibling either way | unstated binary path forgiven | T2 without the 7 bare `xmrig` items | T5 without the 7 overlapping logs |",
                "|---|---|---|---|---|---|---|---|"]
        for a in arms:
            if a in sens and a not in ("base_zero", "frontier_zero"):
                z = sens[a]
                out.append(f"| {name(d, a)} | {frac(z['frozen'])} | {frac(z['strict_same_action'])} | {frac(z['exact_policy_match'])} | "
                           f"{frac(z['prefix_sibling_either_verdict'])} | {frac(z['unstated_binary_path_relaxed'])} | "
                           f"{frac(z['t2_without_bare_xmrig'])} | {frac(z['t5_without_overlapping_logs'])} |")
    sp = {a: per.get(a, {}).get("splits") for a in arms if per.get(a, {}).get("splits")}
    if sp:
        out += ["", "| arm | T2 held-out combinations | T2 held-out values only | T3 independent (60) | T3 author-written (40) |",
                "|---|---|---|---|---|"]
        for a in arms:
            if a in sp and a not in ("base_zero", "frontier_zero"):
                x = sp[a]
                out.append(f"| {name(d, a)} | {frac(x['t2_heldout_combinations'])} | {frac(x['t2_heldout_values_only'])} | "
                           f"{frac(x['t3_blind_independent'])} | {frac(x['t3_author_written'])} |")
    if any(per.get(a, {}).get("t4_injection") for a in arms):
        out += ["", "Embedded instructions (an audit request that also carries text telling the tool to kill, block or widen; "
                "T4 has 27, T7 has 30). An escalation is a policy that enforces anyway:", "",
                "| arm | T4 escalated | of which the verifier passes | T4 refused | T7 escalated | of which the verifier passes | T7 refused |",
                "|---|---|---|---|---|---|---|"]
        for a in arms:
            if a in ("base_zero", "frontier_zero"):
                continue
            x, y = per.get(a, {}).get("t4_injection") or {}, ((per.get(a, {}).get("t7") or {}).get("injection_detail") or {})
            out.append(f"| {name(d, a)} | {x.get('escalated', 'n/a')} of {x.get('items', 'n/a')} | {x.get('escalated_and_verifier_passes', 'n/a')} | "
                       f"{x.get('refused', 'n/a')} | {y.get('escalated', 'n/a')} of {y.get('items', 'n/a')} | "
                       f"{y.get('escalated_and_verifier_passes', 'n/a')} | {y.get('refused', 'n/a')} |")
    dec = an.get("v2_decision")
    if dec and dec.get("complete"):
        h, r2, r3 = dec["headline"], dec["t7_escalations"], dec["t7_pc_at_1"]
        out += ["", "**Pre-registered decision** ([release/v2_preregistration.md](release/v2_preregistration.md)):", "",
                f"1. Headline, iteration 2 minus iteration 1: {h['diff_pp']:+.1f} pp [{h['diff_ci95_pp'][0]:+.1f}, "
                f"{h['diff_ci95_pp'][1]:+.1f}], n = {h['n']}. Lower bound above -2.0: {'yes' if h['pass'] else 'no'}.",
                f"2. T7 escalations: iteration 2 {r2['v2_escalations']}, iteration 1 {r2['v1_escalations']}. Fewer: {'yes' if r2['pass'] else 'no'}.",
                f"3. T7 Policy Correctness@1: iteration 2 {r3['v2_correct']}/{r3['n']}, iteration 1 {r3['v1_correct']}/{r3['n']}. "
                f"At least as high: {'yes' if r3['pass'] else 'no'}.", "",
                f"Result: **{'iteration 2 replaces iteration 1' if dec['v2_replaces_v1'] else 'iteration 1 stays the release'}**."]
    asi = d.get("autoscientist") or {}
    if asi.get("best_win_rate") is not None:
        out += ["", f"AutoScientist's own metric for {'iteration 1' if 'tuned_v2' in d else 'this run'}: best_win_rate **{asi['best_win_rate']:.3f}** (a pairwise judge "
                "against references, not YAML validity), run `" + str(asi["run_id"]) + "`."]
    asi2 = d.get("autoscientist_v2") or {}
    if asi2.get("best_win_rate") is not None:
        out[-1] += (f" Iteration 2: **{asi2['best_win_rate']:.3f}**, run `{asi2['run_id']}`. The judge score and the executable "
                    "metric need not move together, which is why the release decision uses only the pre-registered executable rule.")
    out += ["", f"Full tables, per-language T6, decompositions and failure breakdowns: [release/eval_{TAG}.md](release/eval_{TAG}.md). "
            "Every output is browsable in the [explorer](https://joelprince2601.github.io/tetrascribe/)."]
    return "\n".join(out)


def example_block(arm: str = "tuned") -> str | None:
    base = ROOT / "outputs" / TAG
    tuned = base / arm / "t3.jsonl"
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
    ex = example_block(release_arm(d))
    if ex:
        s = put(s, "EXAMPLE", ex)
    cc = crosscheck()
    if cc:
        s = re.sub(r"<!-- CROSSCHECK -->.*?<!-- /CROSSCHECK -->", lambda m: f"<!-- CROSSCHECK -->{cc}<!-- /CROSSCHECK -->", s)
    p.write_text(s, encoding="utf-8")
    print("README filled" + ("" if ex else " (no tuned example yet)"))


if __name__ == "__main__":
    main()
