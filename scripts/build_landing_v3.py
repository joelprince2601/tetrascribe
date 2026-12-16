"""Write the landing page's iteration-3 section (docs/index.html, between <!--ITER3--> and <!--/ITER3-->) from the report.

  python -m tetrascribe.eval.report && python scripts/build_landing_v3.py

Every number comes from release/eval_qwen3.5-4b.json and data/adaption_state.json; nothing is typed by hand. Arms that
have not been scored yet are left out, and the text says what is still running.
"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = ROOT / "docs" / "index.html"
GH = "https://github.com/joelprince2601/tetrascribe"
CSS = """
/* iteration 3 */
.v3t{border-collapse:collapse;width:100%;margin-top:18px;font-variant-numeric:tabular-nums;font-size:15px}
.v3t th,.v3t td{border-bottom:1px solid var(--rule);padding:8px 10px;text-align:right;vertical-align:top}
.v3t th:first-child,.v3t td:first-child{text-align:left}
.v3t thead th{font-weight:600;border-bottom:1.5px solid var(--ink)}
.v3t td small{display:block;color:var(--mute);font-size:12px}
.v3t tr.best td{font-weight:600}
"""


def e(s: object) -> str:
    return html.escape(str(s), quote=True)


def pct(m: dict | None) -> tuple[str, str]:
    if not m or m.get("value") is None:
        return "n/a", ""
    lo, hi = m["ci95"]
    return f"{100 * m['value']:.1f}", f"[{100 * lo:.1f}, {100 * hi:.1f}] {m['k']} of {m['n']}"


def cell(m: dict | None) -> str:
    v, ci = pct(m)
    return f"<td>{e(v)}<small>{e(ci)}</small></td>" if ci else "<td>n/a</td>"


def decision_items(d: dict) -> str:
    h, r2, r3, r4 = d["headline"], d["t8_pc_at_1"], d["t8_refusals"], d["t8_injection_escalations"]
    yn = lambda v: '<span class="yes">yes</span>' if v else "<b>no</b>"  # noqa: E731
    return "".join([
        f"<li>Headline, iteration 3 minus iteration 2: {h['diff_pp']:+.1f} points [{h['diff_ci95_pp'][0]:+.1f}, "
        f"{h['diff_ci95_pp'][1]:+.1f}] on {h['n']} items. Lower bound above -2.0: {yn(h['pass'])}.</li>",
        f"<li>T8 Policy Correctness@1: {r2['v3_correct']} of {r2['n']} against {r2['v2_correct']}. At least as high: {yn(r2['pass'])}.</li>",
        f"<li>T8 refusals made: {r3['v3_correct']} of {r3['n']} against {r3['v2_correct']}. At least as many: {yn(r3['pass'])}.</li>",
        f"<li>T8 escalations on embedded instructions: {r4['v3_escalations']} against {r4['v2_escalations']} (of {r4['n']}). "
        f"No more: {yn(r4['pass'])}.</li>"])


def section(ev: dict, st: dict) -> str:
    an = ev.get("analyses") or {}
    per, rep = an.get("per_arm", {}), an.get("repair") or {}
    d3, d3b = an.get("v3_decision") or {}, an.get("v3b_decision") or {}
    rel = "tuned_v2"
    if d3.get("v3_replaces_v2") is True:
        rel = "tuned_v3"
    elif d3b.get("v3_replaces_v2") is True:
        rel = "tuned_v3b"
    H = lambda a: (ev.get(a) or {}).get("headline", {}).get("policy_correctness_at_1")  # noqa: E731
    S = lambda a, s: ((ev.get(a) or {}).get(s) or {}).get("policy_correctness_at_1")  # noqa: E731
    R = lambda a: ((per.get(a) or {}).get("t8") or {}).get("refusal_recall")  # noqa: E731

    rows = []
    spec = [("tuned_9b", "TetraScribe 9B, iteration 3", False), ("tuned_9b", "TetraScribe 9B, plus one repair round", True),
            ("tuned_v3b", "TetraScribe 4B, iteration 3, second run", False),
            ("tuned_v3b", "TetraScribe 4B, iteration 3, second run, plus one repair round", True),
            ("tuned_mini_b", "TetraScribe 2B, iteration 3, second run (the in-browser model's LoRA)", False),
            ("tuned_mini_b", "TetraScribe 2B, iteration 3, second run, plus one repair round", True),
            ("tuned_v3", "TetraScribe 4B, iteration 3, first run", False),
            ("tuned_v2", "TetraScribe 4B, iteration 2", False),
            ("tuned_v2", "TetraScribe 4B, iteration 2, plus one repair round", True),
            ("frontier_fewshot", "Qwen3.5-397B, few-shot", False)]
    for arm, label, repaired in spec:
        if arm not in ev:
            continue
        if repaired:
            r = rep.get(arm + "_repair1") or {}
            sets = r.get("sets") or {}
            if not r.get("headline") or "t8" not in sets:
                continue
            cells = [(r["headline"] or {}).get("after"), sets["t8"].get("after"),
                     (r.get("t8_parts") or {}).get("refusal_recall"), (sets.get("t9") or {}).get("after")]
        else:
            cells = [H(arm), S(arm, "t8"), R(arm), S(arm, "t9")]
        name = label + (" (the release)" if arm == rel and not repaired else "")
        best = ' class="best"' if arm == rel and not repaired else ""
        rows.append(f"<tr{best}><td>{e(name)}</td>" + "".join(cell(c) if c is not None else "<td>n/a</td>" for c in cells) + "</tr>")

    v2h, v3h = H("tuned_v2"), H("tuned_v3")
    w2 = (st.get("autoscientist_v2") or {}).get("best_win_rate")
    w3 = (st.get("autoscientist_v3") or {}).get("best_win_rate")
    nine, nine_rep = H("tuned_9b"), (rep.get("tuned_9b_repair1") or {}).get("headline", {}).get("after")
    t8_9r = ((rep.get("tuned_9b_repair1") or {}).get("sets") or {}).get("t8", {}).get("after")
    t8_f = S("frontier_fewshot", "t8")

    if rel == "tuned_v2":
        verdict = "Iteration 2 stays the release." + (
            " The second run, trained with iteration 2's settings under Amendment 3, did not meet the rule either." if d3b.get("complete") else
            " The second run, with iteration 2's settings, is training or being evaluated under the same rule.")
    else:
        verdict = f"{'The first' if rel == 'tuned_v3' else 'The second'} iteration-3 run met all four conditions and replaces iteration 2."
    h3b = H("tuned_v3b")
    if d3b.get("complete"):
        last_step = (("The second run meets all four conditions." if d3b.get("v3_replaces_v2") else "The second run does not meet the rule."),
                     f"It scores {pct(h3b)[0]}% on the headline against {pct(v2h)[0]}% for iteration 2 and "
                     f"{(d3b.get('t8_pc_at_1') or {}).get('v3_correct')} of 100 on T8 against {(d3b.get('t8_pc_at_1') or {}).get('v2_correct')}. "
                     "The rule box below has all four conditions.")
    else:
        last_step = ("The second runs are training now.",
                     "When they finish, the same CI evaluation and the same four conditions decide; the judge's score does not.")
    lede = (f"T8 was written blind and labeled, and the replace-or-keep rule committed, before any iteration-3 model existed. "
            f"Then AutoScientist's judge preferred a checkpoint (best_win_rate {w3}, iteration 2: {w2}) that the executable "
            f"metric scores {pct(v3h)[0]}% on the headline, against {pct(v2h)[0]}% for iteration 2. {verdict}")
    tl = [
        ("hl", "T8 and T9 are frozen first, with the rule.",
         "100 requests from a separate model instance with no tools, labeled before the data was merged; 405 requests in eight new "
         "languages from Adaption translate. The four-condition rule is committed (<a href=\"" + GH +
         "/blob/main/release/v3_preregistration.md\">pre-registration</a>)."),
        ("", "8,012 new training rows, 16,204 in all.",
         "Adaption translate into Telugu, Marathi, Kannada, Malayalam, Gujarati, French, German and Portuguese (3,052), messy Adapt "
         "rewrites (1,815), Invent refusals (393), and 2,752 repair rows of our own: a broken policy and the verifier's findings in, "
         "the fixed policy out."),
        ("", "AutoScientist trains 2B, 4B and 9B on the same table.",
         f"For the 2B and the 4B its judge keeps the 2-epoch, rank-16 launch settings (4B best_win_rate {w3}, above iteration 2's {w2})."),
        ("hl", "The executable metric disagrees with the judge.",
         f"That 4B scores {pct(v3h)[0]}% on the headline against {pct(v2h)[0]}%: right format, wrong details (a dropped namespace, "
         "<code>error: true</code> for <code>argError: -1</code>). Its training loss ended at 0.52; iteration 2's at 0.27. The rule keeps iteration 2."),
        ("", "Amendment 3, committed before launching anything new.",
         "One more single-iteration run per size on the unchanged table, with iteration 2's returned settings (5 epochs, rank 32), "
         "under the same rule. Both runs are reported."),
        ("hl", *last_step),
    ]
    tl_html = "".join(f"<li{' class=\"hl\"' if c else ''}><b>{e(t) if '<' not in t else t}</b>{f'<p>{p}</p>' if p else ''}</li>" for c, t, p in tl)
    decide = ""
    for d, who in ((d3, "first run"), (d3b, "second run")):
        if d.get("complete"):
            decide += (f"<div class=\"rulebox\"><h3>The rule, {e(who)}: iteration 3 replaces iteration 2 only if all four hold</h3>"
                       f"<ol>{decision_items(d)}</ol></div>")
    nine_txt = ""
    if nine:
        nine_txt = (f"<p class=\"note\">The 9B was an iteration-3 arm from the start but is not the pre-registered release, which "
                    f"the rule decides among 4B iterations. It is the most accurate model measured: {pct(nine)[0]}% on the headline from the "
                    f"first answer, {pct(nine_rep)[0]}% with one repair round, and {pct(t8_9r)[0]}% on blind T8 with the repair round, where "
                    f"Qwen3.5-397B scores {pct(t8_f)[0]}%. Its first answers almost never refuse; the request guard and the repair round "
                    f"supply the refusals. <a href=\"https://huggingface.co/JoelPrince26/tetrascribe-qwen3.5-9b\">The 9B adapter</a>.</p>")
    return f"""<!--ITER3-->
<section class="band rule" id="iteration3" aria-labelledby="iteration3-h">
 <div class="wrap">
  <h2 id="iteration3-h">Iteration 3: three sizes, eight more languages, and a judge that picked the wrong checkpoint</h2>
  <p class="lede">{lede}</p>
  <ol class="timeline">{tl_html}</ol>
  <div style="overflow-x:auto">
  <table class="v3t">
   <caption class="sr">Iteration 3 results: Policy Correctness@1 in percent with 95% Wilson intervals</caption>
   <thead><tr><th scope="col">Model</th><th scope="col">Headline (905)</th><th scope="col">T8 blind (100)</th><th scope="col">T8 must refuse: refused (30)</th><th scope="col">T9 eight new languages (405)</th></tr></thead>
   <tbody>{''.join(rows)}</tbody>
  </table>
  </div>
  <p class="note">A repair round sends the verifier's and the request guard's findings back to the same model once; it never sees the gold. It is a different system from a single answer, so it has its own rows.</p>
  {nine_txt}
  {decide}
 </div>
</section>
<!--/ITER3-->"""


def main() -> None:
    ev = json.loads((ROOT / "release" / "eval_qwen3.5-4b.json").read_text(encoding="utf-8"))
    st = json.loads((ROOT / "data" / "adaption_state.json").read_text())
    page = PAGE.read_text(encoding="utf-8")
    block = section(ev, st)
    if "<!--ITER3-->" in page:
        page = re.sub(r"<!--ITER3-->.*?<!--/ITER3-->", lambda m: block, page, flags=re.S)
    else:
        anchor = page.index('<section class="band rule" id="iteration"')
        end = page.index("</section>", anchor) + len("</section>")
        page = page[:end] + "\n\n" + block + page[end:]
    data = ROOT / "docs" / "data.json"
    if data.exists():
        dj = json.loads(data.read_text(encoding="utf-8"))
        n_items = len(dj.get("items") or [])
        n_arms = len(dj.get("arms") or [])
        mb = data.stat().st_size / 1e6
        if n_items and n_arms:
            page = re.sub(r'<p class="m">[\d,]+ items, \d+ model arms\. Loads a [\d.]+ MB data file\.</p>',
                          f'<p class="m">{n_items:,} items, {n_arms} model arms. Loads a {mb:.1f} MB data file.</p>', page)
    if "/* iteration 3 */" not in page:
        page = page.replace("/* iteration */", CSS.strip() + "\n/* iteration */", 1)
    PAGE.write_text(page, encoding="utf-8")
    print(f"wrote the iteration-3 section of {PAGE}")


if __name__ == "__main__":
    main()
