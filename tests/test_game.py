"""'Would you apply this?': every round is an unedited model output, its answer is metrics.score_item's verdict, the
stored explanation is current, and the page's game picker gives fixed, balanced games for a game number."""
from __future__ import annotations

import collections
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_game as bg  # noqa: E402

from tetrascribe.build import EVAL, read_jsonl  # noqa: E402
from tetrascribe.eval.metrics import score_item  # noqa: E402
from tetrascribe.verify import verify_text  # noqa: E402

DATA = json.loads(bg.OUT.read_text(encoding="utf-8"))
ROUNDS = DATA["rounds"]
PAGE = (ROOT / "docs" / "game.html").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def items():
    return {x["id"]: x for s in bg.SETS for x in read_jsonl(EVAL / f"{s}.jsonl")}


@pytest.fixture(scope="module")
def english():
    return bg.load()[2]


@pytest.fixture(scope="module")
def outputs():
    return {(r["id"], arm): (r["output"], n) for s in bg.SETS for arm in bg.ARMS
            for n, r in enumerate(read_jsonl(bg.OUTPUTS / arm / f"{s}.jsonl"), start=1)}


def test_forty_rounds_balanced_and_spread():
    assert len(ROUNDS) == 40
    assert sum(r["apply"] for r in ROUNDS) == 20
    assert len({r["id"] for r in ROUNDS}) == 40, "one round per request"
    assert {r["set"] for r in ROUNDS} <= {"T1", "T2", "T3", "T4", "T6"}
    assert not any(r["id"].startswith(("t5", "t7")) or "t7" in r["file"] for r in ROUNDS)
    kinds = collections.Counter(r["kind"] for r in ROUNDS if not r["apply"])
    assert kinds == collections.Counter(bg.WRONG_QUOTA)
    assert all((r["kind"] == "correct") == r["apply"] for r in ROUNDS)
    assert {r["difficulty"] for r in ROUNDS} == {"easy", "medium", "hard"}
    assert len({r["arm"] for r in ROUNDS}) == 3
    assert set(DATA["kinds"]) == set(bg.KINDS)


@pytest.mark.parametrize("rnd", ROUNDS, ids=[r["key"] for r in ROUNDS])
def test_round_is_unedited_and_scored_by_the_scorer(rnd, items, outputs):
    item = items[rnd["id"]]
    text, line = outputs[(rnd["id"], rnd["arm"])]
    assert rnd["yaml"] == text and rnd["line"] == line
    assert rnd["file"] == f"outputs/qwen3.5-4b/{rnd['arm']}/{item['set'].lower()}.jsonl"
    assert rnd["request"] == item["prompt"]
    s = score_item(item, text)
    assert rnd["apply"] == s["correct"] and rnd["failure_type"] == s["failure_type"]
    right = {a: score_item(item, outputs[(rnd["id"], a)][0])["correct"] for a in bg.ARMS}
    assert rnd["models"] == right and right[rnd["arm"]] == rnd["apply"]


@pytest.mark.parametrize("rnd", ROUNDS, ids=[r["key"] for r in ROUNDS])
def test_stored_round_matches_a_fresh_description(rnd, items, english):
    """Reason, read-back, layers and mismatching events are what the build would write today."""
    fresh = bg.describe(items[rnd["id"]], rnd["arm"], rnd["yaml"], rnd["line"], rnd["models"], english.get(rnd["id"]), full=True)
    assert json.loads(json.dumps(fresh, ensure_ascii=False)) == rnd, "run python scripts/build_game.py"


def test_behavior_rounds_with_only_a_convention_difference_are_left_out(items, outputs):
    """A trailing slash (t1-0070), an extra narrowing condition (t3-0061) or a program's directory (t1-0218) is not a
    fair reason to call a policy wrong in a yes or no game; a dropped condition (t1-0233) is."""
    def deb(item_id, arm):
        return bg.debatable(verify_text(outputs[(item_id, arm)][0]).ir, items[item_id]["gold_ir"])
    assert deb("t1-0070", "frontier_fewshot") and deb("t3-0061", "frontier_fewshot") and deb("t1-0218", "frontier_fewshot")
    assert not deb("t1-0233", "frontier_fewshot") and not deb("t1-0233", "tuned") and not deb("t3-0061", "tuned")
    picked = {r["key"] for r in ROUNDS}
    assert not picked & {"t1-0070:frontier_fewshot", "t3-0061:frontier_fewshot", "t1-0218:frontier_fewshot"}


def test_catalog_rounds_rest_on_something_tetragon_cannot_do(items, outputs):
    """A return probe on sys_mount (t1-0122 by the 4B base model) is only the catalog's convention: Tetragon loads it,
    and without those four lines the scorer calls the policy correct. Such outputs make no round; every catalog round
    left has a finding of another kind, and its reason quotes that finding."""
    text = outputs[("t1-0122", "base_fewshot")][0]
    errs = verify_text(text).errors["catalog"]
    assert errs and all(bg.convention_only(e) for e in errs)
    assert bg.describe(items["t1-0122"], "base_fewshot", text, 1, {}) is None
    cut = text.replace('\n    return: true\n    returnArg:\n      index: 0\n      type: "int"', "")
    assert cut != text and score_item(items["t1-0122"], cut)["correct"]
    catalog = [r for r in ROUNDS if r["kind"] == "catalog"]
    assert catalog
    for r in catalog:
        real = [e for e in verify_text(r["yaml"]).errors["catalog"] if not bg.convention_only(e)]
        assert real and real[0] in r["reason"], r["key"]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_page_flow_resumes_and_names_kinds(tmp_path):
    """Runs the page's own script in node against a small stand-in for the DOM. A reload after the last answer, before
    "See your results", must come back to that reveal and its button (it used to show round 10 with dead buttons). Kind
    titles inside sentences keep "Tetragon" capitalized."""
    src = PAGE[PAGE.index('<script type="module">') + len('<script type="module">'):PAGE.rindex("</script>")]
    (tmp_path / "page.js").write_text(src, encoding="utf-8")
    harness = tmp_path / "flow.mjs"
    harness.write_text(r"""
import { readFileSync } from "node:fs";
const D0 = JSON.parse(readFileSync(process.argv[2], "utf8"));
const SRC = readFileSync(process.argv[3], "utf8");
let els = new Map(), store = new Map(), loads = 0;
class El {
  constructor() { Object.assign(this, {hidden: false, textContent: "", disabled: false, lang: "", href: "", tagName: "DIV", h: {}, html: ""}); }
  set innerHTML(v) { this.html = v; for (const m of v.matchAll(/id="([^"]+)"/g)) els.delete(m[1]); }
  get innerHTML() { return this.html; }
  addEventListener(t, f) { (this.h[t] ??= []).push(f); }
  click() { for (const f of this.h.click || []) f({preventDefault() {}}); }
  focus() {}
}
const $ = id => { if (!els.has(id)) els.set(id, new El()); return els.get(id); };
globalThis.document = {getElementById: $, addEventListener() {}};
globalThis.localStorage = {getItem: k => store.has(k) ? store.get(k) : null, setItem: (k, v) => store.set(k, String(v)), removeItem: k => store.delete(k)};
globalThis.history = {replaceState() {}};
globalThis.fetch = async () => ({json: async () => D0});
async function open(seed) {
  els = new Map();
  globalThis.location = {origin: "http://t", pathname: "/game.html", search: "?seed=" + seed};
  await import("data:text/javascript;base64," + Buffer.from(SRC + "\n// load " + (++loads)).toString("base64"));
}
const out = {};
await open(777);
$("start").click();
for (let i = 0; i < 9; i++) { $("apply").click(); $("nextround").click(); }
$("apply").click();
await open(777);
$("start").click();
out.resumed = {heading: $("round-h").textContent, revealHidden: $("reveal").hidden, reveal: $("reveal").innerHTML, applyDisabled: $("apply").disabled};
$("nextround").click();
out.finished = {endHidden: $("end").hidden, final: $("final").textContent};
out.ends = [];
for (let s = 1; s <= 40; s++) {
  await open(s);
  $("start").click();
  for (let i = 0; i < 10; i++) { $("apply").click(); $("nextround").click(); }
  out.ends.push($("missedkinds").textContent + " | " + $("stats2").textContent);
}
console.log(JSON.stringify(out));
""", encoding="utf-8")
    res = subprocess.run(["node", str(harness), str(bg.OUT), str(tmp_path / "page.js")], capture_output=True, text=True,
                         timeout=120, check=True, encoding="utf-8")
    out = json.loads(res.stdout)
    r = out["resumed"]
    assert r["heading"] == "Round 10 of 10" and r["revealHidden"] is False and r["applyDisabled"] is True
    assert "See your results" in r["reveal"]
    assert out["finished"]["endHidden"] is False and re.fullmatch(r"\d+ of 10", out["finished"]["final"])
    titled = [k["title"] for k in DATA["kinds"].values() if "Tetragon" in k["title"]]
    assert titled
    assert all("tetragon" not in e for e in out["ends"])
    assert any(t[0].lower() + t[1:] in e for e in out["ends"] for t in titled)


def test_selection_is_a_fixed_rule():
    cands = [dict(r, family=r["family"]) for r in ROUNDS]
    again = bg.select(list(reversed(cands)))
    assert [r["key"] for r in again] == [r["key"] for r in bg.select(cands)]


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_page_picker_gives_fixed_balanced_games(tmp_path):
    """Runs the page's own pick() for many game numbers: ten distinct rounds, four to six wrong, all wrong ones of
    different kinds, and the same game for the same number."""
    js = PAGE[PAGE.index("function rng("):PAGE.index("function load()")]
    script = tmp_path / "pick.mjs"
    script.write_text("import { readFileSync } from 'node:fs';\nconst N = 10;\n" + js + """
const D = JSON.parse(readFileSync(process.argv[2], "utf8"));
const out = [];
for (let s = 1; s <= 300; s++) out.push([pick(D.rounds, s).map(x => x.key), pick(D.rounds, s).map(x => x.key)]);
console.log(JSON.stringify(out));
""", encoding="utf-8")
    res = subprocess.run(["node", str(script), str(bg.OUT)], capture_output=True, text=True, timeout=60, check=True)
    by_key = {r["key"]: r for r in ROUNDS}
    games = json.loads(res.stdout)
    assert len({tuple(a) for a, _ in games}) > 250
    for a, b in games:
        assert a == b and len(a) == 10 == len(set(a))
        wrong = [by_key[k] for k in a if not by_key[k]["apply"]]
        assert 4 <= len(wrong) <= 6
        assert len({w["kind"] for w in wrong}) == len(wrong)


def test_page_wiring_links_and_privacy():
    for href in ("simulator.html", "verify.html", "index.html"):
        assert f'href="{href}"' in PAGE
    assert 'fetch("game-rounds.json")' in PAGE and PAGE.count("fetch(") == 1
    assert re.findall(r"<script[^>]*\bsrc=", PAGE) == []
    assert "localStorage" in PAGE and "?seed=" in PAGE


def test_no_long_dashes_in_what_we_wrote():
    ours = [PAGE, (ROOT / "scripts" / "build_game.py").read_text(encoding="utf-8")]
    ours += [k["title"] + k["explain"] for k in DATA["kinds"].values()] + [r["reason"] for r in ROUNDS]
    for t in ours:
        assert "\u2014" not in t and "\u2013" not in t
