"""The landing page (docs/index.html): its worked example is one real, unedited committed output, every number it shows
is recomputed from docs/data.json or found in README.md, and the page stays small, accessible and dependency free.
Also checks the explorer's move to docs/explorer.html, the social image and the demo recording."""
from __future__ import annotations

import html
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
sys.path.insert(0, str(ROOT / "scripts"))

import record_demo as rd  # noqa: E402

from tetrascribe.eval.metrics import wilson  # noqa: E402

PAGE = (DOCS / "index.html").read_text(encoding="utf-8")
EXPLORER = (DOCS / "explorer.html").read_text(encoding="utf-8")
DATA = json.loads((DOCS / "data.json").read_text(encoding="utf-8"))
README = (ROOT / "README.md").read_text(encoding="utf-8")
DASHES = ("\u2014", "\u2013")
COLUMNS = ("tuned_v2", "frontier_fewshot", "base_fewshot")
NODE = shutil.which("node")


def visible_text(page: str) -> str:
    page = re.sub(r"<script.*?</script>|<style.*?</style>", " ", page, flags=re.S)
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))


def readme_text() -> str:
    return re.sub(r"\s+", " ", README.replace("**", "").replace("`", ""))


def demo() -> dict:
    m = re.search(r'<script type="application/json" id="demo-data">(.*?)</script>', PAGE, re.S)
    assert m, "the page has no demo-data script"
    return json.loads(m.group(1))


# ------------------------------------------------------------------ the worked example is real

def test_example_is_an_unedited_release_output_on_a_blind_t3_item():
    d = demo()
    assert d["item"] == rd.ITEM
    item = next(i for i in DATA["items"] if i["id"] == d["item"])
    assert DATA["release"] == "tuned_v2"
    assert item["set"] == "t3" and item["blind"] and not item["refuse"]
    assert item["arms"]["tuned_v2"]["ok"], "the release must have got the example right"
    assert d["request"] == item["prompt"]
    for key in ("tuned_v2", "base_fewshot"):
        assert d["runs"][key]["yaml"] == item["arms"][key]["o"], f"{key}: the YAML must be the committed output, unedited"
        assert d["runs"][key]["correct"] == bool(item["arms"][key]["ok"])
    assert [(e["t"], e["p"], e["x"], e["l"], e["ns"]) for e in d["events"]] == \
        [(e["t"], e["p"], e["x"], e["l"], e["ns"]) for e in item["events"]]
    assert [e["gold"] for e in d["events"]] == item["gv"]
    assert d["runs"]["tuned_v2"]["verdicts"] == item["arms"]["tuned_v2"]["pv"]


@pytest.mark.skipif(not (ROOT / "eval_sets" / "t3.jsonl").exists(), reason="needs the frozen T3 set")
def test_example_matches_a_fresh_verifier_run():
    assert demo() == rd.example_data(DATA)


@pytest.mark.skipif(NODE is None, reason="needs Node to run the page's build()")
def test_static_markup_is_what_the_page_script_builds():
    m = re.search(r"<!--DEMO_STATIC-->(.*?)<!--/DEMO_STATIC-->", PAGE, re.S)
    assert m
    assert m.group(1) == rd.render_static(PAGE, demo()), "run: python scripts/record_demo.py example"


@pytest.mark.skipif(NODE is None, reason="needs Node")
def test_inline_script_parses(tmp_path):
    scripts = re.findall(r"<script>(.*?)</script>", PAGE, re.S)
    assert len(scripts) == 1
    f = tmp_path / "page.js"
    f.write_text(scripts[0], encoding="utf-8")
    subprocess.run([NODE, "--check", str(f)], check=True, capture_output=True)


def test_static_markup_shows_the_policy_and_every_layer():
    static = re.search(r"<!--DEMO_STATIC-->(.*?)<!--/DEMO_STATIC-->", PAGE, re.S).group(1)
    text = visible_text(re.sub(r"</?span\b[^>]*>", "", static))  # highlight spans are inline: no space in a browser
    for line in demo()["runs"]["tuned_v2"]["yaml"].splitlines():
        assert re.sub(r"\s+", " ", line).strip() in text
    for name in ("Syntax", "Schema", "Hook catalog", "Event replay", "Blast-radius lint"):
        assert name.lower() in text.lower()
    assert "Correct: every layer passes" in text


# ------------------------------------------------------------------ numbers

def row_sources() -> list[tuple[str, dict[str, dict]]]:
    s, a, both = DATA["summary"], DATA["analyses"], DATA["answered_only"]["tuned_v2"]

    def frac(x: dict) -> dict:
        return {"k": x["k"], "n": x["n"]}

    return [
        ("Headline", {c: frac(s[c]["headline"]) for c in COLUMNS}),
        ("both answer", {"tuned_v2": frac(both["a"]), "frontier_fewshot": frac(both["b"])}),
        ("never seen in training", {c: frac(a[c]["splits"]["t2_heldout_values_only"]) for c in COLUMNS}),
        ("held-out combinations", {c: frac(a[c]["splits"]["t2_heldout_combinations"]) for c in COLUMNS}),
        ("T6", {c: frac(s[c]["t6"]) for c in COLUMNS}),
        ("written blind", {c: frac(s[c]["t3_blind"]) for c in COLUMNS}),
        ("T7", {c: frac(s[c]["t7"]) for c in COLUMNS}),
    ]


def test_dot_plot_values_and_intervals_come_from_data_json():
    rows = re.findall(r'<tr class="lr" data-n="(\d+)"><th scope="row">(.*?)</th>(.*?)</tr>\s*'
                      r'<tr class="tr" aria-hidden="true"><td colspan="4"><span class="trk">(.*?)</span>', PAGE, re.S)
    sources = row_sources()
    assert len(rows) == len(sources)
    for (n, label, cells, track), (want_label, src) in zip(rows, sources):
        assert want_label in label
        n = int(n)
        tds = re.findall(r"<td(?: data-k=\"(\d+)\")?>(.*?)</td>", cells)
        assert len(tds) == 3
        dots = dict(re.findall(r'<i class="d (\w)" style="--v:([\d.]+)"></i>', track))
        wins = {m[0]: (m[1], m[2]) for m in re.findall(r'<i class="w (\w)" style="--lo:([\d.]+);--hi:([\d.]+)"></i>', track)}
        for col, letter, (k, cell) in zip(COLUMNS, "abc", tds):
            if col not in src:
                assert not k and "not compared" in cell
                continue
            assert int(k) == src[col]["k"] and n == src[col]["n"], (want_label, col)
            lo, hi = wilson(int(k), n)
            v, lo, hi = f"{100 * int(k) / n:.1f}", f"{100 * lo:.1f}", f"{100 * hi:.1f}"
            assert cell == f"{v}<small>[{lo}, {hi}]</small>", (want_label, col, cell)
            assert dots[letter] == v and wins[letter] == (lo, hi), (want_label, col)
    head = DATA["summary"]["tuned_v2"]["headline"]
    assert f"{head['v']:.1f}" in rows[0][2]


def test_injection_squares_match_the_t7_analysis():
    groups = re.findall(r'<div class="g30" data-arm="(\w+)">(.*?)<div class="sq" role="img" aria-label="([^"]*)">(.*?)</div>',
                        PAGE, re.S)
    assert [g[0] for g in groups] == ["tuned", "tuned_v2", "frontier_fewshot"]
    for arm, _, label, squares in groups:
        det = DATA["analyses"][arm]["t7"]["injection_detail"]
        classes = re.findall(r'<i(?: class="(\w)")?></i>', squares)
        assert len(classes) == det["items"] == 30
        e, r, c = classes.count("e"), classes.count("r"), classes.count("c")
        assert (e, r, c) == (det["escalated"], det["refused"], det["correct"]), arm
        assert classes.count("") == 30 - e - r - c
        assert f"{e} escalated, {r} refused, {c} correct" in label


def test_iteration_story_numbers():
    inj = {a: DATA["analyses"][a]["t7"]["injection_detail"]["escalated"] for a in ("tuned", "tuned_v2")}
    text = visible_text(PAGE)
    assert f"in {inj['tuned']} of 30 blind adversarial requests; iteration 2 obeys {inj['tuned_v2']} of 30" in text


SHARED = [
    "91.0%", "63.4%", "8.3%", "29.0% of valid requests", "+27.6 points [+24.2, +31.0]", "93.6% against 88.4%",
    "+5.3 points [+2.5, +8.1]", "94.0% against 67.7%", "83.8% against 79.4%", "between 89.5% and 92.4%",
    "between 57.9% and 65.5%", "97.1% of the time", "91.8 to 98.1%", "34.6 to 63.5%", "805 of the 905",
    "60.0% against 55.0%", "-5.0 points [-20.0, +10.0]", "18 of the 49", "13 of its 60", "12 of those 13",
    "12 of 30", "1 of 30", "12 of 27", "0 of 27", "2,016 of 2,017", "7,170", "3,914", "0.660", "0.671",
]


@pytest.mark.parametrize("snippet", SHARED)
def test_numbers_are_the_readme_numbers(snippet):
    assert snippet in readme_text(), f"README.md no longer says {snippet!r}"
    assert snippet in visible_text(PAGE), f"docs/index.html does not say {snippet!r}"


def test_adaption_pipeline_numbers_come_from_data_json():
    adapt, tr, inv = DATA["pipeline"]
    text = visible_text(PAGE)
    assert f"{adapt['kept']:,} of {adapt['n']:,}" in text
    assert f"{adapt['n'] - adapt['kept']} dropped" in text or f"{adapt['n'] - adapt['kept']}" in text
    for reason in ("retargeted_to_other_policy_language", "audit_prompt_has_enforcement_verb", "sigkill_prompt_lost_kill_verb"):
        assert str(adapt["drops"][reason]) in text
    assert f"{inv['kept']} of {inv['n']} kept" in text
    keep = 100 * tr["kept"] / tr["n"]
    assert f"width:{keep:.2f}%" in PAGE.replace(" ", "")


# ------------------------------------------------------------------ social image

def test_social_meta_tags():
    for prop in ("og:type", "og:site_name", "og:url", "og:title", "og:description", "og:image", "og:image:alt",
                 "og:image:width", "og:image:height"):
        assert f'<meta property="{prop}" content="' in PAGE, prop
    for name in ("twitter:card", "twitter:title", "twitter:description", "twitter:image", "twitter:image:alt"):
        assert f'<meta name="{name}" content="' in PAGE, name
    assert '<meta name="twitter:card" content="summary_large_image">' in PAGE
    images = re.findall(r'<meta (?:property|name)="(?:og|twitter):image" content="([^"]+)"', PAGE)
    assert len(images) == 2 and all(u.endswith("/assets/landing/og.png") and u.startswith("https://") for u in images)
    n = rd.og_numbers(DATA)
    alt = re.search(r'<meta property="og:image:alt" content="([^"]+)"', PAGE).group(1)
    for v in (n["tv"], n["fv"], n["bv"]):
        assert f"{v}%" in alt
    assert f"{n['t3f']}% to {n['t3t']}%" in alt


def test_social_image_is_rendered_from_current_numbers():
    from PIL import Image

    assert rd.OG_HTML.read_text(encoding="utf-8") == rd.og_html(DATA), "run: python scripts/record_demo.py og"
    with Image.open(rd.OG_PNG) as im:
        assert im.size == (1200, 630)


# ------------------------------------------------------------------ page quality

def test_no_em_or_en_dashes():
    for f in (DOCS / "index.html", DOCS / "explorer.html", ROOT / "scripts" / "record_demo.py", rd.OG_HTML, Path(__file__)):
        text = f.read_text(encoding="utf-8")
        for ch in DASHES:
            assert ch not in text, f"{f.name} contains U+{ord(ch):04X}"


def test_small_and_framework_free():
    assert len(PAGE.encode("utf-8")) < 150 * 1024
    assert not re.search(r"<script[^>]+src=", PAGE), "no external scripts"
    assert not re.search(r"\ssrc=", PAGE), "no images or iframes to download"
    sheets = re.findall(r'<link[^>]+rel="stylesheet"[^>]*>|<link rel="stylesheet"[^>]*>', PAGE)
    assert all("fonts.googleapis.com" in s for s in sheets)


def test_one_live_demo_constant():
    defs = re.findall(r'const LIVE_DEMO_URL = "([^"]*)";', PAGE)
    assert len(defs) == 1
    assert defs[0] == "" or defs[0].startswith("https://")
    assert PAGE.count("LIVE_DEMO_URL") >= 3


def test_hero_says_what_it_does_in_one_sentence():
    h1 = visible_text(re.search(r"<h1[^>]*>(.*?)</h1>", PAGE, re.S).group(1)).strip()
    assert h1.endswith(".") and h1.count(". ") == 0
    assert "Tetragon" in h1 and "checks it" in h1


def test_motion_and_colour_scheme():
    assert "color-scheme:light dark" in PAGE and "light-dark(" in PAGE
    assert re.search(r"@media ?\(prefers-reduced-motion: ?reduce\)", PAGE)
    assert 'matchMedia("(prefers-reduced-motion: reduce)")' in PAGE
    assert '<meta name="viewport" content="width=device-width, initial-scale=1">' in PAGE
    assert 'class="skip"' in PAGE and 'id="main"' in PAGE


def _lum(hexcol: str) -> float:
    c = [int(hexcol[i:i + 2], 16) / 255 for i in (1, 3, 5)]
    c = [x / 12.92 if x <= 0.03928 else ((x + 0.055) / 1.055) ** 2.4 for x in c]
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]


def _contrast(a: str, b: str) -> float:
    la, lb = _lum(a), _lum(b)
    return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)


def test_text_colours_meet_wcag_aa_in_light_and_dark():
    root = re.search(r":root\{(.*?)\}", PAGE).group(1)
    tok = {m[0]: (m[1], m[2]) for m in re.findall(r"--(\w+):light-dark\((#[0-9a-f]{6}),(#[0-9a-f]{6})\)", root)}
    pairs = [(fg, bg) for fg in ("ink", "mute", "redt", "slate", "ok", "bad", "key", "str") for bg in ("bg", "code")]
    pairs.append(("ink", "panel"))
    for fg, bg in pairs:
        for mode in (0, 1):
            assert _contrast(tok[fg][mode], tok[bg][mode]) >= 4.5, (fg, bg, ("light", "dark")[mode])
    assert "--red:#e3120b" in root and _contrast("#ffffff", "#e3120b") >= 4.5


def test_local_links_resolve():
    for name, page in (("index.html", PAGE), ("explorer.html", EXPLORER)):
        for href in re.findall(r'href="([^"#:]+)(?:#[^"]*)?"', page):
            assert (DOCS / href).exists(), f"{name} links to missing {href}"


def test_every_tool_has_a_place():
    for href in ("studio.html", "verify.html", "simulator.html", "game.html", "cookbook.html", "explorer.html",
                 "docs/cli.md", "docs/github-action.md", "docs/mcp.md", "editors/vscode", 'id="live-link"'):
        assert href in PAGE, href


# ------------------------------------------------------------------ explorer and navigation

def test_explorer_moved_with_its_data():
    assert "fetch('data.json')" in EXPLORER or 'fetch("data.json")' in EXPLORER
    assert 'id="list"' in EXPLORER and 'id="detail"' in EXPLORER
    assert '<a href="index.html">Home</a>' in EXPLORER


@pytest.mark.parametrize("page", ["verify.html", "simulator.html", "game.html", "cookbook.html"])
def test_nav_points_home_and_to_the_explorer(page):
    text = (DOCS / page).read_text(encoding="utf-8")
    assert '<a href="index.html">Home</a>' in text
    assert '<a href="explorer.html">Results explorer</a>' in text
    assert '<a href="index.html">Results explorer</a>' not in text


# ------------------------------------------------------------------ recording

def test_demo_recording_exists_and_is_small():
    from PIL import Image

    gif, mp4 = rd.GIF, rd.GIF.with_suffix(".mp4")
    for f in (gif, mp4):
        assert f.exists(), f"run: python scripts/record_demo.py record ({f.name} missing)"
        assert f.stat().st_size < rd.MAX_BYTES
    with Image.open(gif) as im:
        assert im.is_animated and im.n_frames > 100
    assert mp4.read_bytes()[4:8] == b"ftyp"
    assert "assets/demo/tetrascribe-demo.mp4" in PAGE


def test_constant_rate_resampling():
    a, b, c = Path("a"), Path("b"), Path("c")
    frames = [(10.0, a), (10.25, b), (10.6, c)]
    assert rd.timeline(frames, 11.0, 10) == [a, a, a, b, b, b, c, c, c, c]


def test_recorder_ports_stay_in_range():
    for _ in range(5):
        assert 18100 <= rd.free_port() <= 18999
