"""The cookbook: committed files are current, every policy passes the verifier, and the page's scope editor agrees with the renderer."""
from __future__ import annotations

import copy
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_cookbook as bc  # noqa: E402

from tetrascribe.render import render  # noqa: E402
from tetrascribe.verify import verify_text  # noqa: E402
from tetrascribe.verify.lint import policy_enforces  # noqa: E402
from tetrascribe.verify.simulate import simulate  # noqa: E402

INDEX = json.loads((bc.OUT / "index.json").read_text(encoding="utf-8"))
FILES = sorted(p.name for p in bc.OUT.glob("*.yaml"))
VARIANTS = [(r, mode, v) for r in INDEX["recipes"] for mode, v in r["variants"].items()]
PAGE = bc.PAGE.read_text(encoding="utf-8")


def test_committed_files_match_a_fresh_build():
    data, problems = bc.build()
    assert problems == []
    stale = [p.name for p, text in bc.files(data).items() if p.read_text(encoding="utf-8") != text]
    assert stale == [], "run python scripts/build_cookbook.py"
    assert FILES == sorted(v["file"] for _, _, v in VARIANTS)


@pytest.mark.parametrize("name", FILES)
def test_policy_file_passes_every_layer(name):
    res = verify_text((bc.OUT / name).read_text(encoding="utf-8"))
    assert res.syntax_ok and res.schema_ok and res.catalog_ok and res.lint_ok, (res.errors, res.lint_findings)
    assert policy_enforces(res.doc) == name.endswith(".enforce.yaml")
    if policy_enforces(res.doc):  # stricter than the lint: blocking never applies to the whole cluster
        assert res.doc["kind"] == "TracingPolicyNamespaced" or res.doc["spec"].get("podSelector")


def test_policy_names_are_unique():
    names = [yaml.safe_load((bc.OUT / f).read_text(encoding="utf-8"))["metadata"]["name"] for f in FILES]
    assert len(set(names)) == len(names)


@pytest.mark.parametrize("r", INDEX["recipes"], ids=lambda r: r["id"])
def test_recipe_is_honest_and_complete(r):
    assert r["misses"] and r["false_positives"] and r["why"] and r["trigger"]
    assert ("enforce" in r["variants"]) == ("enforce_note" in r) == ("no_enforce_reason" not in r)
    assert r["tactic"] in INDEX["attack"]["techniques"][r["techniques"][0]]["tactics"]
    for mode, v in r["variants"].items():
        seen = {e["outcome"] for e in v["replay"]}
        assert seen == {"hit", "ok", "gap"}
        for e in v["replay"]:
            assert e["verdict"] == ({"audit": "alert", "enforce": "block"}[mode] if e["outcome"] == "hit" else "none")


def test_unsupported_mapping_or_wrong_label_stops_the_build(monkeypatch):
    bad = copy.deepcopy(bc.RECIPES)
    bad[0]["techniques"] = ["T0000"]
    monkeypatch.setitem(bc.ATTACK, "T0000", ("x", ("Impact",)))
    bad[1]["events"][0]["outcome"] = "ok"  # claims a real hit is quiet
    bad[2]["events"] = [e for e in bad[2]["events"] if e["outcome"] != "gap"]
    monkeypatch.setattr(bc, "RECIPES", bad)
    text = "\n".join(bc.build()[1])
    assert "is not a tactic of T0000" in text
    assert f"{bad[1]['id']} (audit)" in text and "labeled none" in text
    assert f"{bad[2]['id']}: no gap event" in text


def test_read_back_check_catches_a_dropped_or_inverted_filter():
    ir = bc.recipe_ir(next(r for r in bc.RECIPES if r["id"] == "shadow-file-read"), "audit")
    good = bc.check(render(ir))["readback"]
    assert bc.read_back_problems(ir, good) == []
    assert bc.read_back_problems(ir, good.replace("other than ", ""))
    assert bc.read_back_problems(ir, good.replace("/etc/gshadow ", "/etc/other "))
    assert bc.read_back_problems(ir, re.sub(r"^\w+", "Block", good))


@pytest.mark.parametrize("r", [r for r in bc.RECIPES if r["hook"] == "tcp_connect"], ids=lambda r: r["id"])
def test_every_ipv4_address_also_matches_its_mapped_form(r):
    """Tetragon checks an AF_INET6 socket only against the IPv6 values of a filter, and Java connects to IPv4 addresses
    through AF_INET6 sockets. An IPv4-only DAddr misses those connections and an IPv4-only NotDAddr fires on all of them."""
    import ipaddress

    for m in r["match"]:
        if m["operator"] not in ("DAddr", "NotDAddr"):
            continue
        nets = [ipaddress.ip_network(v, strict=False) for v in m["values"]]
        for n in (n for n in nets if n.version == 4):
            mapped = ipaddress.ip_network(f"::ffff:{n.network_address}/{96 + n.prefixlen}")
            assert mapped in nets, f"{r['id']}: {n} has no {mapped}"
        if (r["binaries"] or {}).get("operator") == "In":
            continue  # only the listed programs, and Java is not one of them
        java = [e for e in r["events"] if e["event"]["process"] == bc.JAVA]
        assert java, f"{r['id']}: no event from an IPv6 socket"
        ir = bc.recipe_ir(r, "audit")
        assert simulate(yaml.safe_load(render(ir)), [e["event"] for e in java]) == [
            "alert" if e["outcome"] == "hit" else "none" for e in java]


def test_the_value_limit_is_for_file_matches_only():
    """Tetragon documents eight match values for fd or file arguments. Exec (linux_binprm) values and addresses have no
    such limit: v1.8.0 keeps them in BPF maps without counting them."""
    for rid in ("egress-private-only", "package-manager-exec"):
        r = next(r for r in bc.RECIPES if r["id"] == rid)
        assert len(r["match"][0]["values"]) > bc.MAX_FILE_VALUES
        assert not any("Tetragon documents" in p for p in bc.build_variant(r, "audit")[1])
    r = copy.deepcopy(next(r for r in bc.RECIPES if r["id"] == "shadow-file-read"))
    r["match"][0]["values"] += [f"/etc/extra{i}" for i in range(bc.MAX_FILE_VALUES)]
    assert any("Tetragon documents at most 8" in p for p in bc.build_variant(r, "audit")[1])


def test_the_page_names_the_number_of_hooks_it_uses():
    words = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"]
    said = re.search(r'id="hook-count">(\w+)<', PAGE)[1]
    assert said == words[len({r["hook"] for r in INDEX["recipes"]})]


def test_upstream_token_path_needs_the_directory_match():
    """The mounted token resolves into a dated directory: an exact path never fires, the recipe does."""
    r = next(r for r in bc.RECIPES if r["id"] == "service-account-token-read")
    event = r["events"][0]["event"]
    ours = yaml.safe_load(render(bc.recipe_ir(r, "audit")))
    exact = copy.deepcopy(ours)
    exact["spec"]["kprobes"][0]["selectors"][0]["matchArgs"][0] = {
        "index": 0, "operator": "Equal", "values": ["/var/run/secrets/kubernetes.io/serviceaccount/token"]}
    assert simulate(ours, [event]) == ["alert"]
    assert simulate(exact, [event]) == ["none"]


# Figure, en, em and horizontal bar dashes, and the minus sign. Built from code points so this file passes too.
LONG_DASHES = re.compile("[" + "".join(map(chr, (0x2012, 0x2013, 0x2014, 0x2015, 0x2212))) + "]")


def test_no_long_dashes():
    assert LONG_DASHES.search("a " + chr(0x2014) + " b") and not LONG_DASHES.search("a - b")
    owned = [ROOT / "src/tetrascribe/policy_diff.py", ROOT / "tests/test_policy_diff.py", ROOT / "docs/policy-diff.md"]
    for p in [*bc.OUT.iterdir(), bc.PAGE, Path(bc.__file__), Path(__file__), *owned]:
        assert not LONG_DASHES.search(p.read_text(encoding="utf-8")), p


def test_page_is_static_and_carries_the_same_data():
    block = re.search(r'<script type="application/json" id="cookbook">(.*?)</script>', PAGE, re.S)[1]
    data = json.loads(block)
    for r in data["recipes"]:
        for v in r["variants"].values():
            assert v.pop("yaml") == (bc.OUT / v["file"]).read_text(encoding="utf-8")
    assert data == INDEX
    hosts = set(re.findall(r'(?:src|href)="https://([^/"]+)', PAGE.replace(block, ""))) | set(re.findall(r'import\("https://([^/"]+)', PAGE))
    assert hosts == {"fonts.googleapis.com", "github.com", "attack.mitre.org", "cdn.jsdelivr.net"}
    assert "verify.html#" not in PAGE  # the checker reads no policy from the URL, so such a link would open it empty


SCOPES = [(None, None), ("payments", None), (None, ("app.kubernetes.io/name", "api")), ("team-a", ("tier", "Back_end.1"))]
# Valid Kubernetes label keys that YAML reads as something other than text when they are not quoted
ODD_KEYS = [("0x1F", "web"), ("on", "1"), ("017", "x"), ("1_000", "x"), ("2024-01-01", "x"), ("null", "x"), ("1e3", "x")]


@pytest.mark.skipif(shutil.which("node") is None, reason="needs node to run the page's own JavaScript")
def test_scope_editor_matches_the_renderer_and_the_read_back(tmp_path):
    from tetrascribe.readback import read_back

    js = re.search(r"/\* scope-start.*?\*/(.*?)/\* scope-end \*/", PAGE, re.S)[1]
    cases, want, labels = [], [], []
    for r in INDEX["recipes"]:
        rec = next(x for x in bc.RECIPES if x["id"] == r["id"])
        for mode, v in r["variants"].items():
            base = bc.recipe_ir(rec, mode)
            text = bc.header(rec, mode, base) + render(base)
            scopes = SCOPES + ([(None, k) for k in ODD_KEYS] if r is INDEX["recipes"][0] else [])
            for ns, label in scopes:
                if mode == "enforce" and not (ns or label):
                    continue
                cases.append([text, ns or "", "=".join(label) if label else "", mode == "enforce", v])
                scoped = render(dict(base, namespace=ns, pod_labels=dict([label]) if label else {}))
                # the one intended difference: the page quotes the label key, tetrascribe.render does not
                want.append(scoped.replace(f"\n      {label[0]}: ", f"\n      {json.dumps(label[0])}: ") if label else scoped)
                labels.append(dict([label]) if label else None)
    bad = [["kube-system", "", True], ["", "", True], ["Prod", "", False], ["", "app", False], ["a\nb", "", False],
           ['x"y', "", False], ["", "app=we b", False], ["", "app=kube-system", True], ["", "-app=web", False],
           ["", "app=", False], ["", "a/b/c=x", False], ["", "k" * 64 + "=x", False], ["", "x=" + "v" * 64, False],
           ["", "p" * 254 + "/k=v", False]]
    script = tmp_path / "scope.mjs"
    script.write_text(js + """
import fs from "node:fs";
const {cases, bad} = JSON.parse(fs.readFileSync(0, "utf8"));
console.log(JSON.stringify({
  got: cases.map(([y, ns, l, e, v]) => { const s = parseScope(ns, l, e); return s.error ? [s.error, ""] : [scopeYaml(y, s), scopeSay(v.readback, variantScope(v), s)]; }),
  errors: bad.map(([ns, l, e]) => parseScope(ns, l, e).error)}));
""", encoding="utf-8")
    run = subprocess.run(["node", str(script)], input=json.dumps({"cases": cases, "bad": bad}), capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert run.returncode == 0, run.stderr
    out = json.loads(run.stdout)
    assert [re.sub(r"(?m)^#.*\n", "", g) for g, _ in out["got"]] == want
    for (got, said), label in zip(out["got"], labels):
        doc = yaml.safe_load(got)
        assert (doc["spec"].get("podSelector") or {}).get("matchLabels") == label  # every key is read as text
        assert said == read_back(doc), "the sentence on the page must describe the YAML it offers"
    assert all(out["errors"]), out["errors"]
    odd = [g for g, _ in out["got"] if '"0x1F": "web"' in g][0]
    assert verify_text(odd).valid and "in pods labeled 0x1F=web." in read_back(yaml.safe_load(odd))
