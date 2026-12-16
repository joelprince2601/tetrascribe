"""Attack simulator page: committed scenarios are current, policies are unedited model outputs, what the page says about
each policy holds, and the Python the page runs in Pyodide agrees with the project's simulator."""
from __future__ import annotations

import importlib
import ipaddress
import json
import re
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build_simulator as bs  # noqa: E402

from tetrascribe.build import EVAL, read_jsonl  # noqa: E402
from tetrascribe.verify import verify_text  # noqa: E402

S = importlib.import_module("tetrascribe.verify.simulate")
DATA = json.loads(bs.OUT.read_text(encoding="utf-8"))
PAGE = (ROOT / "docs" / "simulator.html").read_text(encoding="utf-8")
POLICIES = [(scn, pol) for scn in DATA["scenarios"] for pol in scn["policies"]]
IDS = [f"{scn['id']}-{pol['kind']}-{pol['source']['item']}" for scn, pol in POLICIES]
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]


@pytest.fixture(scope="module")
def helper():
    ns: dict = {}
    exec(compile(DATA["helper"], "simulator_helper", "exec"), ns)  # noqa: S102 - the text the page runs
    return ns


def test_committed_json_matches_a_fresh_build():
    assert json.loads(json.dumps(bs.build(), ensure_ascii=False)) == DATA, "run python scripts/build_simulator.py"


def test_three_or_four_incidents_with_attack_and_normal_events():
    assert 3 <= len(DATA["scenarios"]) <= 4
    for scn in DATA["scenarios"]:
        sides = [e["side"] for e in scn["events"]]
        assert sides.count("attack") >= 3 and sides.count("normal") >= 3, scn["id"]
        assert {p["kind"] for p in scn["policies"]} == {"watch", "targeted", "overbroad"}, scn["id"]
        for e in scn["events"]:
            assert e["ev"]["t"] in ("file_read", "file_write", "exec", "connect", "syscall")
            assert e["pod"] is None or e["pod"] in scn["pods"]
            assert e["detail"] == bs.tech(e["ev"])


@pytest.mark.parametrize(("scn", "pol"), POLICIES, ids=IDS)
def test_policy_is_an_unedited_model_output(scn, pol):
    src = pol["source"]
    assert re.fullmatch(r"t[1-6]", src["set"].lower()) and src["file"] == f"outputs/qwen3.5-4b/{src['arm']}/{src['set'].lower()}.jsonl"
    out = next(r["output"] for r in read_jsonl(ROOT / src["file"]) if r["id"] == src["item"])
    assert pol["yaml"] == out
    item = next(x for x in read_jsonl(EVAL / f"{src['set'].lower()}.jsonl") if x["id"] == src["item"])
    assert src["request"] == item["prompt"]


@pytest.mark.parametrize(("scn", "pol"), POLICIES, ids=IDS)
def test_what_the_page_says_about_the_policy_holds(scn, pol):
    assert bs.claims(scn, pol) == []
    r = verify_text(pol["yaml"])
    assert r.valid, "every built-in policy must load, or there is nothing to replay"
    got = S.simulate(r.doc, [e["ev"] for e in scn["events"]])
    assert [row["verdict"] for row in pol["result"]["rows"]] == got
    normal_blocked = sum(v == "block" for v, e in zip(got, scn["events"]) if e["side"] == "normal")
    if pol["kind"] == "overbroad":
        assert normal_blocked >= 1
    else:
        assert normal_blocked == 0


@pytest.mark.parametrize(("scn", "pol"), POLICIES, ids=IDS)
def test_helper_matches_the_simulator_on_the_timeline(helper, scn, pol):
    res = helper["run"](pol["yaml"], [e["ev"] for e in scn["events"]])
    assert json.loads(json.dumps(res, default=str)) == pol["result"]
    doc = verify_text(pol["yaml"]).doc
    for e, row in zip(scn["events"], res["rows"]):
        v, act, why = helper["explain"](doc, e["ev"])
        assert v == S.verdict(doc, e["ev"]) == row["verdict"]
        assert why and all(isinstance(w, str) and w for w in why)
        assert (act in ("Sigkill", "Override")) == (v == "block")


def test_helper_agrees_with_the_simulator_on_test_set_traces(helper):
    """The explanation reproduces simulate.verdict on every replayed event of the T1 and T2 golds and the TetraScribe
    outputs for them, not only on this page's timelines."""
    checked = 0
    for s in ("t1", "t2"):
        items = {x["id"]: x for x in read_jsonl(EVAL / f"{s}.jsonl") if x["gold_kind"] == "policy"}
        outs = {r["id"]: r["output"] for r in read_jsonl(ROOT / "outputs" / "qwen3.5-4b" / "tuned" / f"{s}.jsonl")}
        for item_id, item in items.items():
            for text in (item["gold_yaml"], outs.get(item_id, "")):
                r = verify_text(text)
                if not r.valid:
                    continue
                for ev in item["traces"]:
                    try:
                        want = S.verdict(r.doc, ev)
                    except S.Unsupported:
                        continue
                    assert helper["explain"](r.doc, ev)[0] == want, (item_id, ev)
                    checked += 1
    assert checked > 5000


def test_out_of_scope_reasons_describe_the_selector_like_the_read_back(helper):
    """A visitor may rewrite the pod selector. Every form the simulator models is named the way the read-back names it,
    never as 'pods labeled (none)', and with several conditions the one this pod fails is named."""
    scn = DATA["scenarios"][0]
    pol = scn["policies"][0]
    labels = 'matchLabels:\n      app: "web"'
    assert labels in pol["yaml"]
    events = [e["ev"] for e in scn["events"]]
    cases = {
        'matchExpressions:\n      - key: app\n        operator: In\n        values: ["web"]': "pods where label app is web",
        'matchExpressions:\n      - key: app\n        operator: NotIn\n        values: ["api", "db"]':
            "pods where label app is absent or has none of the values api, db",
        'matchExpressions:\n      - key: k8s:io.kubernetes.pod.namespace\n        operator: In\n        values: ["shop"]': "pods in namespace shop",
        'matchLabels:\n      k8s:io.kubernetes.pod.namespace: "monitoring"': "pods in namespace monitoring",
        'matchExpressions:\n      - key: tier\n        operator: Exists': "pods that have a label tier",
        'matchLabels:\n      team: "platform"\n    matchExpressions:\n      - key: tier\n        operator: In\n        values: ["edge"]':
            "pods labeled team=platform, where label tier is edge",
    }
    for sel, words in cases.items():
        res = helper["run"](pol["yaml"].replace(labels, sel), events)
        assert words in res["check"]["readback"], sel
        scoped = [(e, row) for e, row in zip(scn["events"], res["rows"]) if row["why"][0].startswith("Out of scope")]
        assert scoped, sel
        for e, row in scoped:
            why = row["why"][0]
            assert f"covers only {words};" in why and "(none)" not in why, why
            assert f"in namespace {e['ev']['namespace']}" in why
    res = helper["run"](pol["yaml"].replace(labels, list(cases)[-1]), events)
    why = {e["pod"]: row["why"][0] for e, row in zip(scn["events"], res["rows"])}
    assert why["db"].endswith("It is not one of the pods labeled team=platform.")
    assert why["api"].endswith("It is not one of the pods where label tier is edge.")


def test_helper_reports_a_policy_the_verifier_rejects(helper):
    pol = DATA["scenarios"][0]["policies"][0]
    bad = pol["yaml"].replace("security_file_permission", "security_file_permission_v2")
    res = helper["run"](bad, [e["ev"] for e in DATA["scenarios"][0]["events"]])
    assert res["rows"] is None and res["check"]["layers"]["catalog"] is False
    assert helper["run"]("# CANNOT_GENERATE: no", [])["check"]["refusal"] is True


def test_addresses_are_documentation_or_private_ranges():
    for scn in DATA["scenarios"]:
        for e in scn["events"]:
            if e["ev"]["t"] == "connect":
                a = ipaddress.ip_address(e["ev"]["daddr"])
                assert a.is_private or any(a in n for n in DOC_NETS), (scn["id"], str(a))


def test_page_wiring_and_links():
    for href in ("game.html", "verify.html", "index.html"):
        assert f'href="{href}"' in PAGE
    assert 'fetch("simulator-scenarios.json")' in PAGE and 'fetch("py/tetrascribe.zip")' in PAGE
    verify_page = (ROOT / "docs" / "verify.html").read_text(encoding="utf-8")
    pyodide = re.findall(r"pyodide/v[\d.]+/full/pyodide\.mjs", PAGE)
    assert pyodide and pyodide == re.findall(r"pyodide/v[\d.]+/full/pyodide\.mjs", verify_page)
    assert "models the policy language, not a kernel" in PAGE
    assert re.findall(r"<script[^>]*\bsrc=", PAGE) == [], "no third-party scripts: nothing but Pyodide, loaded on purpose"


def test_no_long_dashes_in_what_we_wrote():
    texts = [PAGE, bs.OUT.read_text(encoding="utf-8"), (ROOT / "scripts" / "build_simulator.py").read_text(encoding="utf-8")]
    for t in texts:
        assert "\u2014" not in t and "\u2013" not in t


def test_scenarios_yaml_round_trips():
    for _, pol in POLICIES:
        assert isinstance(yaml.safe_load(pol["yaml"]), dict)
