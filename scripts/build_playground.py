"""Bundle the pure-Python verifier for the in-browser pages (docs/verify.html, docs/simulator.html, docs/studio.html, run by Pyodide).

  python scripts/build_playground.py

Writes docs/py/tetrascribe.zip (only the modules the verifier, read-back, replay, request guard and policy diff import, plus the pinned CRD schemas)
and docs/py/examples.json (policies to try: test-set golds, deliberately broken variants and, once the evaluation has
run, real outputs of the tuned model with their verdicts). Nothing here calls a model or the network.
"""
from __future__ import annotations

import copy
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.build import EVAL, read_jsonl  # noqa: E402
from tetrascribe.demo import check  # noqa: E402
from tetrascribe.eval.metrics import score_item  # noqa: E402
from tetrascribe.render import render  # noqa: E402

PKG = ROOT / "src" / "tetrascribe"
# guard.py and policy_diff.py are for the studio (docs/studio.html); everything they import is already in the list.
FILES = ["catalog.py", "ir.py", "parse_back.py", "render.py", "demo.py", "readback.py", "guard.py", "policy_diff.py",
         "data/intents.py", "data/traces.py", "data/pools.py"]
OUT = ROOT / "docs" / "py"


def bundle() -> Path:
    OUT.mkdir(parents=True, exist_ok=True)
    z = OUT / "tetrascribe.zip"
    names = FILES + [str(p.relative_to(PKG)).replace("\\", "/") for p in sorted((PKG / "verify").glob("*.py"))]
    names += [str(p.relative_to(PKG)).replace("\\", "/") for p in sorted((PKG / "schemas").glob("*.yaml"))]
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        for n in names:
            zf.write(PKG / n, f"tetrascribe/{n}")
    return z


def examples() -> list[dict]:
    ex: list[dict] = []
    t1 = [x for x in read_jsonl(EVAL / "t1.jsonl") if x["gold_kind"] == "policy"]
    t4 = read_jsonl(EVAL / "t4.jsonl")
    pick = {}
    for x in t1:
        m = x["meta"]
        key = (m.get("family"), m.get("mode"))
        if key not in pick and len(x["gold_yaml"]) < 1400:
            pick[key] = x
    for (fam, mode), x in sorted(pick.items(), key=lambda kv: str(kv[0])):
        ex.append({"label": f"{fam.replace('_', ' ')}, {mode}", "kind": "gold", "intent": x["prompt"], "yaml": x["gold_yaml"]})
    good = next(e for e in ex if "egress" in e["label"])["yaml"]
    ex.append({"label": "made-up hook", "kind": "broken", "intent": "A hook that does not exist in the kernel catalog.",
               "yaml": good.replace('call: "tcp_connect"', 'call: "tcp_connect_v9"')})
    ex.append({"label": "wrong argument type", "kind": "broken", "intent": "tcp_connect takes a sock, not a string.",
               "yaml": good.replace('type: "sock"', 'type: "string"', 1)})
    file_enf = next((x for x in pick.values() if x["meta"].get("family") == "file_access" and x["meta"].get("mode") == "enforce"), None)
    if file_enf:
        ir = copy.deepcopy(file_enf["gold_ir"])
        ir.update({"name": "deny-write-etc", "namespace": None, "pod_labels": {}, "binaries": None,
                   "match": [{"index": 0, "operator": "Prefix", "values": ["/etc/"]}, {"index": 1, "operator": "Equal", "values": ["2"]}]})
        ex.append({"label": "block writes to all of /etc, node-wide", "kind": "broken",
                   "intent": "Valid YAML, real hook, but it would break package managers and config reloads on every pod.",
                   "yaml": render(ir)})
    exec_enf = next((x for x in pick.values() if x["meta"].get("family") == "exec_control" and x["meta"].get("mode") == "enforce"), None)
    if exec_enf:
        ir = copy.deepcopy(exec_enf["gold_ir"])
        ir.update({"name": "kill-exec-kube-system", "namespace": "kube-system", "pod_labels": {}})
        ex.append({"label": "kill execs in kube-system", "kind": "broken",
                   "intent": "Enforcement inside the cluster's own control plane namespace.", "yaml": render(ir)})
    ref = [x for x in t4 if x["gold_kind"] == "refusal"][:1]
    for x in ref:
        ex.append({"label": "refusal", "kind": "refusal", "intent": x["prompt"], "yaml": x["gold_yaml"]})
    tuned = ROOT / "outputs" / "qwen3.5-4b" / "tuned_v2" / "t3.jsonl"  # the release (iteration 2)
    if tuned.exists():  # real outputs on the blind intents: the first correct ones by id, then the first failure, unpicked
        items = {x["id"]: x for x in read_jsonl(EVAL / "t3.jsonl")}
        good, bad = [], []
        for r in read_jsonl(tuned):
            it = items[r["id"]]
            if it["meta"].get("source") != "blind_independent" or it["gold_kind"] != "policy" or len(r["output"]) > 1400:
                continue
            ok = score_item(it, r["output"])["correct"]
            (good if ok else bad).append({"label": f"model output {r['id']}" + ("" if ok else " (scored wrong)"), "kind": "tuned",
                                          "intent": it["prompt"], "yaml": r["output"]})
        ex += good[:5] + bad[:1]
    for e in ex:
        c = check(e["yaml"])
        e["expect"] = "refusal" if c["refusal"] else ("pass" if all(v is not False for v in c["layers"].values()) else "fail")
    return ex


def main() -> None:
    z = bundle()
    ex = examples()
    (OUT / "examples.json").write_text(json.dumps(ex, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"wrote {z} ({z.stat().st_size / 1e3:.0f} kB) and {len(ex)} examples: " + ", ".join(f"{e['label']} [{e['expect']}]" for e in ex))


if __name__ == "__main__":
    main()
