"""Build docs/studio/cookbook.json for TetraScribe Studio (docs/studio.html).

  python scripts/build_studio.py            # write it
  python scripts/build_studio.py --check    # fail if the committed file differs from a fresh build

The studio's cookbook browser and coverage view need each recipe's policy text and its labeled events as the simulator
reads them. GitHub Pages serves docs/ only, so this copies them from cookbook/index.json and cookbook/*.yaml (both
built by scripts/build_cookbook.py) into one file under docs/studio/.

cookbook/index.json stores each replayed event as (kind, process, target). This rebuilds the full event the way
build_cookbook.ev does (pod app=web in namespace prod; the enforce variant's last event moved to app=api in namespace
staging) and stops if any rebuilt event does not get the verdict index.json records for it, or if any recipe policy
does not pass the verifier. It reads nothing under eval_sets/ or outputs/ and calls no model.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.verify import verify_text  # noqa: E402
from tetrascribe.verify.simulate import simulate  # noqa: E402

COOKBOOK = ROOT / "cookbook"
OUT = ROOT / "docs" / "studio" / "cookbook.json"
EXAMPLE_POD = {"pod_labels": {"app": "web"}, "namespace": "prod"}  # build_cookbook.DEFAULT_NS and ev()'s pod
MOVED_POD = {"pod_labels": {"app": "api"}, "namespace": "staging"}  # build_cookbook.build_variant's out-of-scope copy
MOVED_NOTE = "the first event again, in a workload outside the policy's scope"
TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
                "Stealth", "Defense Evasion", "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement",
                "Collection", "Command and Control", "Exfiltration", "Impact"]


def event(row: dict[str, Any], pod: dict[str, Any]) -> dict[str, Any]:
    """The simulator event behind one replay row of cookbook/index.json."""
    e: dict[str, Any] = {"t": row["event"], "process": row["process"], "pod_labels": dict(pod["pod_labels"]),
                         "namespace": pod["namespace"]}
    target = row["target"]
    if row["event"] == "connect":  # 10.0.0.1:443 or [::ffff:10.0.0.1]:443
        host, port = target.rsplit(":", 1)
        e.update(daddr=host.removeprefix("[").removesuffix("]"), dport=int(port))
    elif row["event"] == "syscall":
        e["syscall"] = target
    else:
        e["path"] = target
    return e


def build() -> tuple[dict[str, Any], list[str]]:
    index = json.loads((COOKBOOK / "index.json").read_text(encoding="utf-8"))
    problems: list[str] = []
    recipes = []
    for r in index["recipes"]:
        item = {k: r[k] for k in ("id", "title", "tactic", "techniques", "why", "misses", "false_positives", "tune", "trigger", "hook")}
        item["enforce_note"] = r.get("enforce_note")
        item["no_enforce_reason"] = r.get("no_enforce_reason")
        item["variants"] = {}
        for mode, v in r["variants"].items():
            text = (COOKBOOK / v["file"]).read_text(encoding="utf-8")
            res = verify_text(text)
            if not (res.valid and res.lint_ok):
                problems.append(f"{v['file']}: the verifier does not pass it")
            rows = v["replay"]
            events = []
            for i, row in enumerate(rows):
                moved = mode == "enforce" and i == len(rows) - 1 and row["note"] == MOVED_NOTE
                events.append(event(row, MOVED_POD if moved else EXAMPLE_POD))
            got = simulate(yaml.safe_load(text), events)
            for row, e, g in zip(rows, events, got):
                if g != row["verdict"]:
                    problems.append(f"{v['file']}: {e['t']} {e['process']} {row['target']} gives {g}, index.json says {row['verdict']}")
            item["variants"][mode] = {"file": v["file"], "yaml": text, "readback": v["readback"], "action": v["action"],
                                      "namespace": v["namespace"], "pod_labels": v["pod_labels"]}
            if mode == "audit":  # the recipe's own events, used by the coverage view
                item["events"] = [{"event": e, "outcome": row["outcome"], "note": row["note"], "target": row["target"],
                                   "verdict": row["verdict"]} for row, e in zip(rows, events)]
        recipes.append(item)
    tactics = sorted({t for info in index["attack"]["techniques"].values() for t in info["tactics"]},
                     key=lambda t: (TACTIC_ORDER.index(t) if t in TACTIC_ORDER else len(TACTIC_ORDER), t))
    data = {"tetragon": index["tetragon"], "attack": index["attack"], "tactics": tactics, "recipes": recipes,
            "source": "cookbook/index.json and cookbook/*.yaml, built by scripts/build_cookbook.py; copied by scripts/build_studio.py"}
    return data, problems


def render(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, indent=1) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="fail if docs/studio/cookbook.json is not a fresh build")
    a = ap.parse_args()
    data, problems = build()
    if problems:
        print("\n".join(problems), file=sys.stderr)
        return 1
    text = render(data)
    if a.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print(f"{OUT.relative_to(ROOT)} is out of date: run python scripts/build_studio.py", file=sys.stderr)
            return 1
        print(f"{OUT.relative_to(ROOT)} is current")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(text, encoding="utf-8", newline="\n")
    events = sum(len(r["events"]) for r in data["recipes"])
    print(f"wrote {OUT.relative_to(ROOT)}: {len(data['recipes'])} recipes, {sum(len(r['variants']) for r in data['recipes'])} "
          f"policies, {len(data['attack']['techniques'])} techniques, {events} labeled audit events")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
