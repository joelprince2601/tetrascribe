"""Build a policy pack from the TetraScribe cookbook: pick recipes, choose audit or enforce, set your own scope, and get a
folder that kubectl apply -k can take.

  tetrascribe-pack --list
  tetrascribe-pack --tactic "Credential Access" --out packs/creds
  tetrascribe-pack --technique T1611 --variant enforce --namespace payments --out packs/escape
  tetrascribe-pack --tag network --variant enforce --label app=checkout --namespace shop --stdout | kubectl apply -f -

Selection: --recipe, --technique, --tactic and --tag can each be given several times. Values of the same option are
alternatives (OR); different options must all hold (AND). A technique ID also selects its sub-techniques (T1552 selects
T1552.001). A tactic matches the recipe's own tactic or any tactic of its techniques. Tags are derived from the cookbook,
not written in it: the hook family (file, exec, network, syscall), the hook name, each tactic as a slug
(credential-access), enforceable or audit-only, and per-workload for the recipes the cookbook scopes to one workload's
label (allowlists).

Scope: --namespace makes each policy a TracingPolicyNamespaced in that namespace; --label key=value (repeatable) sets
spec.podSelector.matchLabels. The cookbook's example scope (namespace prod or label app=web) is replaced. Enforcement
always needs a scope. A per-workload recipe needs --label, because its allowlist only makes sense for one workload.
Without any scope, audit variants keep the cookbook's own scope, which is cluster-wide for most recipes.

Override on a security_ hook gets spec.options disable-kprobe-multi=1: in the kernel loop (release/kernel_loop.json)
such policies did not load under Tetragon's default kprobe_multi attachment and all loaded with it. --no-kprobe-multi-option
leaves it out.

Every policy is checked before anything is written, and nothing is written if one fails:
1. the five-layer verifier passes (syntax, CRD schema, hook catalog, lint; spec.options set aside for the catalog, which
   does not model it, as tetrascribe-explain does), and the text with the option still passes syntax and CRD schema;
2. the recipe's hand-labeled events, moved into the new scope, get their labeled verdicts in the simulator: attacks the
   recipe catches fire (alert for audit, block for enforce), benign events and known gaps stay quiet;
3. the first attack event, moved outside the scope, stays quiet.

The folder holds one YAML file per policy, kustomization.yaml (resources only: kustomize's namespace field would also be
written into cluster-scoped TracingPolicy objects, where the API server drops it), pack.json (what was selected, the
scope, the checks, and what each recipe misses) and README.md.

Exit codes: 0 pack built; 1 a policy failed its checks (nothing written); 2 bad arguments, nothing selected or no cookbook.
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

from .coverage import CookbookError, load_index, recipe_events
from .explain import KPROBE_MULTI_OPTION, verify_set_aside
from .ir import DNS1123, LABEL_KEY, LABEL_VAL
from .verify.simulate import Unsupported, verdict

SCHEMA_VERSION = 1
FAMILY_TAG = {"security_file_permission": "file", "security_bprm_check": "exec", "tcp_connect": "network"}
OUTSIDE = {"namespace": "tetrascribe-pack-outside", "pod_labels": {"tetrascribe-pack": "outside"}}
DROP_HEADER = ("# Change the namespace", "# Change the pod label")


class PackError(Exception):
    """Bad arguments or an empty selection."""


def slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")


def recipe_tactics(recipe: dict[str, Any], index: dict[str, Any]) -> list[str]:
    techs = index["attack"]["techniques"]
    return list(dict.fromkeys([recipe["tactic"]] + [x for t in recipe["techniques"] for x in techs.get(t, {}).get("tactics", [])]))


def per_workload(recipe: dict[str, Any]) -> bool:
    """The cookbook scopes this recipe to one workload's pod label: an allowlist that only fits that workload."""
    return any(v.get("pod_labels") for v in recipe["variants"].values())


def tags(recipe: dict[str, Any], index: dict[str, Any]) -> list[str]:
    hook = recipe["hook"]
    out = [FAMILY_TAG.get(hook, "syscall" if hook.startswith("sys_") else hook), hook]
    out += [slug(t) for t in recipe_tactics(recipe, index)]
    out.append("enforceable" if "enforce" in recipe["variants"] else "audit-only")
    if per_workload(recipe):
        out.append("per-workload")
    return list(dict.fromkeys(out))


def select(index: dict[str, Any], recipes: list[str] = (), techniques: list[str] = (), tactics: list[str] = (),
           tag: list[str] = ()) -> list[dict[str, Any]]:
    """Recipes that pass every given filter (OR within a filter, AND across filters), in cookbook order."""
    if not (recipes or techniques or tactics or tag):
        raise PackError("select recipes with --recipe, --technique, --tactic or --tag (or use --all)")
    ids = {r["id"] for r in index["recipes"]}
    unknown = [r for r in recipes if r not in ids]
    if unknown:
        raise PackError(f"unknown recipe {', '.join(unknown)}; see tetrascribe-pack --list")
    out = []
    for r in index["recipes"]:
        if recipes and r["id"] not in recipes:
            continue
        if techniques and not any(t == w.upper() or t.startswith(w.upper() + ".") for t in r["techniques"] for w in techniques):
            continue
        if tactics and not {slug(t) for t in recipe_tactics(r, index)} & {slug(t) for t in tactics}:
            continue
        if tag and not set(tags(r, index)) & {t.lower() for t in tag}:
            continue
        out.append(r)
    return out


def parse_labels(pairs: list[str]) -> dict[str, str]:
    labels: dict[str, str] = {}
    for p in pairs:
        k, sep, v = p.partition("=")
        if not sep or not k or not LABEL_KEY.fullmatch(k) or len(v) > 63 or not LABEL_VAL.fullmatch(v):
            raise PackError(f"--label takes key=value with a valid Kubernetes label key and value, got {p!r}")
        labels[k] = v
    return labels


def _header(raw: str) -> list[str]:
    lines = []
    for line in raw.split("\n"):
        if not line.startswith("#"):
            break
        if not line.startswith(DROP_HEADER):
            lines.append(line)
    return lines


def _dump(doc: dict[str, Any]) -> str:
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=1000)


def _scoped_event(ev: dict[str, Any], namespace: str | None, labels: dict[str, str] | None) -> dict[str, Any]:
    e = dict(ev)
    if labels is not None:
        e["pod_labels"] = dict(labels)
    if namespace is not None:
        e["namespace"] = namespace
    return e


def _replay(doc: dict[str, Any], ev: dict[str, Any]) -> str:
    try:
        return verdict(doc, ev)
    except (Unsupported, KeyError, TypeError, ValueError, AttributeError) as e:
        return f"error: {type(e).__name__}"


def build_policy(index: dict[str, Any], recipe: dict[str, Any], variant: str, namespace: str | None,
                 labels: dict[str, str], name_prefix: str = "", kprobe_multi_option: bool = True) -> dict[str, Any]:
    """One pack entry: the final text, the checks that ran, and the problems (empty when it may be written)."""
    v = recipe["variants"][variant]
    raw = (Path(index["_dir"]) / v["file"]).read_text(encoding="utf-8")
    doc = yaml.safe_load(raw)
    header = _header(raw)
    user_scope = bool(namespace or labels)
    if user_scope:
        md, spec = doc["metadata"], doc["spec"]
        md.pop("namespace", None)
        spec.pop("podSelector", None)
        doc["kind"] = "TracingPolicyNamespaced" if namespace else "TracingPolicy"
        if namespace:
            md["namespace"] = namespace
        if labels:
            doc["spec"] = {"podSelector": {"matchLabels": dict(labels)}, **spec}
        said = ", ".join(([f"namespace {namespace}"] if namespace else []) + ([f"pod labels " + ", ".join(f"{k}={x}" for k, x in labels.items())] if labels else []))
        header.insert(min(3, len(header)), f"# Scope set by tetrascribe-pack: {said}.")
    else:
        scope_ns, scope_labels = v.get("namespace"), v.get("pod_labels") or {}
        if scope_ns or scope_labels:
            said = ", ".join(([f"namespace {scope_ns}"] if scope_ns else []) + [f"{k}={x}" for k, x in scope_labels.items()])
            header.insert(min(3, len(header)), f"# Scope kept from the cookbook ({said}) is an example: set your own with "
                                                "tetrascribe-pack --namespace or --label.")
    if name_prefix:
        doc["metadata"]["name"] = f"{name_prefix}{doc['metadata']['name']}"
    problems: list[str] = []
    checks: list[str] = []
    name = doc["metadata"]["name"]
    if not isinstance(name, str) or len(name) > 63 or not DNS1123.match(name):
        problems.append(f"metadata.name {name!r} is not a DNS-1123 label of at most 63 characters (shorten --name-prefix)")

    # 1. the verifier, on the policy without spec.options
    body = "\n".join(header) + "\n" + _dump(doc)
    r, _, _ = verify_set_aside(body)
    if not (r.valid and r.lint_ok):
        errs = [f"{k}: {e}" for k in ("syntax", "schema", "catalog") for e in r.errors.get(k, [])] + list(r.lint_findings)
        problems.append("verifier: " + "; ".join(errs[:4]))
    else:
        checks.append("verifier: syntax, CRD schema, hook catalog and blast-radius lint pass")

    # 2. the recipe's labeled events, moved into the scope
    # cookbook events come from pods labeled app=web in namespace prod; the new scope replaces what it sets
    ev_ns, ev_labels = namespace, (dict(labels) if labels else None)
    want_hit = "block" if variant == "enforce" else "alert"
    wrong = []
    events = recipe_events(recipe)
    for ev, outcome, note in events:
        e = _scoped_event(ev, ev_ns, ev_labels)
        got = _replay(doc, e)
        want = want_hit if outcome == "hit" else "none"
        if got != want:
            wrong.append(f"{e['t']} {e['process']} {e.get('path') or e.get('daddr') or e.get('syscall')}: {got}, labeled {want} ({note})")
    if wrong:
        problems.append("replay: " + "; ".join(wrong[:3]))
    else:
        checks.append(f"replay: {len(events)} labeled events in the scope get their labeled verdicts "
                      f"({sum(o == 'hit' for _, o, _ in events)} {want_hit}, the rest none)")

    # 3. the first attack, outside the scope
    scoped = doc["kind"] == "TracingPolicyNamespaced" or (doc["spec"].get("podSelector") is not None)
    if scoped:
        first = next(e for e, o, _ in events if o == "hit")
        e = _scoped_event(first, OUTSIDE["namespace"], OUTSIDE["pod_labels"])
        got = _replay(doc, e)
        if got != "none":
            problems.append(f"replay: the first attack event outside the scope gives {got}, expected none")
        else:
            checks.append("replay: the first attack event outside the scope gives none")

    # the option that let Override on security_ hooks load in the kernel loop
    override_security = recipe["hook"].startswith("security_") and v.get("action") == "Override"
    option_added = False
    if override_security and kprobe_multi_option:
        doc["spec"]["options"] = [{"name": KPROBE_MULTI_OPTION, "value": "1"}]
        header.insert(min(4, len(header)), f"# spec.options {KPROBE_MULTI_OPTION}: Override on security_ hooks did not "
                                           "load under Tetragon's default kprobe_multi attachment in the TetraScribe kernel loop.")
        option_added = True
    text = "\n".join(header) + "\n" + _dump(doc)
    if option_added:
        r2, _, _ = verify_set_aside(text)
        if not (r2.syntax_ok and r2.schema_ok):
            problems.append("with spec.options: " + "; ".join(r2.errors.get("syntax", []) + r2.errors.get("schema", [])))
        else:
            checks.append("with spec.options: syntax and CRD schema pass")
    return {"recipe": recipe["id"], "variant": variant, "file": f"{recipe['id']}.{variant}.yaml", "name": name,
            "kind": doc["kind"], "namespace": doc["metadata"].get("namespace"),
            "pod_labels": (doc["spec"].get("podSelector") or {}).get("matchLabels") or {},
            "action": v.get("action"), "techniques": recipe["techniques"], "title": recipe["title"],
            "kprobe_multi_option": option_added, "checks": checks, "problems": problems, "text": text,
            "misses": recipe["misses"], "false_positives": recipe["false_positives"], "tune": recipe["tune"],
            "trigger": recipe["trigger"]}


def build_pack(index: dict[str, Any], chosen: list[dict[str, Any]], variant: str, namespace: str | None,
               labels: dict[str, str], name_prefix: str = "", kprobe_multi_option: bool = True) -> dict[str, Any]:
    if variant == "enforce" and not (namespace or labels):
        raise PackError("enforcement needs a scope: a namespace (--namespace), a pod label (--label), or both")
    if namespace is not None and (not DNS1123.match(namespace) or len(namespace) > 63):
        raise PackError(f"--namespace {namespace!r} is not a valid namespace name")
    if namespace == "kube-system" and variant == "enforce":
        raise PackError("enforcement in kube-system can stop the cluster's own components; the cookbook does not do it")
    entries, skipped = [], []
    for r in chosen:
        if variant not in r["variants"]:
            skipped.append({"recipe": r["id"], "why": f"no {variant} variant: {r.get('no_enforce_reason', '')}".strip()})
            continue
        if per_workload(r) and (namespace or labels) and not labels:
            skipped.append({"recipe": r["id"], "why": "its allowlist fits one workload only: name it with --label"})
            continue
        entries.append(build_policy(index, r, variant, namespace, labels, name_prefix, kprobe_multi_option))
    names = [e["name"] for e in entries]
    for n in sorted({n for n in names if names.count(n) > 1}):
        for e in entries:
            if e["name"] == n:
                e["problems"].append(f"two policies are named {n}")
    return {"schema_version": SCHEMA_VERSION, "tetragon": index.get("tetragon"), "variant": variant,
            "scope": {"namespace": namespace, "pod_labels": labels}, "policies": entries, "skipped": skipped,
            "ok": all(not e["problems"] for e in entries)}


def kustomization(pack: dict[str, Any], selection: str) -> str:
    lines = [f"# Built by tetrascribe-pack from the TetraScribe cookbook (Tetragon {pack['tetragon']}). {selection}",
             "# No namespace field on purpose: kustomize would also write it into cluster-scoped TracingPolicy objects,",
             "# where the API server drops it. Each TracingPolicyNamespaced file carries its own namespace.",
             "apiVersion: kustomize.config.k8s.io/v1beta1", "kind: Kustomization", "resources:"]
    return "\n".join(lines + [f"- {e['file']}" for e in pack["policies"]]) + "\n"


def readme(pack: dict[str, Any], selection: str) -> str:
    sc = pack["scope"]
    scope = ", ".join(([f"namespace {sc['namespace']}"] if sc["namespace"] else []) +
                      [f"pod label {k}={v}" for k, v in sc["pod_labels"].items()]) or "the cookbook's own scope for each recipe"
    out = [f"# Policy pack ({pack['variant']})", "", f"Built by `tetrascribe-pack` from the TetraScribe cookbook. {selection}",
           f"Scope: {scope}.", "", "Apply with `kubectl apply -k .` after reading what each policy misses below. "
           "Run the audit variant first if you build an enforce pack.", ""]
    for e in pack["policies"]:
        out += [f"## {e['file']}", "", f"{e['title']}. ATT&CK: {', '.join(e['techniques'])}. Action: {e['action'] or 'report only'}.",
                "", "Checked before writing:", *[f"- {c}" for c in e["checks"]], "", "Misses:", *[f"- {m}" for m in e["misses"]],
                "", "May fire on:", *[f"- {m}" for m in e["false_positives"]], "", f"Tune: {e['tune']}", "",
                f"Test it: `{e['trigger']}`", ""]
    if pack["skipped"]:
        out += ["## Not included", "", *[f"- {s['recipe']}: {s['why']}" for s in pack["skipped"]], ""]
    return "\n".join(out)


def write_pack(pack: dict[str, Any], out: Path, selection: str, force: bool = False) -> list[Path]:
    if out.exists() and not out.is_dir():
        raise PackError(f"{out} exists and is not a folder")
    try:
        if out.exists() and any(out.iterdir()) and not force:
            raise PackError(f"{out} is not empty; pick a new folder or pass --force")
        out.mkdir(parents=True, exist_ok=True)
        written = []
        for e in pack["policies"]:
            p = out / e["file"]
            p.write_text(e["text"], encoding="utf-8", newline="\n")
            written.append(p)
        for name, text in (("kustomization.yaml", kustomization(pack, selection)), ("README.md", readme(pack, selection)),
                           ("pack.json", json.dumps({**pack, "selection": selection,
                                                     "policies": [{k: v for k, v in e.items() if k != "text"} for e in pack["policies"]]},
                                                    indent=2, ensure_ascii=False) + "\n")):
            (out / name).write_text(text, encoding="utf-8", newline="\n")
            written.append(out / name)
    except OSError as e:
        raise PackError(f"cannot write the pack to {out}: {e.strerror or type(e).__name__}") from e
    return written


def list_recipes(index: dict[str, Any]) -> str:
    lines = [f"{len(index['recipes'])} recipes in the cookbook (Tetragon {index.get('tetragon')}, ATT&CK v{index['attack'].get('version')}):", ""]
    for r in index["recipes"]:
        lines.append(f"{r['id']:<28} {', '.join(r['techniques']):<22} {'/'.join(r['variants']):<14} {r['title']}")
        lines.append(f"{'':<28} tags: {', '.join(tags(r, index))}")
    lines += ["", "Tactics: " + ", ".join(sorted({t for r in index["recipes"] for t in recipe_tactics(r, index)})),
              "Tags: " + ", ".join(sorted({t for r in index["recipes"] for t in tags(r, index)}))]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tetrascribe-pack", description="Build a policy pack (a folder with kustomization.yaml) "
                                "from cookbook recipes, with your own scope. Every policy is verified and replayed first.",
                                epilog="Exit codes: 0 pack built, 1 a policy failed its checks (nothing written), "
                                       "2 bad arguments or nothing selected.")
    p.add_argument("--list", action="store_true", help="list recipes, techniques, tactics and tags, then exit")
    p.add_argument("--recipe", action="append", default=[], metavar="ID")
    p.add_argument("--technique", action="append", default=[], metavar="ID", help="e.g. T1611; a parent ID also selects sub-techniques")
    p.add_argument("--tactic", action="append", default=[], metavar="NAME", help='e.g. "Credential Access" or credential-access')
    p.add_argument("--tag", action="append", default=[], metavar="TAG", help="file, exec, network, syscall, a hook, a tactic slug, ...")
    p.add_argument("--all", action="store_true", help="every recipe")
    p.add_argument("--variant", choices=("audit", "enforce"), default="audit")
    p.add_argument("--namespace", "-n", help="make every policy a TracingPolicyNamespaced in this namespace")
    p.add_argument("--label", "-l", action="append", default=[], metavar="KEY=VALUE", help="pod label to select (repeatable)")
    p.add_argument("--name-prefix", default="", help="prefix for metadata.name, e.g. team-a-")
    p.add_argument("--no-kprobe-multi-option", action="store_true",
                   help=f"do not add spec.options {KPROBE_MULTI_OPTION} to Override policies on security_ hooks")
    out = p.add_mutually_exclusive_group()
    out.add_argument("--out", type=Path, help="write the pack folder here")
    out.add_argument("--stdout", action="store_true", help="print the policies as one YAML stream (for kubectl apply -f -)")
    p.add_argument("--force", action="store_true", help="write into a folder that is not empty")
    p.add_argument("--cookbook", help="cookbook folder with index.json")
    p.add_argument("--json", action="store_true", help="print the pack report as JSON")
    a = p.parse_args(argv)
    for st in (sys.stdout, sys.stderr):
        if hasattr(st, "reconfigure"):
            st.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        index = load_index(a.cookbook)
        if a.list:
            sys.stdout.write(list_recipes(index))
            return 0
        chosen = index["recipes"] if a.all else select(index, a.recipe, a.technique, a.tactic, a.tag)
        if not chosen:
            raise PackError("no recipe matches that selection; see tetrascribe-pack --list")
        labels = parse_labels(a.label)
        pack = build_pack(index, chosen, a.variant, a.namespace, labels, a.name_prefix, not a.no_kprobe_multi_option)
        if not pack["policies"]:
            raise PackError("every selected recipe was skipped: " + "; ".join(f"{s['recipe']}: {s['why']}" for s in pack["skipped"]))
    except (PackError, CookbookError) as e:
        print(f"tetrascribe-pack: {e}", file=sys.stderr)
        return 2
    selection = "Selection: " + ("every recipe" if a.all else "; ".join(
        f"{k} {', '.join(v)}" for k, v in (("recipe", a.recipe), ("technique", a.technique), ("tactic", a.tactic), ("tag", a.tag)) if v)) + "."
    for s in pack["skipped"]:
        print(f"skipped {s['recipe']}: {s['why']}", file=sys.stderr)
    if not pack["ok"]:
        for e in pack["policies"]:
            for prob in e["problems"]:
                print(f"FAILED {e['file']}: {prob}", file=sys.stderr)
        print("Nothing was written.", file=sys.stderr)
        if a.json:
            print(json.dumps({**pack, "written": []}, indent=2, ensure_ascii=False))
        return 1
    written: list[Path] = []
    if a.out:
        try:
            written = write_pack(pack, a.out, selection, a.force)
        except PackError as e:
            print(f"tetrascribe-pack: {e}", file=sys.stderr)
            return 2
    if a.json:
        print(json.dumps({**pack, "policies": [{k: v for k, v in e.items() if k != "text"} for e in pack["policies"]],
                          "written": [w.as_posix() for w in written]}, indent=2, ensure_ascii=False))
    elif a.stdout:
        sys.stdout.write("---\n".join(e["text"] for e in pack["policies"]))
    else:
        for e in pack["policies"]:
            print(f"{e['file']}: {e['kind']}" + (f" in {e['namespace']}" if e["namespace"] else "") +
                  (" with " + ",".join(f"{k}={v}" for k, v in e["pod_labels"].items()) if e["pod_labels"] else "") +
                  f", {len(e['checks'])} checks passed")
        if a.out:
            print(f"wrote {len(pack['policies'])} policies, kustomization.yaml, pack.json and README.md to {a.out.as_posix()}")
        else:
            print("Nothing written: pass --out DIR or --stdout.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
