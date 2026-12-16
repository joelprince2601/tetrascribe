"""Which MITRE ATT&CK techniques a folder of TracingPolicies covers, measured against the TetraScribe cookbook.

  tetrascribe-coverage policies/
  tetrascribe-coverage policies/ more/ --format html --out coverage.html
  tetrascribe-coverage policies/ --format json --min-covered 10     # exit 1 below 10 covered techniques

The technique list, names and tactics come from cookbook/index.json (ATT&CK version and check date are in that file).
Each cookbook recipe maps to one or more techniques and carries hand-labeled events: attacks it must catch ("hit"),
benign events ("ok") and attacks it is known to miss ("gap"). scripts/build_cookbook.py builds and gates them.

Matching rule (what "covered" means here, and nothing more):
1. A policy is counted only if it passes the verifier's syntax, CRD schema and hook catalog layers (spec.options is set
   aside first, as tetrascribe-explain does). Policies that fail are listed with the reason and count for nothing.
2. Scope is removed before matching: the podSelector and the namespace are dropped, so the question is "would this
   policy see the behavior somewhere", not "in which workload". Each match reports the policy's own scope.
3. Every "hit" event of a recipe is replayed through the simulator (tetrascribe.verify.simulate, the policy language,
   not the kernel). The policy covers the recipe when it fires (alert or block) on all of them, and covers it partially
   when it fires on some. An event the simulator cannot model for this policy counts as not fired.
4. A technique's status is the best over every (policy, recipe) pair for the recipes mapped to it: blocked (every hit
   event blocked), detected (every hit event fires, not all blocked), partial, declared, uncovered.
5. declared: a policy that the CRD schema accepts may list techniques in the annotation tetrascribe.io/attack
   (for example "T1611, T1053.003"). That is a claim, not a test; it is shown apart and never counts as covered.

"Uncovered" means: no counted policy fires on the cookbook's attack events for that technique. It says nothing about
techniques outside the cookbook's table, and a covered technique can still be evaded (each recipe lists its "gap"
events; the JSON report counts how many of them a policy also catches).
"""
from __future__ import annotations

import argparse
import copy
import html
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Iterable

from .explain import InputError, clean, md_cell, read_text, split_policies, verify_set_aside
from .verify.simulate import Unsupported, verdict

SCHEMA_VERSION = 1
COOKBOOK_ENV = "TETRASCRIBE_COOKBOOK"
ANNOTATION = "tetrascribe.io/attack"
STATUSES = ("blocked", "detected", "partial", "declared", "uncovered")  # best first
RANK = {s: i for i, s in enumerate(STATUSES)}
STATUS_TEXT = {
    "blocked": "every attack event of a recipe is blocked",
    "detected": "every attack event of a recipe fires an alert or a block",
    "partial": "some attack events of a recipe fire",
    "declared": "a policy claims it in the tetrascribe.io/attack annotation (not tested)",
    "uncovered": "no counted policy fires on the recipe's attack events",
}
# The workload every cookbook event comes from (scripts/build_cookbook.py, ev()); index.json does not repeat it.
EVENT_LABELS = {"app": "web"}
EVENT_NAMESPACE = "prod"
TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")
YAML_SUFFIXES = (".yaml", ".yml")
SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
MATCHING_RULE = (
    "A policy that passes syntax, CRD schema and hook catalog is replayed, with its podSelector and namespace removed, "
    "against each cookbook recipe's labeled attack events (simulator, not the kernel). It covers a recipe when it fires "
    "on all of them (blocked if it blocks all), partially when on some. A technique takes the best status over the "
    "recipes mapped to it. Annotation claims (tetrascribe.io/attack) are shown as declared and never count as covered.")


class CookbookError(Exception):
    """The cookbook (index.json) cannot be found or read."""


# ---------------------------------------------------------------- cookbook

def cookbook_dir(explicit: str | Path | None = None) -> Path:
    """The cookbook folder: --cookbook, else $TETRASCRIBE_COOKBOOK, else the repository's cookbook/, else ./cookbook."""
    # a folder the person named is the only one tried: falling back to another cookbook would hide the mistake
    named = explicit or os.environ.get(COOKBOOK_ENV)
    if named:
        if (Path(named) / "index.json").is_file():
            return Path(named)
        said = "--cookbook" if explicit else f"${COOKBOOK_ENV}"
        raise CookbookError(f"{said} {named} has no index.json")
    here = Path(__file__).resolve()
    candidates = [here.parents[2] / "cookbook", Path.cwd() / "cookbook"]
    for c in candidates:
        if (c / "index.json").is_file():
            return c
    raise CookbookError("cannot find the cookbook: pass --cookbook DIR or set " + COOKBOOK_ENV +
                        " (looked in " + ", ".join(str(c) for c in candidates) + ")")


def load_index(folder: str | Path | None = None) -> dict[str, Any]:
    d = cookbook_dir(folder)
    try:
        index = json.loads((d / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise CookbookError(f"cannot read {d / 'index.json'}: {e}") from e
    if not isinstance(index, dict) or not isinstance(index.get("recipes"), list) or "attack" not in index:
        raise CookbookError(f"{d / 'index.json'} is not a cookbook index")
    index["_dir"] = str(d)
    return index


def tactic_order(index: dict[str, Any]) -> list[str]:
    """Tactics in the cookbook's order (recipes are sorted by tactic), then any other tactic a technique has."""
    order = list(dict.fromkeys(r["tactic"] for r in index["recipes"]))
    for t in index["attack"]["techniques"].values():
        order += [x for x in t["tactics"] if x not in order]
    return order


def row_event(row: dict[str, Any]) -> dict[str, Any]:
    """A replay row of index.json as a simulator event, in the workload the cookbook's events come from."""
    e: dict[str, Any] = {"t": row["event"], "process": row["process"], "pod_labels": dict(EVENT_LABELS),
                         "namespace": EVENT_NAMESPACE}
    target = str(row["target"])
    if row["event"] == "connect":
        host, port = target.rsplit(":", 1)
        e.update(daddr=host.removeprefix("[").removesuffix("]"), dport=int(port))
    elif row["event"] == "syscall":
        e["syscall"] = target
    else:
        e["path"] = target
    return e


def recipe_events(recipe: dict[str, Any]) -> list[tuple[dict[str, Any], str, str]]:
    """(event, outcome, note) for each labeled event of a recipe, from its audit variant (every recipe has one)."""
    rows = recipe["variants"]["audit"]["replay"]
    return [(row_event(r), r["outcome"], r.get("note", "")) for r in rows]


# ---------------------------------------------------------------- policies

def unscoped(doc: dict[str, Any]) -> dict[str, Any]:
    """The policy with its podSelector and namespace removed: it applies to every process."""
    d = copy.deepcopy(doc)
    d["kind"] = "TracingPolicy"
    if isinstance(d.get("metadata"), dict):
        d["metadata"].pop("namespace", None)
    if isinstance(d.get("spec"), dict):
        d["spec"].pop("podSelector", None)
    return d


def _verdict(doc: dict[str, Any], ev: dict[str, Any]) -> str:
    try:
        return verdict(doc, ev)
    except (Unsupported, KeyError, TypeError, ValueError, AttributeError):
        return "untestable"


def declared_techniques(doc: dict[str, Any] | None) -> list[str]:
    md = doc.get("metadata") if isinstance(doc, dict) else None
    ann = md.get("annotations") if isinstance(md, dict) else None
    raw = ann.get(ANNOTATION) if isinstance(ann, dict) else None
    return list(dict.fromkeys(TECHNIQUE_ID.findall(raw))) if isinstance(raw, str) else []


def match_recipes(doc: dict[str, Any], recipes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every recipe the policy fires on, with how many attack events fired and how many known gaps it also catches."""
    u = unscoped(doc)
    out = []
    for r in recipes:
        evs = recipe_events(r)
        hits = [_verdict(u, e) for e, outcome, _ in evs if outcome == "hit"]
        fired = sum(v in ("alert", "block") for v in hits)
        if not fired:
            continue
        gaps = [_verdict(u, e) for e, outcome, _ in evs if outcome == "gap"]
        benign = [_verdict(u, e) for e, outcome, _ in evs if outcome == "ok"]
        if fired < len(hits):
            status = "partial"
        else:
            status = "blocked" if all(v == "block" for v in hits) else "detected"
        out.append({"recipe": r["id"], "title": r["title"], "techniques": list(r["techniques"]), "status": status,
                    "fired": fired, "of": len(hits), "untestable": hits.count("untestable"),
                    "gap_events_fired": sum(v in ("alert", "block") for v in gaps), "gap_events": len(gaps),
                    "benign_events_fired": sum(v in ("alert", "block") for v in benign), "benign_events": len(benign)})
    return out


def _scope_text(doc: dict[str, Any]) -> str:
    from . import readback

    try:
        return readback.scope(doc)
    except Exception:  # noqa: BLE001 - a podSelector shape the read-back does not cover
        return "a podSelector the read-back does not cover"


def assess_policy(text: str, label: str, recipes: list[dict[str, Any]], known: set[str]) -> dict[str, Any]:
    r, written, opts = verify_set_aside(text)
    doc = r.doc if isinstance(r.doc, dict) else None
    md = doc.get("metadata") if doc and isinstance(doc.get("metadata"), dict) else {}
    out: dict[str, Any] = {"source": label, "name": md.get("name"), "kind": doc.get("kind") if doc else None,
                           "counted": False, "why_not": None, "scope": None, "matches": [], "declared": [],
                           "options_set_aside": opts}
    if r.refusal:
        out["why_not"] = "a refusal, not a policy"
        return out
    if r.syntax_ok and r.schema_ok:
        claimed = declared_techniques(written)
        out["declared"] = [t for t in claimed if t in known]
        out["declared_unknown"] = [t for t in claimed if t not in known]
    if not r.valid:
        failed = [name for name, ok in (("syntax", r.syntax_ok), ("CRD schema", r.schema_ok), ("hook catalog", r.catalog_ok)) if not ok]
        first = next((e for k in ("syntax", "schema", "catalog") for e in r.errors.get(k, [])), "")
        out["why_not"] = f"fails {', '.join(failed)}" + (f": {first}" if first else "")
        return out
    out["counted"] = True
    out["scope"] = _scope_text(doc)
    out["matches"] = match_recipes(doc, recipes)
    return out


def iter_policy_files(paths: Iterable[str]) -> tuple[list[Path], list[str]]:
    """YAML files under each path (a file is taken as given), sorted, and the paths that do not exist."""
    files: list[Path] = []
    missing = []
    for p in paths:
        path = Path(p)
        if path.is_file():
            files.append(path)
        elif path.is_dir():
            for folder, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                files += [Path(folder) / n for n in sorted(names) if n.endswith(YAML_SUFFIXES)]
        else:
            missing.append(p)
    return list(dict.fromkeys(files)), missing


def _looks_like_policy(text: str) -> bool:
    return "TracingPolic" in text or "CANNOT_GENERATE" in text


def coverage_from_texts(texts: list[tuple[str, str]], index: dict[str, Any]) -> dict[str, Any]:
    """The report for (label, text) pairs: one label per file; a file may hold several policies."""
    techniques = index["attack"]["techniques"]
    known = set(techniques)
    recipes = index["recipes"]
    policies, skipped = [], []
    for label, text in texts:
        if not _looks_like_policy(text):
            skipped.append(f"{label}: no TracingPolicy in it")
            continue
        parts, notes = split_policies(text, label=label)
        skipped += notes
        policies += [assess_policy(p["text"], p["label"], recipes, known) for p in parts]

    by_tech: dict[str, dict[str, Any]] = {t: {"status": "uncovered", "by": []} for t in techniques}
    for pol in policies:
        for m in pol["matches"]:
            for t in m["techniques"]:
                if t not in by_tech:
                    continue
                by_tech[t]["by"].append({"policy": pol["name"], "source": pol["source"], "recipe": m["recipe"],
                                         "status": m["status"], "fired": m["fired"], "of": m["of"], "scope": pol["scope"]})
                if RANK[m["status"]] < RANK[by_tech[t]["status"]]:
                    by_tech[t]["status"] = m["status"]
        for t in pol["declared"]:
            by_tech[t]["by"].append({"policy": pol["name"], "source": pol["source"], "recipe": None, "status": "declared",
                                     "fired": None, "of": None, "scope": pol["scope"]})
            if RANK["declared"] < RANK[by_tech[t]["status"]]:
                by_tech[t]["status"] = "declared"
    recipes_for = {t: [r["id"] for r in recipes if t in r["techniques"]] for t in techniques}
    tactics = []
    for tactic in tactic_order(index):
        rows = []
        for t in sorted(techniques):
            if tactic not in techniques[t]["tactics"]:
                continue
            rows.append({"id": t, "name": techniques[t]["name"], "url": techniques[t]["url"],
                         "status": by_tech[t]["status"], "recipes": recipes_for[t],
                         "by": sorted(by_tech[t]["by"], key=lambda b: (RANK[b["status"]], str(b["policy"])))})
        rows.sort(key=lambda x: (RANK[x["status"]], x["id"]))
        covered = sum(x["status"] in ("blocked", "detected") for x in rows)
        tactics.append({"tactic": tactic, "techniques": rows, "covered": covered, "total": len(rows)})
    counts = {s: sum(v["status"] == s for v in by_tech.values()) for s in STATUSES}
    return {
        "schema_version": SCHEMA_VERSION,
        "matching_rule": MATCHING_RULE,
        "attack": {"version": index["attack"].get("version"), "checked": index["attack"].get("checked")},
        "cookbook": {"recipes": len(recipes), "techniques": len(techniques), "tetragon": index.get("tetragon")},
        "summary": {"techniques": len(techniques), **counts, "covered": counts["blocked"] + counts["detected"],
                    "policies": len(policies), "policies_counted": sum(p["counted"] for p in policies)},
        "tactics": tactics,
        "policies": policies,
        "skipped": skipped,
    }


def coverage(paths: list[str], cookbook: str | None = None) -> dict[str, Any]:
    index = load_index(cookbook)
    files, missing = iter_policy_files(paths)
    texts, problems = [], [f"{m}: no such file or directory" for m in missing]
    for f in files:
        try:
            texts.append((f.as_posix(), read_text(str(f))))
        except InputError as e:
            problems.append(str(e))
    rep = coverage_from_texts(texts, index)
    rep["skipped"] = problems + rep["skipped"]
    rep["files"] = len(files)
    return rep


# ---------------------------------------------------------------- output

MARK = {"blocked": "blocked", "detected": "detected", "partial": "partial", "declared": "declared", "uncovered": "-"}


def _match_word(m: dict[str, Any]) -> str:
    """One match in words, with the benign events it also fires on: a policy that fires on everything covers everything."""
    s = f"{m['recipe']} ({m['status']} {m['fired']}/{m['of']}"
    if m["benign_events_fired"]:
        s += f", also fires on {m['benign_events_fired']} of {m['benign_events']} benign events"
    return s + ")"


def _who(b: dict[str, Any]) -> str:
    if b["status"] == "declared":
        return f"{b['policy']} (declared in the annotation, not tested)"
    return f"{b['policy']} via recipe {b['recipe']}, {b['fired']} of {b['of']} attack events"


def to_text(rep: dict[str, Any]) -> str:
    s = rep["summary"]
    out = [f"ATT&CK coverage: {s['policies_counted']} of {s['policies']} policies counted, against the "
           f"{s['techniques']} techniques of the TetraScribe cookbook (ATT&CK v{rep['attack']['version']}).",
           f"Matching rule: {rep['matching_rule']}", ""]
    for tac in rep["tactics"]:
        out.append(f"{tac['tactic']}: {tac['covered']} of {tac['total']} techniques detected or blocked")
        for t in tac["techniques"]:
            line = f"  {MARK[t['status']]:<9} {t['id']:<10} {t['name']}"
            if t["by"]:
                line += f"   <- {_who(t['by'][0])}" + (f" (+{len(t['by']) - 1} more)" if len(t["by"]) > 1 else "")
            out.append(clean(line))
        out.append("")
    out.append(f"Totals: {s['techniques']} techniques: {s['blocked']} blocked, {s['detected']} detected, "
               f"{s['partial']} partial, {s['declared']} declared, {s['uncovered']} uncovered.")
    out.append("")
    out.append("Policies:")
    for p in rep["policies"]:
        if p["counted"]:
            what = ", ".join(_match_word(m) for m in p["matches"]) or "no recipe"
            out.append(clean(f"  {p['source']}: counted, {p['scope']}; matches {what}"))
        else:
            out.append(clean(f"  {p['source']}: not counted, {p['why_not']}"))
        if p["declared"]:
            out.append(clean(f"      declares {', '.join(p['declared'])}"))
    out += [clean(f"skipped: {x}") for x in rep["skipped"]]
    return "\n".join(out).rstrip() + "\n"


def to_markdown(rep: dict[str, Any]) -> str:
    s = rep["summary"]
    out = ["## ATT&CK coverage", "",
           f"{s['covered']} of {s['techniques']} cookbook techniques detected or blocked ({s['blocked']} blocked, "
           f"{s['detected']} detected, {s['partial']} partial, {s['declared']} declared, {s['uncovered']} uncovered), "
           f"from {s['policies_counted']} counted of {s['policies']} policies. ATT&CK v{rep['attack']['version']}.", "",
           f"**Matching rule.** {md_cell(rep['matching_rule'])}", ""]
    for tac in rep["tactics"]:
        out += [f"### {md_cell(tac['tactic'])}: {tac['covered']} of {tac['total']}", "",
                "| status | technique | name | by |", "|---|---|---|---|"]
        for t in tac["techniques"]:
            by = "; ".join(_who(b) for b in t["by"][:3]) + (f"; +{len(t['by']) - 3} more" if len(t["by"]) > 3 else "")
            out.append(f"| {t['status']} | [{t['id']}]({t['url']}) | {md_cell(t['name'])} | {md_cell(by)} |")
        out.append("")
    out += ["### Policies", "", "| policy | counted | scope or reason | recipes matched |", "|---|---|---|---|"]
    for p in rep["policies"]:
        what = ", ".join(_match_word(m) for m in p["matches"])
        out.append(f"| {md_cell(p['source'])} | {'yes' if p['counted'] else 'no'} | "
                   f"{md_cell(p['scope'] if p['counted'] else p['why_not'])} | {md_cell(what)} |")
    out += [""] + [f"- skipped: {md_cell(x)}" for x in rep["skipped"]]
    return "\n".join(out).rstrip() + "\n"


CSS = """
.viz-root{color-scheme:light;--surface-1:#ffffff;--page:#f9f9f9;--ink:#191919;--ink-2:#666666;--hair:#e7e7e7;
--ring:rgba(11,11,11,.10);--s-declared:#84b9f3;--s-partial:#338ced;--s-detected:#1b64be;--s-blocked:#0e3d7e;
--t-declared:#0b0b0b;--t-partial:#0b0b0b;--t-detected:#ffffff;--t-blocked:#ffffff;--s-uncovered:#ffffff;--t-uncovered:#666666}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) .viz-root{color-scheme:dark;--surface-1:#191919;
--page:#0b0b0b;--ink:#efefef;--ink-2:#9c9c9c;--hair:#303030;--ring:rgba(255,255,255,.10);--s-declared:#1757ac;
--s-partial:#257de0;--s-detected:#6aabf1;--s-blocked:#b6d5f8;--t-declared:#ffffff;--t-partial:#0b0b0b;
--t-detected:#0b0b0b;--t-blocked:#0b0b0b;--s-uncovered:#191919;--t-uncovered:#9c9c9c}}
:root[data-theme="dark"] .viz-root{color-scheme:dark;--surface-1:#191919;--page:#0b0b0b;--ink:#efefef;--ink-2:#9c9c9c;
--hair:#303030;--ring:rgba(255,255,255,.10);--s-declared:#1757ac;--s-partial:#257de0;--s-detected:#6aabf1;
--s-blocked:#b6d5f8;--t-declared:#ffffff;--t-partial:#0b0b0b;--t-detected:#0b0b0b;--t-blocked:#0b0b0b;
--s-uncovered:#191919;--t-uncovered:#9c9c9c}
html,body{margin:0}
.viz-root{background:var(--page);color:var(--ink);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;padding:24px;min-height:100vh;box-sizing:border-box}
h1{font-size:20px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}
.sub{color:var(--ink-2);max-width:72em;margin:0 0 12px}
.legend{display:flex;flex-wrap:wrap;gap:8px 16px;margin:12px 0 20px;padding:0;list-style:none;color:var(--ink-2);font-size:13px}
.legend li{display:flex;align-items:center;gap:6px}
.sw{width:14px;height:14px;border-radius:4px;box-shadow:inset 0 0 0 1px var(--ring)}
.grid{display:grid;grid-template-columns:repeat(var(--cols),minmax(124px,1fr));gap:2px;overflow-x:auto;
background:var(--surface-1);padding:12px;border-radius:8px;box-shadow:0 0 0 1px var(--ring)}
.col{display:flex;flex-direction:column;gap:2px;min-width:0}
.col h3{font-size:12px;font-weight:600;margin:0 0 6px;padding:0 2px;min-height:4.4em}
.col h3 span{display:block;color:var(--ink-2);font-weight:400;font-variant-numeric:tabular-nums}
.cell{display:block;border-radius:4px;padding:6px 8px;text-decoration:none;font-size:12px;line-height:1.3;overflow-wrap:anywhere;
box-shadow:inset 0 0 0 1px var(--ring)}
.cell:hover,.cell:focus-visible{outline:2px solid var(--ink);outline-offset:1px}
.cell b{display:block;font-variant-numeric:tabular-nums}
.cell i{font-style:normal;display:block;font-size:11px;text-transform:uppercase;letter-spacing:.04em;margin-top:2px}
.st-blocked{background:var(--s-blocked);color:var(--t-blocked)}.st-detected{background:var(--s-detected);color:var(--t-detected)}
.st-partial{background:var(--s-partial);color:var(--t-partial)}.st-declared{background:var(--s-declared);color:var(--t-declared)}
.st-uncovered{background:var(--s-uncovered);color:var(--t-uncovered)}
table{border-collapse:collapse;width:100%;background:var(--surface-1);font-size:13px}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--hair);vertical-align:top;overflow-wrap:break-word}
.table-wrap{overflow-x:auto;max-width:100%;border-radius:8px}
.table-wrap table{min-width:40em}
.table-wrap:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
th{color:var(--ink-2);font-weight:600}td.num{font-variant-numeric:tabular-nums}
a{color:inherit}
@media (forced-colors:active){.cell{border:1px solid CanvasText}}
"""


def _e(s: Any) -> str:
    return html.escape(clean(s), quote=True)


def to_html(rep: dict[str, Any]) -> str:
    s = rep["summary"]
    cols = []
    for tac in rep["tactics"]:
        cells = []
        for t in tac["techniques"]:
            tip = f"{t['id']} {t['name']}: {t['status']}. " + ("; ".join(_who(b) for b in t["by"]) or
                                                               "No counted policy fires on the cookbook's attack events.")
            cells.append(f'<a class="cell st-{t["status"]}" href="{_e(t["url"])}" title="{_e(tip)}">'
                         f'<b>{_e(t["id"])}</b>{_e(t["name"])}<i>{t["status"]}</i></a>')
        cols.append(f'<section class="col" aria-label="{_e(tac["tactic"])}"><h3>{_e(tac["tactic"])}'
                    f'<span>{tac["covered"]} of {tac["total"]} covered</span></h3>{"".join(cells)}</section>')
    legend = "".join(f'<li><span class="sw st-{st}"></span>{st}: {_e(STATUS_TEXT[st])}</li>' for st in STATUSES)
    rows = []
    for tac in rep["tactics"]:
        for t in tac["techniques"]:
            by = "<br>".join(_e(_who(b)) for b in t["by"]) or "&nbsp;"
            rows.append(f'<tr><td>{_e(tac["tactic"])}</td><td><a href="{_e(t["url"])}">{_e(t["id"])}</a></td>'
                        f'<td>{_e(t["name"])}</td><td>{t["status"]}</td><td>{by}</td></tr>')
    prow = []
    for p in rep["policies"]:
        what = "<br>".join(_e(f"{_match_word(m)}; {m['gap_events_fired']} of {m['gap_events']} known gaps also caught")
                           for m in p["matches"])
        prow.append(f'<tr><td>{_e(p["source"])}</td><td>{"yes" if p["counted"] else "no"}</td>'
                    f'<td>{_e(p["scope"] if p["counted"] else p["why_not"])}</td><td>{what or "&nbsp;"}</td></tr>')
    skipped = "".join(f"<li>{_e(x)}</li>" for x in rep["skipped"])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ATT&amp;CK coverage: {s['covered']} of {s['techniques']} techniques</title><style>{CSS}</style></head>
<body><main class="viz-root">
<h1>ATT&amp;CK coverage: {s['covered']} of {s['techniques']} cookbook techniques detected or blocked</h1>
<p class="sub">{s['blocked']} blocked, {s['detected']} detected, {s['partial']} partial, {s['declared']} declared,
{s['uncovered']} uncovered. {s['policies_counted']} of {s['policies']} policies counted. Techniques and tactics from the
TetraScribe cookbook (MITRE ATT&amp;CK v{_e(rep['attack']['version'])}, checked {_e(rep['attack']['checked'])}); a technique
appears under every tactic it belongs to.</p>
<p class="sub"><strong>Matching rule.</strong> {_e(rep['matching_rule'])} Results come from a simulator of the policy
language, not a kernel.</p>
<ul class="legend" aria-label="Legend">{legend}</ul>
<div class="grid" style="--cols:{len(cols)}">{''.join(cols)}</div>
<h2>Table view</h2>
<div class="table-wrap" role="region" aria-label="Table view" tabindex="0"><table><thead><tr><th>tactic</th><th>technique</th><th>name</th><th>status</th><th>by</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>
<h2>Policies</h2>
<div class="table-wrap" role="region" aria-label="Policies" tabindex="0"><table><thead><tr><th>policy</th><th>counted</th><th>scope, or why not counted</th><th>recipes matched</th></tr></thead>
<tbody>{''.join(prow)}</tbody></table></div>
{f'<h2>Skipped</h2><ul>{skipped}</ul>' if skipped else ''}
</main></body></html>
"""


def render(rep: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(rep, indent=2, ensure_ascii=False) + "\n"
    return {"markdown": to_markdown, "html": to_html}.get(fmt, to_text)(rep)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tetrascribe-coverage", description="Map TracingPolicies to MITRE ATT&CK techniques "
                                "through the TetraScribe cookbook's labeled attack events. " + MATCHING_RULE,
                                epilog="Exit codes: 0 report written (and --min-covered met), 1 fewer covered techniques "
                                       "than --min-covered, 2 bad arguments, no cookbook, or --out cannot be written.")
    p.add_argument("paths", nargs="+", help="policy files or folders (searched for .yaml and .yml)")
    p.add_argument("--format", "-o", choices=("text", "markdown", "json", "html"), default="text")
    p.add_argument("--out", type=Path, help="write the report here instead of standard output")
    p.add_argument("--cookbook", help=f"cookbook folder with index.json (default: ${COOKBOOK_ENV}, then the repository's)")
    p.add_argument("--min-covered", type=int, metavar="N", help="exit 1 if fewer than N techniques are detected or blocked")
    a = p.parse_args(argv)
    for st in (sys.stdout, sys.stderr):
        if hasattr(st, "reconfigure"):
            st.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        rep = coverage(a.paths, a.cookbook)
    except CookbookError as e:
        print(f"tetrascribe-coverage: {e}", file=sys.stderr)
        return 2
    text = render(rep, a.format)
    if a.out:
        try:
            a.out.parent.mkdir(parents=True, exist_ok=True)
            a.out.write_text(text, encoding="utf-8", newline="\n")
        except OSError as e:
            print(f"tetrascribe-coverage: cannot write {a.out.as_posix()}: {e.strerror or type(e).__name__}", file=sys.stderr)
            return 2
        s = rep["summary"]
        print(f"wrote {a.out.as_posix()}: {s['covered']} of {s['techniques']} techniques detected or blocked", file=sys.stderr)
    else:
        sys.stdout.write(text)
    if a.min_covered is not None and rep["summary"]["covered"] < a.min_covered:
        print(f"tetrascribe-coverage: {rep['summary']['covered']} techniques covered, fewer than --min-covered "
              f"{a.min_covered}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
