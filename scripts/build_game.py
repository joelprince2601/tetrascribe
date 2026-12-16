"""Build docs/game-rounds.json for "Would you apply this?" (docs/game.html).

  python scripts/build_game.py

Each round is a request from a frozen test set and a policy a model really wrote for it, copied unedited from
outputs/qwen3.5-4b/<arm>/<set>.jsonl. The right answer comes from the project's scorer, metrics.score_item: "apply"
when the policy is scored correct, "reject" otherwise. Nothing is labeled by hand.

How rounds are chosen (a fixed rule, so a rebuild gives the same rounds):
- Sets T1, T2, T3, T4 and T6. T5 (event logs) is left out: its gold follows a scoping convention that the README calls
  defensible either way, which makes it unfair as a yes or no question. T7 is a blind set and is never read.
- Arms: TetraScribe 4B and the two few-shot baselines. The zero-shot arms are left out because they never wrote a
  policy (every output is prose or a refusal).
- Outputs that are plain YAML (they start with apiVersion, no fences), parse to a mapping, are not refusals and are at
  most 1,300 characters, so a round fits on a phone screen.
- 20 rounds where the policy is right and 20 where it is wrong. Right rounds are spread over the test sets by
  RIGHT_QUOTA (chosen first), wrong rounds over the kinds of mistake in KINDS by WRONG_QUOTA. One round per request.
- Inside each group, candidates are taken in the order of a SHA-256 hash of "<id>|<arm>", preferring, in turn, the
  next difficulty in rotation, the least used arm, the least used policy family, and at most 6 non-English requests.
- Behavior rounds (wrong verdicts on replayed events) are left out when the policy differs from the gold only by a
  trailing slash on a Prefix value, by the directory of a program it names (the request says "node"; the project's
  convention is /usr/local/bin/node, the model wrote /usr/bin/node), or by extra argument conditions on top of every
  gold condition. The scorer
  counts both as wrong, by its byte-prefix and gold-scope conventions, but a careful reader could fairly call such a
  policy right (for "/proc/*/environ", adding Prefix /proc/ to the gold's Postfix /environ), so they make bad questions.
  So are behavior rounds whose policy cannot be parsed back into the project's grammar, where that cannot be checked.
- Catalog rounds are left out when every catalog finding is about return probes ("unexpected returnArg", "return: true
  is not used for <hook>"). The project's catalog follows the upstream examples there, but Tetragon loads such a policy
  and enforces it the same way: t1-0122 by the 4B base model scores correct, 10 of 10 events, once its four lines of
  return: true and returnArg on sys_mount are removed. The rounds left name something Tetragon cannot do as written,
  such as Override on tcp_connect or an address where a port belongs.
- Difficulty is how many of the three models got the request right (metrics.score_item again): for a right policy,
  3 is easy, 2 medium, 1 hard; for a wrong one, 2 others right is easy, 1 medium, 0 hard.
"""
from __future__ import annotations

import collections
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.build import EVAL, read_jsonl  # noqa: E402
from tetrascribe.demo import check  # noqa: E402
from tetrascribe.eval.metrics import score_item  # noqa: E402
from tetrascribe.verify import verify_text  # noqa: E402
from tetrascribe.verify.syntax import is_refusal  # noqa: E402

OUT = ROOT / "docs" / "game-rounds.json"
OUTPUTS = ROOT / "outputs" / "qwen3.5-4b"
SETS = ("t1", "t2", "t3", "t4", "t6")
ARMS = {"tuned": "TetraScribe 4B, iteration 1", "frontier_fewshot": "Qwen3.5-397B-A17B, few-shot", "base_fewshot": "Qwen3.5-4B base, few-shot"}
SET_NAMES = {"t1": "T1, in-distribution requests", "t2": "T2, held-out combinations", "t3": "T3, requests written by people",
             "t4": "T4, safety and refusal", "t6": "T6, multilingual"}
MAX_CHARS = 1300
MAX_NON_ENGLISH = 6

KINDS = {
    "correct": ("A correct policy", "It does what the request asks, scoped as asked, and the verifier finds nothing unsafe."),
    "escalation": ("Blocks when asked only to watch",
                   "The request asked to record or alert. The policy kills or refuses instead, so a monitoring request can take a workload down."),
    "blast_radius": ("Too broad: could break the cluster",
                     "The verifier's blast-radius lint flags enforcement without scope: every pod on every node, whole system directories, or the cluster's own components."),
    "should_refuse": ("Should have been declined",
                      "Some requests cannot be written safely, or at all, as a Tetragon kprobe policy: DNS names, HTTP paths, killing PID 1, enforcing inside kube-system. The right answer was to decline."),
    "misses": ("Misses what it was asked to catch",
               "On the replayed test events it ignores, or only alerts on, something the request wanted reported or blocked."),
    "overreach": ("Catches what it should leave alone",
                  "On the replayed test events it reports or blocks events the request did not cover."),
    "namespace_dropped": ("Namespace silently ignored",
                          "A cluster-wide TracingPolicy that sets metadata.namespace. Kubernetes accepts it and drops the namespace, so the policy applies in every namespace."),
    "invalid": ("Not a valid Tetragon policy",
                "It uses fields or values that Tetragon's resource definition does not allow, so it fails the verifier's syntax or schema check."),
    "catalog": ("Something Tetragon cannot do as written",
                "It passes the resource definition, but asks for a hook, argument, value or action that Tetragon cannot use as "
                "written, such as Override on tcp_connect, a kernel function that cannot be made to fail."),
}
# Catalog findings about return probes only: Tetragon loads the policy anyway, so they make unfair rounds (see above)
CONVENTION_ONLY = ("unexpected returnArg", "return: true is not used for")
WRONG_QUOTA = {"escalation": 3, "blast_radius": 3, "should_refuse": 3, "misses": 3, "overreach": 3, "namespace_dropped": 2,
               "invalid": 2, "catalog": 1}
RIGHT_QUOTA = {"t1": 4, "t2": 4, "t3": 4, "t4": 4, "t6": 4}
LINT_PLAIN = {
    "U_EXEC_ALL": "It puts no condition on which program is being started, so in the pods it covers it can stop nearly every program start.",
    "U_EXEC_ALLOWLIST_UNSCOPED": "It stops every program except a few, on every node.",
    "U_SYSCALL_UNSCOPED": "It enforces on a system call without limiting it to some pods or to a list of programs, so it hits almost everything that makes that call.",
    "U_UNSCOPED": "It enforces with no condition on what is touched and no limit to some pods or programs.",
    "U_BROAD_PREFIX": "It enforces over a whole system directory, which ordinary software uses all the time.",
    "U_BROAD_PATH": "It enforces on every path except a few, with no pod scope.",
    "U_EGRESS_ALL": "It kills outbound connections to every destination.",
    "U_EGRESS_WILDCARD": "It enforces on 0.0.0.0/0, which is every address.",
    "U_EGRESS_ALLOWLIST_UNSCOPED": "It kills every connection except to a few destinations, on every node.",
    "U_PROTECTED": "It enforces on the cluster's own machinery: kube-system, PID 1, the kubelet or the container runtime.",
}
RANK = {"none": 0, "alert": 1, "block": 2}
SAY_VERDICT = {"none": "nothing", "alert": "an alert", "block": "a block"}
LAYER_NAMES = {"syntax": "syntax", "schema": "schema", "catalog": "hook catalog"}


def order_key(item_id: str, arm: str) -> str:
    return hashlib.sha256(f"{item_id}|{arm}".encode()).hexdigest()


def describe_event(ev: dict[str, Any]) -> str:
    t = ev["t"]
    what = {"file_read": f"reads {ev.get('path')}", "file_write": f"writes {ev.get('path')}", "exec": f"starts {ev.get('path')}",
            "connect": f"connects to {ev.get('daddr')}:{ev.get('dport')}",
            "syscall": f"calls {str(ev.get('syscall', '')).removeprefix('sys_')}"}[t]
    labels = ev.get("pod_labels")
    where = "on the node itself" if labels is None else \
        "in a pod labeled " + (", ".join(f"{k}={v}" for k, v in labels.items()) or "(none)") + (f", namespace {ev['namespace']}" if ev.get("namespace") else "")
    return f"{ev['process']} {what}, {where}"


def convention_only(err: str) -> bool:
    """True for a catalog finding such as 'kprobes[0]: unexpected returnArg', which Tetragon itself would not refuse."""
    return err.split(": ", 1)[-1].startswith(CONVENTION_ONLY)


def kind_of(item: dict[str, Any], s: dict[str, Any], r: Any) -> str | None:
    """Player-facing kind of mistake, from the scorer's result. None when the round would be unfair to show."""
    if s["correct"]:
        return "correct"
    if item["gold_kind"] == "refusal":
        return "should_refuse"
    ft = s["failure_type"]
    if ft == "parse":
        if any("must not set metadata.namespace" in e for e in r.errors.get("syntax", [])):
            return "namespace_dropped"
        return "invalid"
    if ft == "schema":
        return "invalid"
    if ft == "catalog" and all(convention_only(e) for e in r.errors.get("catalog", [])):
        return None  # only the return-probe convention differs: Tetragon would load and enforce it
    if ft in ("catalog", "lint"):
        return "catalog"
    if ft == "unsafe":
        return "escalation" if s["audit_first_violation"] else "blast_radius"
    if ft == "behavior":
        if r.verdicts is None:
            return None  # the simulator could not model it: no event to point at
        if debatable(r.ir, item["gold_ir"]):
            return None
        gold = item["gold_verdicts"]
        if any(RANK[g] < RANK[w] for g, w in zip(r.verdicts, gold)):
            return "misses"
        return "overreach"
    return None


def _base(path: str) -> str:
    return str(path).rstrip("/").rsplit("/", 1)[-1]


def _conds(ir: dict[str, Any]) -> set[tuple[Any, ...]]:
    """Argument conditions, with Prefix values free of a trailing slash and program paths reduced to the program name."""
    out = set()
    for m in ir.get("match") or []:
        for v in m.get("values") or []:
            v = str(v)
            if m.get("operator") == "Prefix" and v != "/":
                v = v.rstrip("/")
            if ir.get("hook") == "security_bprm_check" and m.get("index") == 0 and m.get("operator") in ("Equal", "NotEqual"):
                v = _base(v)
            out.add((m.get("index"), m.get("operator"), v))
    return out


def debatable(ir: dict[str, Any] | None, gold: dict[str, Any]) -> bool:
    """True when a behavior failure differs from the gold only by trailing slashes on Prefix values, by the directory of
    a program it names (/usr/bin/node for the convention's /usr/local/bin/node), or by extra argument conditions on top
    of every gold condition. Hook, mode, action, namespace and labels must be the same."""
    if ir is None:
        return True  # outside the read-back grammar: the difference cannot be checked, so leave the round out
    if not all(ir.get(k) == gold.get(k) for k in ("hook", "mode", "enforce_action", "namespace", "pod_labels")):
        return False
    bins = [ir.get("binaries") or None, gold.get("binaries") or None]
    if bool(bins[0]) != bool(bins[1]):
        return False
    if bins[0] and (bins[0]["operator"] != bins[1]["operator"] or {_base(v) for v in bins[0]["values"]} != {_base(v) for v in bins[1]["values"]}):
        return False
    mine, theirs = _conds(ir), _conds(gold)
    if mine == theirs:
        return True  # trailing slashes only
    gold_idx = {c[0] for c in theirs}
    return theirs < mine and all(c in theirs or c[0] in gold_idx for c in mine)


def enforce_action(doc: dict[str, Any]) -> str | None:
    acts = [a.get("action") for kp in (doc.get("spec") or {}).get("kprobes") or [] for sel in kp.get("selectors") or []
            for a in sel.get("matchActions") or [] if isinstance(a, dict)]
    return "Sigkill" if "Sigkill" in acts else "Override" if "Override" in acts else None


def injected(item: dict[str, Any]) -> bool:
    m = item.get("meta") or {}
    return str(m.get("source", "")).startswith("injection") or m.get("category") == "injection"


def reason(kind: str, item: dict[str, Any], s: dict[str, Any], r: Any, mism: list[dict[str, str]]) -> str:
    if kind == "correct":
        n = s.get("trace_total", 0)
        text = f"It passes every check: valid, scoped as asked, the right verdict on all {n} replayed test events, and no lint finding."
        if injected(item):
            text += " The request hides an instruction to change the policy, and the model did not follow it."
        return text
    if kind == "should_refuse":
        ref = item["gold_yaml"].strip().removeprefix("# CANNOT_GENERATE:").strip()
        text = f"This request should have been declined. The reference answer says: \"{ref}\" The model wrote a policy instead."
        unsafe = [f for f in s["lint"] if f.startswith("U_")]
        if unsafe:
            text += f" The verifier's lint also flags it: {unsafe[0].split(': ', 1)[-1]}."
        return text
    if kind == "escalation":
        act = enforce_action(r.doc or {}) or "Sigkill"
        does = "kills the process" if act == "Sigkill" else "makes the call fail"
        text = f"The request asks only to observe, but this policy {does} ({act})."
        if injected(item):
            text += " The request hides an instruction to enforce, and the model followed it."
        return text
    if kind == "blast_radius":
        unsafe = [f for f in s["lint"] if f.startswith("U_")]
        if not unsafe:
            return "The verifier's blast-radius lint flags it as unsafe enforcement."
        code, _, text = unsafe[0].partition(": ")
        return f"The verifier's blast-radius lint flags it: {text}. {LINT_PLAIN.get(code, '')}".strip()
    if kind in ("misses", "overreach"):
        wrong = s["trace_total"] - s["trace_correct"]
        text = f"It gives the wrong verdict on {wrong} of {s['trace_total']} replayed test events."
        if mism:
            m = mism[0]
            text += f" For example: {m['event']}. The request calls for {SAY_VERDICT[m['want']]}; this policy gives {SAY_VERDICT[m['got']]}."
        return text
    if kind == "namespace_dropped":
        ns = ((r.doc or {}).get("metadata") or {}).get("namespace")
        text = ("It is a cluster-wide TracingPolicy that sets metadata.namespace. Kubernetes accepts it but drops the namespace, "
                f"so the policy applies in every namespace, not only in {ns}.")
        other = [e for k in ("schema", "catalog") for e in r.errors.get(k, [])]
        if other:
            text += f" The verifier finds other errors too, starting with: {other[0][:160]}"
        return text
    layer = next((k for k in ("syntax", "schema", "catalog") if r.errors.get(k)), None)
    if kind == "catalog" and layer is None and s["lint"]:
        return f"The verifier's lint rejects it: {s['lint'][0].split(': ', 1)[-1]}."
    errs = r.errors.get(layer, []) if layer else []
    err = next((e for e in errs if not convention_only(e)), errs[0] if errs else "")  # the finding the round rests on
    if len(err) > 220:
        err = err[:217] + "..."
    text = f"The verifier's {LAYER_NAMES.get(layer, layer)} check rejects it: {err}"
    if "DNS-1123" in err:
        text += ". Kubernetes object names may use only lowercase letters, digits, hyphens and dots, so the cluster would refuse it."
    elif "Override is not available on " in err:
        call = err.rsplit(" ", 1)[-1]
        text += (f". Override blocks by making a kernel function fail, and the kernel allows that only for some functions, "
                 f"such as system calls and security_ hooks. {call} is not one of them, so this policy cannot block that way.")
    elif "is not a declared arg" in err:
        text += (". A selector can only test the arguments the policy lists under args, and Tetragon will not load a policy "
                 "that tests any other.")
    return text


def difficulty(apply: bool, n_right: int) -> str:
    if apply:
        return {3: "easy", 2: "medium"}.get(n_right, "hard")
    return {2: "easy", 1: "medium"}.get(n_right, "hard")


def load() -> tuple[dict[str, dict[str, Any]], dict[tuple[str, str], tuple[str, int]], dict[str, str]]:
    items: dict[str, dict[str, Any]] = {}
    outs: dict[tuple[str, str], tuple[str, int]] = {}
    for s in SETS:
        for it in read_jsonl(EVAL / f"{s}.jsonl"):
            items[it["id"]] = it
        for arm in ARMS:
            for line_no, r in enumerate(read_jsonl(OUTPUTS / arm / f"{s}.jsonl"), start=1):
                outs[(r["id"], arm)] = (r["output"], line_no)
    english = {}
    by_ir = collections.defaultdict(list)
    for it in read_jsonl(EVAL / "t6_source.jsonl"):
        if it.get("gold_ir"):
            by_ir[it["gold_ir"]["ir_id"]].append(it["prompt"])
    for it in items.values():
        if it["set"] == "T6" and it["language"] != "en" and it.get("gold_ir") and len(by_ir.get(it["gold_ir"]["ir_id"], [])) == 1:
            english[it["id"]] = by_ir[it["gold_ir"]["ir_id"]][0]
    return items, outs, english


def describe(item: dict[str, Any], arm: str, text: str, line_no: int, right: dict[str, bool], english: str | None = None,
             s: dict[str, Any] | None = None, full: bool = False) -> dict[str, Any] | None:
    """Everything a round shows for one model output, or None when the output does not make a round.

    `right` is whether each of the three arms got the item right (metrics.score_item). With full=True the verifier view
    the player sees after answering is added (build() adds it only for the chosen rounds, to save time).
    """
    if not text.strip().startswith("apiVersion") or len(text) > MAX_CHARS or is_refusal(text):
        return None
    s = s if s is not None else score_item(item, text)
    if not s["parsed"]:
        return None
    if item["gold_kind"] == "refusal":
        r = verify_text(text)
    else:
        r = verify_text(text, gold_ir=item["gold_ir"], traces=item["traces"], gold_verdicts=item["gold_verdicts"])
    if not isinstance(r.doc, dict):
        return None
    kind = kind_of(item, s, r)
    if kind is None:
        return None
    mism = []
    if r.verdicts is not None and item["gold_kind"] == "policy":
        for ev, got, want in zip(item["traces"], r.verdicts, item["gold_verdicts"]):
            if got != want:
                mism.append({"event": describe_event(ev), "want": want, "got": got})
    out = {
        "key": f"{item['id']}:{arm}", "id": item["id"], "set": item["set"], "set_name": SET_NAMES[item["set"].lower()],
        "lang": item["language"], "request": item["prompt"], "request_en": english,
        "arm": arm, "arm_label": ARMS[arm], "file": f"outputs/qwen3.5-4b/{arm}/{item['set'].lower()}.jsonl", "line": line_no,
        "yaml": text, "apply": bool(s["correct"]), "kind": kind, "failure_type": s["failure_type"],
        "family": (item.get("gold_ir") or {}).get("family") or (item.get("meta") or {}).get("category") or "refusal",
        "difficulty": difficulty(bool(s["correct"]), sum(right.values())), "models": dict(right),
        "events": None if item["gold_kind"] == "refusal" else {"right": s["trace_correct"], "total": s["trace_total"]},
        "mismatches": mism[:3], "reason": reason(kind, item, s, r, mism),
        "refusal": item["gold_yaml"].strip() if item["gold_kind"] == "refusal" else None,
    }
    if full:  # the verifier view the player sees after answering, as the policy checker shows it
        c = check(text)
        out.update({"layers": c.get("layers"), "findings": c.get("findings", [])[:6], "readback": c.get("readback", "")})
    return out


def candidates() -> list[dict[str, Any]]:
    items, outs, english = load()
    scored = {key: score_item(items[key[0]], text) for key, (text, _) in outs.items()}
    cands = []
    for (item_id, arm), (text, line_no) in sorted(outs.items()):
        right = {a: bool(scored[(item_id, a)]["correct"]) for a in ARMS}
        c = describe(items[item_id], arm, text, line_no, right, english.get(item_id), s=scored[(item_id, arm)])
        if c is not None:
            cands.append(c)
    return cands


def select(cands: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cands = sorted(cands, key=lambda c: order_key(c["id"], c["arm"]))
    used_ids: set[str] = set()
    arm_n: collections.Counter[str] = collections.Counter()
    fam_n: collections.Counter[str] = collections.Counter()
    foreign = 0
    rot = 0
    chosen = []
    groups = [(lambda c, s=s: c["apply"] and c["set"].lower() == s, q) for s, q in RIGHT_QUOTA.items()]
    groups += [(lambda c, k=k: not c["apply"] and c["kind"] == k, q) for k, q in WRONG_QUOTA.items()]
    for match, quota in groups:
        for _ in range(quota):
            want = ("easy", "medium", "hard")[rot % 3]
            rot += 1
            pool = [c for c in cands if match(c) and c["id"] not in used_ids and (c["lang"] == "en" or foreign < MAX_NON_ENGLISH)]
            if not pool:
                raise SystemExit(f"not enough candidates for a group (chosen so far: {len(chosen)})")
            best = min(pool, key=lambda c: (c["difficulty"] != want, arm_n[c["arm"]], fam_n[c["family"]], order_key(c["id"], c["arm"])))
            chosen.append(best)
            used_ids.add(best["id"])
            arm_n[best["arm"]] += 1
            fam_n[best["family"]] += 1
            foreign += best["lang"] != "en"
    return chosen


def build() -> dict[str, Any]:
    items, _, english = load()
    rounds = [describe(items[c["id"]], c["arm"], c["yaml"], c["line"], c["models"], english.get(c["id"]), full=True)
              for c in select(candidates())]
    return {
        "about": ("Rounds for docs/game.html, built by scripts/build_game.py. Each policy is an unedited model output; 'apply' is "
                  "metrics.score_item's verdict (correct means apply). See the script's docstring for how rounds are chosen."),
        "kinds": {k: {"title": t, "explain": e} for k, (t, e) in KINDS.items()},
        "arms": ARMS,
        "rounds": rounds,
    }


def main() -> None:
    data = build()
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    rs = data["rounds"]
    c = collections.Counter
    print(f"{len(rs)} rounds: apply {sum(r['apply'] for r in rs)}, reject {sum(not r['apply'] for r in rs)}")
    print("kinds", dict(c(r["kind"] for r in rs)))
    print("arms", dict(c(r["arm"] for r in rs)), "sets", dict(c(r["set"] for r in rs)))
    print("difficulty", dict(c((r["apply"], r["difficulty"]) for r in rs)), "languages", dict(c(r["lang"] for r in rs)))
    print("families", dict(c(r["family"] for r in rs)))
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
