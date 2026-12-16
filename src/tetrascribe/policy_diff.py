"""Semantic policy diff: what changes in behavior when a policy is edited, not which YAML lines moved.

  python -m tetrascribe.policy_diff old.yaml new.yaml
  git show main:policy.yaml | python -m tetrascribe.policy_diff - policy.yaml --fail-on new-blocks,widened

Both policies go through the verifier first. Then the diff
1. restates both in words,
2. compares them field by field (hook, scope, operator, values, action), ignoring order, quoting and formatting,
3. builds concrete events from the match values of BOTH policies and their near misses, replays every event against
   each policy with the simulator's rules, and lists the events whose verdict (none, alert, block) changes.

The classification comes only from step 3. It is tested, not proven: it holds for the events that were replayed, in a
model of the policy language, not the kernel. Fields the simulator ignores are reported as unmodeled, never as equal.

The replay parses each filter value once (an allowlist of hundreds of networks would otherwise be parsed again for every
event) and then applies the simulator's own matching functions. The listed examples and a fixed sample of the other
events are replayed again through the simulator itself; any disagreement stops the diff (exit 2).

Exit codes: 0 no gated change, 1 a gated change (by default any behavior change), 2 the policies cannot be compared.
"""
from __future__ import annotations

import argparse
import copy
import functools
import io
import ipaddress
import itertools
import json
import math
import random
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator

from .catalog import HOOKS, MAY_READ, MAY_WRITE
from .demo import read_back
from .verify import VerifyResult, verify_text
from .verify.catalog_check import go_int, ip_net, port_range, stored_value
from .verify.simulate import (RANK, Unsupported, _actions_verdict, _match_arg, _match_binaries, _match_pids,
                              _workload_applies, verdict)

Doc = dict[str, Any]
Event = dict[str, Any]
Filter = tuple[str, str, tuple[str, ...]]  # event property, operator, values

MAX_EVENTS = 20_000
# Events replayed again through the simulator itself: up to this many listed examples, and as many sampled events per
# hook. The simulator parses every filter value on every event, so policies with many values get fewer, never under 8.
SPOT_CHECKS = 64
SPOT_VALUE_TESTS = 60_000
BASIS = ("Tested, not proven: verdicts come from replaying generated events through a simulator of the policy "
         "language, not the kernel.")
EQUIVALENT = "equivalent-on-tested-events"
VERDICTS = ("none", "alert", "block")
DIRECTION = {
    ("none", "alert"): "widened", ("none", "block"): "widened",
    ("alert", "none"): "narrowed", ("block", "none"): "narrowed",
    ("alert", "block"): "escalated", ("block", "alert"): "de-escalated",
}
MEANING = {
    "widened": "The new policy reacts to events the old one ignored.",
    "narrowed": "The new policy ignores events the old one reacted to.",
    "escalated": "Events that only raised an alert are now blocked.",
    "de-escalated": "Events that were blocked now only raise an alert.",
    "action-changed": "The same events get the same verdict through a different action.",
}
GATES = ("any", "none", "widened", "narrowed", "escalated", "de-escalated", "action-changed", "mixed", "new-blocks",
         "lost-blocks", "new-findings", "unmodeled")


class DiffError(Exception):
    """One of the policies is not something the verifier accepts or the simulator can model."""


# ---------------------------------------------------------------- vocabulary

ARG_NAMES = {
    ("security_file_permission", 0): "path", ("security_file_permission", 1): "access",
    ("security_bprm_check", 0): "executed binary",
    ("sys_mount", 0): "mount source", ("sys_mount", 1): "mount target",
    ("sys_setuid", 0): "uid",
    ("sys_pivot_root", 0): "new root", ("sys_pivot_root", 1): "old root",
}
ADDR_OPS, PORT_OPS = ("DAddr", "NotDAddr"), ("DPort", "NotDPort")
LIST_VALUES = 12  # a longer value list is reported as counts and what was added or removed (all of it in --json)
FILTER_GROUPS = ("matchArgs", "matchBinaries", "matchPIDs")
HOST = None  # option of the namespace dimension: a process on the node, outside any pod
NS_LABEL = "k8s:io.kubernetes.pod.namespace"  # Tetragon gives every pod this label, set to its namespace
MAX_EVENTS_CAP = 1_000_000


def _dim(call: str, index: int, op: str = "") -> str:
    """Name of the event property that a matchArgs filter reads."""
    if op in ADDR_OPS:
        return "address"
    if op in PORT_OPS:
        return "port"
    return ARG_NAMES.get((call, index), f"arg {index}")


def _norm_value(call: str, index: int, op: str, v: Any) -> str:
    """One spelling per meaning, so 0x4, 04 and "4", 10.0.0.5 and 10.0.0.5/32, or 80:80 and 80 are not reported as a
    change. Values are read with the verifier's parsers, which read them as Tetragon does (Go base-0 integers)."""
    s = str(v)
    try:
        if op in ADDR_OPS:
            net = ip_net(s)
            return str(net.network_address) if net.num_addresses == 1 else str(net)
        if op in PORT_OPS:
            lo, hi = port_range(s)
            return str(lo) if lo == hi else f"{lo}:{hi}"
        if dict(HOOKS[call].args).get(index) == "int":
            n = str(go_int(s))
            if _dim(call, index) == "access" and op != "Mask":
                return {MAY_READ: "read", MAY_WRITE: "write"}.get(n, n)
            return n
    except ValueError:
        pass
    return stored_value(op, dict(HOOKS[call].args).get(index, ""), s)  # Tetragon drops trailing NULs for some


def _unset(v: Any) -> bool:
    """None, false and empty values mean "not set". 0 is a value: `0 in (None, False)` is true in Python, so no `in` test."""
    return v is None or v is False or (isinstance(v, (str, list, dict)) and not v)


def _actions(sel: Doc | None) -> list[str]:
    """Normalized actions with their parameters. Post is the default, so next to another action it adds nothing."""
    out = set()
    for a in (sel or {}).get("matchActions") or []:
        params = ", ".join(f"{k}={v if isinstance(v, (int, str)) else json.dumps(v, sort_keys=True)}"
                           for k, v in sorted(a.items()) if k != "action" and not _unset(v))
        out.add(f"{a.get('action')}({params})" if params else str(a.get("action")))
    if len(out) > 1:
        out.discard("Post")
    return sorted(out) or ["Post"]


def _action_text(sel: Doc | None) -> str:
    return " + ".join(_actions(sel))


def _filters(call: str, sel: Doc) -> list[Filter]:
    out: list[Filter] = []
    for m in sel.get("matchArgs") or []:
        i, op = m.get("index"), str(m.get("operator"))
        out.append((_dim(call, i, op), op, tuple(sorted({_norm_value(call, i, op, v) for v in m.get("values") or []}))))
    for group, name in (("matchBinaries", "calling process"), ("matchPIDs", "pid")):
        for f in sel.get(group) or []:
            out.append((name, str(f.get("operator")), tuple(sorted({str(v) for v in f.get("values") or []}))))
    return out


def _filter_text(f: Filter) -> str:
    """For people. A list longer than LIST_VALUES is shortened; comparisons use the filters themselves."""
    return f"{f[0]} {f[1]} {_some(list(f[2])) if len(f[2]) > LIST_VALUES else ', '.join(f[2])}"


def _long_lists(doc: Doc) -> bool:
    return any(len(f[2]) > LIST_VALUES for kp in _kprobes(doc) for s in _selectors(kp) for f in _filters(kp["call"], s))


def _selector_text(call: str, sel: Doc) -> str:
    return (" and ".join(map(_filter_text, _filters(call, sel))) or "every call") + " -> " + _action_text(sel)


def _kprobes(doc: Doc) -> list[Doc]:
    return (doc.get("spec") or {}).get("kprobes") or []


def _selectors(kp: Doc) -> list[Doc]:
    return kp.get("selectors") or [{}]  # no selector: every call to the hook is reported


def _kprobe_text(kp: Doc) -> str:
    return f"{kp['call']}: " + "; otherwise ".join(_selector_text(kp["call"], s) for s in _selectors(kp))


def _kprobe_key(kp: Doc) -> tuple[str, list[Any]]:
    """What a kprobe does, for pairing old and new: every value, unlike the shortened text."""
    return kp["call"], [(sorted(_filters(kp["call"], s)), _actions(s)) for s in _selectors(kp)]


def _pod_selector(doc: Doc) -> Doc | None:
    """None when the policy has no podSelector. An empty one is not the same: it selects every pod and no host process."""
    return (doc.get("spec") or {}).get("podSelector")


def _selects_pods_only(doc: Doc) -> bool:
    return _namespace(doc) is not None or _pod_selector(doc) is not None


def _namespace(doc: Doc) -> str | None:
    return (doc.get("metadata") or {}).get("namespace") if doc.get("kind") == "TracingPolicyNamespaced" else None


def _scope_parts(doc: Doc) -> dict[str, str]:
    ps, ns = _pod_selector(doc) or {}, _namespace(doc)
    labels = [f"{k}={v}" for k, v in sorted((ps.get("matchLabels") or {}).items())]
    for e in sorted(ps.get("matchExpressions") or [], key=repr):
        vals = sorted(str(v) for v in e.get("values") or [])
        labels.append(f"{e.get('key')} {e.get('operator')}" + (f" ({', '.join(vals)})" if vals else ""))
    return {"namespace": ns or "all namespaces",
            "pods": ", ".join(labels) or ("all pods" if _selects_pods_only(doc) else "all pods and host processes")}


def describe(doc: Doc) -> str:
    """Exact restatement of any policy the verifier accepts, for shapes the sentence grammar does not cover. Lists
    longer than LIST_VALUES are shortened, and say how many values they leave out."""
    s, ns = _scope_parts(doc), _namespace(doc)
    where = ("" if s["pods"].startswith("all pods") else "pods with ") + s["pods"] + (f" in namespace {ns}" if ns else "")
    return f"{'. Also '.join(map(_kprobe_text, _kprobes(doc)))}. Applies to {where}."


def _sentence_is_faithful(ir: dict[str, Any]) -> bool:
    """The read-back grammar was written for the generated policies. Outside them it can drop or misstate a filter."""
    match, bins = ir["match"], ir["binaries"]
    ops = [m["operator"] for m in match]
    if bins is not None and bins["operator"] not in ("In", "NotIn"):
        return False
    named_caller = bins is None or bins["operator"] == "In"
    if ir["family"] == "file_access":
        path = [m["operator"] for m in match if m["index"] == 0]
        access = [(m["operator"], m["values"]) for m in match if m["index"] == 1]
        return (len(path) == 1 and path[0] in ("Equal", "Prefix", "Postfix")
                and access in ([], [("Equal", [MAY_READ])], [("Equal", [MAY_WRITE])]))
    if ir["family"] == "exec_control":
        return (ops == ["Equal"] and named_caller) or (ops in (["Prefix"], ["NotEqual"]) and bins is None)
    if ir["family"] == "egress":
        return named_caller and sorted(ops) in (["DAddr", "DPort"], ["DAddr"], ["DPort"], ["NotDAddr"], ["NotDPort"])
    return not match and bins is not None


def _readback(r: VerifyResult) -> tuple[str, str]:
    ps = _pod_selector(r.doc)
    empty_selector = ps is not None and not ps.get("matchLabels") and not ps.get("matchExpressions")  # the sentence omits it
    faithful = r.ir is not None and _sentence_is_faithful(r.ir) and not empty_selector
    said = read_back(r.ir) if faithful and not _long_lists(r.doc) else ""  # the sentence names every value
    return (said, "sentence") if said else (describe(r.doc), "rule summary")


# ---------------------------------------------------------------- what was edited

def _change(field: str, where: str, old: str, new: str) -> dict[str, Any]:
    return {"field": field, "where": where, "old": old, "new": new}


def _some(xs: list[str], shown: int = 10) -> str:
    return ", ".join(xs[:shown]) + (f" and {len(xs) - shown:,} more" if len(xs) > shown else "")


def _pair(old: Iterable[Any], new: Iterable[Any], keys: Iterable[Any]) -> Iterator[tuple[Any, Any]]:
    """Pair items by the strictest key that matches, then yield what is left over as removed or added."""
    old, new = list(old), list(new)
    for key in keys:
        for o in list(old):
            n = next((i for i, x in enumerate(new) if key(x) == key(o)), None)
            if n is not None:
                old.remove(o)
                yield o, new.pop(n)
    yield from ((o, None) for o in old)
    yield from ((None, n) for n in new)


def _diff_selector(call: str, where: str, old: Doc, new: Doc) -> list[dict[str, Any]]:
    out = []
    for o, n in _pair(_filters(call, old), _filters(call, new), [lambda f: f, lambda f: f[:2], lambda f: f[0]]):
        w = f"{where}, {(o or n)[0]}"
        if o is None or n is None:
            out.append(_change("filter", w, _filter_text(o) if o else "(no filter)", _filter_text(n) if n else "(no filter)"))
            continue
        if o[1] != n[1]:
            out.append(_change("operator", w, o[1], n[1]))
        if o[2] != n[2]:
            removed, added = sorted(set(o[2]) - set(n[2])), sorted(set(n[2]) - set(o[2]))
            if max(len(o[2]), len(n[2])) <= LIST_VALUES:
                c = _change("values", w, ", ".join(o[2]), ", ".join(n[2]))
            else:  # an allowlist of hundreds of networks would fill the report, and a pull request comment has a limit
                delta = [f"{_some(added)} added"] * bool(added) + [f"{_some(removed)} removed"] * bool(removed)
                c = _change("values", w, f"{len(o[2]):,} values", f"{len(n[2]):,} values: {', '.join(delta)}")
            c["removed"], c["added"] = removed, added
            out.append(c)
    if _actions(old) != _actions(new):
        out.append(_change("action", where, _action_text(old), _action_text(new)))
    return out


def structural_changes(old: Doc, new: Doc) -> list[dict[str, Any]]:
    so, sn = _scope_parts(old), _scope_parts(new)
    out = [_change("scope", part, so[part], sn[part]) for part in so if so[part] != sn[part]]
    for o, n in _pair(_kprobes(old), _kprobes(new), [_kprobe_key, lambda k: k["call"]]):
        if o is None or n is None:
            out.append(_change("hook", (o or n)["call"], _kprobe_text(o) if o else "(not hooked)",
                               _kprobe_text(n) if n else "(not hooked)"))
            continue
        call = o["call"]
        os, ns = list(enumerate(_selectors(o), 1)), list(enumerate(_selectors(n), 1))
        pairs = list(_pair(os, ns, [lambda s: (sorted(_filters(call, s[1])), _actions(s[1])),
                                    lambda s: sorted(_filters(call, s[1])), lambda s: s[0]]))
        for a, b in sorted(pairs, key=lambda p: (p[0] or p[1])[0]):
            where = f"{call}, selector {(a or b)[0]}" if max(len(os), len(ns)) > 1 else call
            if a is None or b is None:
                out.append(_change("selector", where, _selector_text(call, a[1]) if a else "(no selector)",
                                   _selector_text(call, b[1]) if b else "(no selector)"))
            else:
                out += _diff_selector(call, where, a[1], b[1])
        order = [b[0] for a, b in sorted((p for p in pairs if p[0] and p[1]), key=lambda p: p[0][0])]
        if order != sorted(order):  # the first matching selector decides, so order is behavior
            now = ", ".join(str(a[0]) for a, b in sorted((p for p in pairs if p[0] and p[1]), key=lambda p: p[1][0]))
            out.append(_change("selector order", call, "tried as listed", f"old selectors tried in the order {now}"))
    return out


def _unmodeled_fields(doc: Doc) -> Counter:
    """Every set field that neither the comparison above nor the simulator reads, flattened to 'path = value'."""
    spec = copy.deepcopy(doc.get("spec") or {})
    out: Counter = Counter()

    def walk(node: Any, path: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for v in node:
                walk(v, path + "[]")
        elif not _unset(node):
            out[f"{path} = {node}"] += 1

    for kp in spec.get("kprobes") or []:
        for a in kp.get("args") or []:
            a.pop("index", None)
            a.pop("type", None)
        for s in kp.get("selectors") or []:
            s.pop("matchActions", None)  # compared as the action, with every parameter
            for f in itertools.chain.from_iterable(s.get(g) or [] for g in FILTER_GROUPS):
                for k in ("index", "operator", "values"):
                    f.pop(k, None)
        kp.pop("syscall", None)  # fixed per hook by the catalog layer
        walk(kp, kp.pop("call"))
    return out


def unmodeled_changes(old: Doc, new: Doc) -> list[str]:
    a, b = _unmodeled_fields(old), _unmodeled_fields(new)
    return sorted([f"removed {k}" for k in (a - b)] + [f"added {k}" for k in (b - a)])


def rollout_notes(old: Doc, new: Doc) -> list[str]:
    """Kubernetes identity: an edit that renames or moves a policy does not replace the old object."""
    def ident(d: Doc) -> str:
        ns = _namespace(d)
        return f"{d.get('kind')} {ns + '/' if ns else ''}{(d.get('metadata') or {}).get('name')}"

    a, b = ident(old), ident(new)
    return [] if a == b else [f"{a} and {b} are different Kubernetes objects. Applying the new file leaves the old "
                              f"policy running next to it until the old one is deleted."]


# ---------------------------------------------------------------- events

def _uniq(xs: Iterable[Any]) -> list[Any]:
    return list(dict.fromkeys(xs))


def _path_points(filters: list[tuple[str, list[str]]], default: str, absolute: bool = True) -> list[str]:
    """Values that satisfy each (operator, values) filter, then their near misses, then an unrelated one."""
    reps: list[str] = []
    near: list[str] = []
    prefixes, suffixes = [], []
    for op, vals in filters:
        for v in vals:
            base = v.rstrip("/")
            if "Postfix" in op:
                suffixes.append(v)
                hit = "/home/dev" + v if v.startswith("/") else "/home/dev/" + ("example" if v.startswith(".") else "") + v
                reps.append(hit)
                near += [v, hit + ".old", "/home/dev/my" + v.lstrip("/")]
            elif op in ("Prefix", "NotPrefix"):
                prefixes.append(v)
                reps.append(base + "/example")
                near += [v, base, base + "-backup/example", "/backup" + v]
            else:
                reps.append(v)
                near += [v + "-backup", v.rsplit("/", 1)[0] + "/other-file", "/backup" + v]
    both = [p.rstrip("/") + "/example" + s for p in prefixes for s in suffixes]
    if all(op.startswith("Not") for op, _ in filters):
        reps.insert(0, default)  # an exclusion list: the typical event is one that is not on it
    # paths and strings reach the kernel as C strings, so no event carries a NUL
    return [p for p in _uniq(reps + both + near + [default]) if p and "\0" not in p and (not absolute or p.startswith("/"))]


def _addr_points(filters: list[tuple[str, list[str]]]) -> list[str]:
    outside = "203.0.113.50"
    reps, near = [], []
    if all(op.startswith("Not") for op, _ in filters):
        reps.append(outside)
    for v in (v for _, vs in filters for v in vs):
        net = _parsed(ip_net, v, "an address")
        first, last = net.network_address, net.broadcast_address
        reps.append(str(first + 1) if net.num_addresses > 2 else str(first))
        near += [str(first), str(last)]
        if int(last) < 2**net.max_prefixlen - 1:
            near.append(str(last + 1))
        if int(first) > 0:
            near.append(str(first - 1))
    return _uniq(reps + near + [outside] + (["2001:db8::50"] if filters else []))


def _parsed(parse: Callable[[str], Any], v: str, what: str) -> Any:
    try:
        return parse(v)
    except ValueError as e:
        raise DiffError(f"{v!r} is not {what}: {e}") from e


def _int_points(nums: list[int], extra: list[int], lo: int, hi: int, bits: bool = False) -> list[int]:
    """The numbers themselves, their neighbors, and for Mask filters each single bit they set."""
    near = [n + 1 for n in nums] + [n - 1 for n in nums]
    if bits:
        near += [1 << b for n in nums if 0 < n <= hi for b in range(n.bit_length()) if n >> b & 1]
    return [n for n in _uniq(nums + near + extra) if lo <= n <= hi]


def _port_points(values: list[str]) -> list[int]:
    """Both ends of each port or min:max range and the ports just outside. Membership only changes at those ends, so
    every stretch of ports on which the two policies could disagree contains a tested port."""
    ends = [n for v in values for n in _parsed(port_range, v, "a port or a min:max port range")]
    return _int_points(ends, [443, 31337], 0, 65535)


def _arg_int_points(values: list[str]) -> list[int]:
    """Values of a 32-bit int argument, read as Tetragon's strconv.ParseInt(v, 0, 32) reads them (so 010 is 8).
    Negative numbers are tested only when a policy names one."""
    nums = [_parsed(go_int, v, "an integer") for v in values]
    return _int_points(nums, [0, 1000], -(2**31) if any(n < 0 for n in nums) else 0, 2**31 - 1, bits=True)


def _hook_dims(call: str, docs: list[Doc]) -> list[tuple[str, list[Any]]]:
    """The independent properties of an event on this hook, each with the values worth testing, most typical first."""
    by_index: dict[int, list[tuple[str, list[str]]]] = {}
    bins: list[tuple[str, list[str]]] = []
    pids: list[str] = []
    for s in (s for d in docs for kp in _kprobes(d) if kp["call"] == call for s in _selectors(kp)):
        for m in s.get("matchArgs") or []:
            op, typ = str(m["operator"]), dict(HOOKS[call].args).get(m["index"], "")
            by_index.setdefault(m["index"], []).append((op, [stored_value(op, typ, str(v)) for v in m["values"]]))
        bins += [(str(b["operator"]), [str(v) for v in b["values"]]) for b in s.get("matchBinaries") or []]
        pids += [str(v) for p in s.get("matchPIDs") or [] for v in p.get("values") or []]
    dims: list[tuple[str, list[Any]]] = []
    for index, typ in HOOKS[call].args:
        name, fs = _dim(call, index), by_index.get(index, [])
        if typ == "sock":
            dims.append(("address", _addr_points([f for f in fs if f[0] in ADDR_OPS])))
            dims.append(("port", _port_points([v for op, vs in fs if op in PORT_OPS for v in vs])))
        elif name == "access":
            dims.append((name, ["file_read", "file_write"]))
        elif typ == "int":
            dims.append((name, _arg_int_points([v for _, vs in fs for v in vs])))
        else:
            dims.append((name, _path_points(fs, "/srv/unrelated/example", absolute=not HOOKS[call].syscall)))
    dims.append(("calling process", _path_points(bins, "/usr/bin/python3")))
    if pids:  # read with int(), as the simulator reads matchPIDs values
        dims.append(("pid", _int_points([_parsed(int, v, "a PID") for v in pids], [4242], 1, 2**22)))
    keys: dict[str, list[str]] = {}
    for ps in (_pod_selector(d) or {} for d in docs):
        for k, v in (ps.get("matchLabels") or {}).items():
            keys.setdefault(str(k), []).append(str(v))
        for e in ps.get("matchExpressions") or []:
            keys.setdefault(str(e.get("key")), []).extend(str(v) for v in e.get("values") or [])
    ns_label = keys.pop(NS_LABEL, None)  # not a free property: it is the pod's namespace
    for k, vals in keys.items():
        vals = _uniq(vals) or ["example"]
        dims.append((f"label {k}", _uniq(vals + [vals[0] + "-canary"]) + [None]))
    spaces = _uniq([n for n in map(_namespace, docs) if n] + (ns_label or []))
    other = next(n for n in itertools.chain(("default", "other"), (f"other-{i}" for i in itertools.count(2))) if n not in spaces)
    dims.append(("namespace", spaces + [other, HOST]))
    if ns_label is not None:
        dims.append(("namespace label", [True]))  # one option: it adds no events, it tells _event to set the label
    return dims


def _event(call: str, point: dict[str, Any]) -> Event:
    ns = point["namespace"]
    labels = None if ns is HOST else {k[6:]: v for k, v in point.items() if k.startswith("label ") and v is not None}
    if labels is not None and point.get("namespace label"):
        labels[NS_LABEL] = ns
    ev: Event = {"process": point["calling process"], "pod_labels": labels, "namespace": ns, "pid": point.get("pid", 4242)}
    if call == "security_file_permission":
        ev.update(t=point["access"], path=point["path"])
    elif call == "security_bprm_check":
        ev.update(t="exec", path=point["executed binary"])
    elif call == "tcp_connect":
        ev.update(t="connect", daddr=point["address"], dport=point["port"])
    else:
        ev.update(t="syscall", syscall=call, args={str(i): point[_dim(call, i)] for i, _ in HOOKS[call].args})
    return ev


def _arg(call: str, index: int, ev: Event) -> Any:
    if _dim(call, index) == "access":
        return MAY_READ if ev["t"] == "file_read" else MAY_WRITE
    if ev["t"] == "connect":
        return {"daddr": ev["daddr"], "dport": ev["dport"]}
    return ev["args"][str(index)] if ev["t"] == "syscall" else ev["path"]


_ip = functools.lru_cache(maxsize=1 << 16)(ipaddress.ip_address)


class _Networks:
    """The values of a DAddr or NotDAddr filter, parsed once. `addr in nets` is the simulator's test (simulate._in_net:
    ip_address(addr) in ip_net(value), for any value), looked up by prefix length, so it costs the same for 3 values or
    3,000. An address is only ever in a network of its own family, as in the simulator and the kernel."""

    def __init__(self, values: list[Any]) -> None:
        self.by_len: dict[tuple[int, int], set[int]] = {}
        for v in values:
            try:
                net = ip_net(str(v))
            except ValueError as e:
                raise Unsupported(f"bad address {v!r}") from e
            host_bits = net.max_prefixlen - net.prefixlen
            self.by_len.setdefault((net.version, host_bits), set()).add(int(net.network_address) >> host_bits)

    def __contains__(self, addr: str) -> bool:
        a = _ip(addr)
        return any(int(a) >> bits in nets for (version, bits), nets in self.by_len.items() if version == a.version)


def _arg_test(call: str, f: Doc, arg_type: str) -> Callable[[Event], bool]:
    """One matchArgs filter as a test on an event. Addresses and ports are parsed here, once; every other operator is
    the simulator's _match_arg, given the argument's declared type as the simulator gives it."""
    op, index, values = f.get("operator"), f.get("index"), f.get("values") or []
    if op in ADDR_OPS:
        nets, inside = _Networks(values), op == "DAddr"
        return lambda ev: (_arg(call, index, ev)["daddr"] in nets) == inside
    if op in PORT_OPS:
        try:
            ranges = [port_range(str(v)) for v in values]
        except ValueError as e:
            raise Unsupported(f"bad port in {values!r}") from e
        listed = op == "DPort"
        return lambda ev: any(lo <= int(_arg(call, index, ev)["dport"]) <= hi for lo, hi in ranges) == listed
    return lambda ev: _match_arg(op, values, _arg(call, index, ev), arg_type)


class _Selector:
    """One selector, ready to test events: its filters in the order the policy lists them, each with its text."""

    def __init__(self, call: str, sel: Doc, declared: dict[Any, Any]) -> None:
        self.call, self.sel, self.actions = call, sel, _actions(sel)
        self.tests: list[tuple[str, Callable[[Event], bool]]] = []
        for group in FILTER_GROUPS:
            for f in sel.get(group) or []:
                if group == "matchArgs":
                    if f.get("index") not in declared:
                        raise Unsupported(f"matchArgs on undeclared index {f.get('index')}")
                    test = _arg_test(call, f, str(declared[f.get("index")]))
                elif group == "matchBinaries":
                    test = functools.partial(lambda f, ev: _match_binaries([f], ev["process"]), f)
                else:
                    test = functools.partial(lambda f, ev: _match_pids([f], ev["pid"]), f)
                self.tests.append((_filter_text(_filters(call, {group: [f]})[0]), test))

    def misses(self, ev: Event) -> Iterator[str]:
        """The filters the event does not satisfy."""
        return (text for text, ok in self.tests if not ok(ev))

    @functools.cached_property
    def verdict(self) -> str:
        return _actions_verdict(self.call, self.sel)  # raises Unsupported, as the simulator does, only once it matches

    @functools.cached_property
    def text(self) -> str:
        return _selector_text(self.call, self.sel)


class _Policy:
    """A policy prepared for replay. outcome() follows simulate.verdict: the first selector of a hook whose filters all
    match decides, and the strongest verdict over the policy's hooks wins."""

    def __init__(self, doc: Doc) -> None:
        self.doc = doc
        self.hooks: dict[str, list[list[_Selector]]] = {}
        for kp in _kprobes(doc):
            declared = {a.get("index"): a.get("type") for a in kp.get("args") or []}  # as simulate.verdict builds it
            self.hooks.setdefault(kp["call"], []).append([_Selector(kp["call"], s, declared) for s in _selectors(kp)])

    def applies(self, ev: Event) -> bool:
        return _workload_applies(self.doc, ev)

    def selectors(self, call: str) -> list[_Selector]:
        return [s for sels in self.hooks.get(call, []) for s in sels]

    def outcome(self, call: str, ev: Event) -> tuple[str, list[str], str]:
        """(verdict, actions that fire, the reason) for one event."""
        if not self.applies(ev):
            ns = _namespace(self.doc)
            if ns and ev["namespace"] != ns:
                return "none", [], f"outside namespace {ns}"
            return "none", [], ("a host process, and the policy selects pods" if ev["pod_labels"] is None
                                else f"outside pods {_scope_parts(self.doc)['pods']}")
        best, actions, why = "none", set(), "hook not used"
        for sels in self.hooks.get(call, []):
            for s in sels:
                miss = next(s.misses(ev), None)
                if miss is not None:
                    why = f"fails {miss}"
                    continue
                if RANK[s.verdict] > RANK[best]:
                    best = s.verdict
                if s.actions == ["NoPost"]:
                    why = f"exempted by {s.text}"
                else:
                    actions.update(s.actions)
                break
        return best, sorted(actions), " + ".join(sorted(actions)) or why


def _anchor(call: str, pol: _Policy, sel: _Selector, dims: list[tuple[str, list[Any]]]) -> tuple[int, ...]:
    """An event that satisfies the selector and the scope, found one property at a time."""
    a = [0] * len(dims)

    def misses(d: int, i: int) -> int:
        ev = _event(call, {n: o[i if j == d else a[j]] for j, (n, o) in enumerate(dims)})
        return sum(1 for _ in sel.misses(ev)) + (not pol.applies(ev))

    for _ in range(2):  # the scope is one yes or no over several properties, so it can need a second pass
        for d, (_, opts) in enumerate(dims):
            a[d] = min(range(len(opts)), key=lambda i: (misses(d, i), i != a[d], i))
    return tuple(a)


def _points(call: str, pols: list[_Policy], dims: list[tuple[str, list[Any]]], budget: int) -> tuple[list[tuple[int, ...]], int]:
    """Index tuples to test, and the size of the full grid. A small grid is tested whole. A large one keeps every event
    within one, then two, changes of an event that matches a selector, then a seeded random sample up to the budget."""
    sizes = [len(o) for _, o in dims]
    total = math.prod(sizes)
    if total <= budget:
        return list(itertools.product(*map(range, sizes))), total
    anchors = _uniq(_anchor(call, p, s, dims) for p in pols for s in p.selectors(call))
    seen = dict.fromkeys(anchors)
    for width in (1, 2):
        for a, ds in itertools.product(anchors, itertools.combinations(range(len(dims)), width)):
            for repl in itertools.product(*(range(sizes[d]) for d in ds)):
                if len(seen) >= budget:
                    return list(seen), total
                p = list(a)
                for d, i in zip(ds, repl):
                    p[d] = i
                seen[tuple(p)] = None
    rng = random.Random(0)
    for _ in range(budget * 3):
        if len(seen) >= budget:
            break
        seen[tuple(rng.randrange(s) for s in sizes)] = None
    return list(seen), total


def _event_row(call: str, ev: Event, labels_matter: bool) -> dict[str, Any]:
    if ev["t"] == "connect":
        target = f"[{ev['daddr']}]:{ev['dport']}" if ":" in ev["daddr"] else f"{ev['daddr']}:{ev['dport']}"
    elif ev["t"] == "syscall":
        target = f"{call}({', '.join(f'{_dim(call, int(i))}={v}' for i, v in ev['args'].items())})"
    else:
        target = ev["path"]
    labels = ev["pod_labels"]
    unlabeled = "(other labels)" if labels_matter else "(any pod)"
    pod = "(host)" if labels is None else ",".join(f"{k}={v}" for k, v in labels.items() if k != NS_LABEL) or unlabeled
    return {"event": ev["t"], "process": ev["process"], "target": target, "pod": pod, "namespace": ev["namespace"],
            "pid": ev["pid"]}


def replay_changes(old: Doc, new: Doc, max_events: int = MAX_EVENTS) -> dict[str, Any]:
    """Replay the generated events against both policies. `changed` has the most typical events first; each row keeps
    its event under "_event" for spot_check, and `sample` holds a fixed sample of all the replayed events."""
    calls = _uniq(kp["call"] for d in (old, new) for kp in _kprobes(d))
    po, pn = _Policy(old), _Policy(new)
    values = sum(len(f.get("values") or []) for d in (old, new) for kp in _kprobes(d) for s in _selectors(kp)
                 for g in FILTER_GROUPS for f in s.get(g) or [])
    spot = max(8, min(SPOT_CHECKS, SPOT_VALUE_TESTS // max(1, values)))
    matrix: Counter = Counter()
    ranked: list[tuple[int, dict[str, Any]]] = []
    sample: list[tuple[Event, str, str]] = []
    rng = random.Random(0)
    tested = grid = 0
    for call in calls:
        dims = _hook_dims(call, [old, new])
        points, size = _points(call, [po, pn], dims, max(1, max_events // len(calls)))
        labels_matter = any(n.startswith("label ") for n, _ in dims)
        grid += size
        tested += len(points)
        picked = set(rng.sample(range(len(points)), min(spot, len(points))))
        for k, p in enumerate(points):
            ev = _event(call, {n: opts[i] for (n, opts), i in zip(dims, p)})
            (vo, ao, wo), (vn, an, wn) = po.outcome(call, ev), pn.outcome(call, ev)
            matrix[(vo, vn)] += 1
            if k in picked:
                sample.append((ev, vo, vn))
            if vo != vn or ao != an:
                ranked.append((sum(p), {**_event_row(call, ev, labels_matter), "old": vo, "new": vn, "old_why": wo, "new_why": wn,
                                        "direction": DIRECTION.get((vo, vn), "action-changed"), "_event": ev}))
    ranked.sort(key=lambda r: r[0])
    return {"tested": tested, "grid": grid, "matrix": matrix, "changed": [r for _, r in ranked], "sample": sample,
            "spot": spot}


def spot_check(old: Doc, new: Doc, checks: Iterable[tuple[Event, str, str]]) -> int:
    """Replay events again through the simulator itself (simulate.verdict) and stop on any verdict that differs from
    the fast replay. Returns how many events were checked."""
    n = 0
    for ev, vo, vn in checks:
        n += 1
        got = verdict(old, ev), verdict(new, ev)
        if got != (vo, vn):
            raise DiffError(f"internal check failed: the simulator gives {got[0]} -> {got[1]} for {ev!r}, the replay "
                            f"gave {vo} -> {vn}. Please report this.")
    return n


def pick_examples(changed: list[dict[str, Any]], limit: int) -> list[dict[str, Any]]:
    """A varied sample: round robin over kinds of change, and within each a new reason, then a new target, first."""
    if limit <= 0 or len(changed) <= limit:
        return changed
    groups: dict[tuple[str, str], list[list[dict[str, Any]]]] = {}
    seen: set[Any] = set()
    for r in changed:
        kind = (r["old"], r["new"])
        why, target = (kind, "why", r["old_why"], r["new_why"]), (kind, "target", r["target"])
        groups.setdefault(kind, [[], [], []])[0 if why not in seen else 1 if target not in seen else 2].append(r)
        seen |= {why, target}
    queues = [itertools.chain(*tiers) for tiers in groups.values()]
    mixed = (r for row in itertools.zip_longest(*queues) for r in row if r is not None)
    return list(itertools.islice(mixed, limit))


# ---------------------------------------------------------------- the diff

def _load(text: str, label: str) -> VerifyResult:
    r = verify_text(text)
    if r.refusal:
        raise DiffError(f"{label} is a refusal, not a policy")
    if not r.valid:
        errs = [f"{layer}: {e}" for layer, es in r.errors.items() for e in es]
        raise DiffError(f"{label} does not pass the verifier. " + "; ".join(errs[:4]))
    return r


def diff_policies(old_text: str, new_text: str, old_label: str = "old", new_label: str = "new",
                  max_events: int = MAX_EVENTS, examples: int = 12) -> dict[str, Any]:
    """The whole comparison as plain data. Raises DiffError when the policies cannot be compared."""
    ro, rn = _load(old_text, old_label), _load(new_text, new_label)
    try:
        rep = replay_changes(ro.doc, rn.doc, max_events)
        shown = pick_examples(rep["changed"], examples)
        rechecked = spot_check(ro.doc, rn.doc, itertools.chain(
            ((r["_event"], r["old"], r["new"]) for r in shown[:rep["spot"]]), rep["sample"]))
        for r in rep["changed"]:
            del r["_event"]
        changes, unmodeled = structural_changes(ro.doc, rn.doc), unmodeled_changes(ro.doc, rn.doc)
        sides = {}
        for key, label, r in (("old", old_label, ro), ("new", new_label, rn)):
            text, source = _readback(r)
            sides[key] = {"label": label, "name": str(r.doc["metadata"].get("name", "")), "readback": text,
                          "readback_source": source, "lint_findings": r.lint_findings}
    except (Unsupported, ValueError, KeyError, TypeError, AttributeError) as e:
        raise DiffError(f"the simulator cannot replay these policies ({type(e).__name__}: {e})") from e
    m = rep["matrix"]
    counts = Counter(r["direction"] for r in rep["changed"])
    directions = [d for d in MEANING if counts[d]]
    if not directions:
        classification = EQUIVALENT
    elif len(directions) > 1 or directions == ["action-changed"]:
        classification = "mixed"  # kill against deny, or an alert with a rate limit: neither is simply stronger
    else:
        classification = directions[0]
    return {
        "schema_version": 1, "classification": classification, "directions": directions, "basis": BASIS, **sides,
        "changes": changes, "unmodeled_changes": unmodeled, "rollout_notes": rollout_notes(ro.doc, rn.doc),
        "new_findings": sorted(set(rn.lint_findings) - set(ro.lint_findings)),
        "resolved_findings": sorted(set(ro.lint_findings) - set(rn.lint_findings)),
        "events": {
            "tested": rep["tested"], "grid": rep["grid"], "whole_grid": rep["tested"] == rep["grid"],
            "changed": len(rep["changed"]), "by_direction": {d: counts[d] for d in directions},
            "new_blocks": m[("none", "block")] + m[("alert", "block")],
            "lost_blocks": m[("block", "none")] + m[("block", "alert")],
            "matrix": {o: {n: m[(o, n)] for n in VERDICTS} for o in VERDICTS},
            "rechecked_by_simulator": rechecked,
        },
        "examples": shown,
    }


def gate(d: dict[str, Any], fail_on: Iterable[str]) -> list[str]:
    """The requested gates that this diff trips."""
    hit = set(d["directions"])
    for name, on in (("mixed", d["classification"] == "mixed"), ("new-blocks", d["events"]["new_blocks"]),
                     ("lost-blocks", d["events"]["lost_blocks"]), ("new-findings", d["new_findings"]),
                     ("unmodeled", d["unmodeled_changes"])):
        if on:
            hit.add(name)
    if hit:
        hit.add("any")
    wanted = set(fail_on)
    return [g for g in GATES if g in wanted and g in hit]


# ---------------------------------------------------------------- output

COLOR = {"widened": "yellow", "narrowed": "cyan", "escalated": "red", "de-escalated": "magenta", "mixed": "yellow",
         EQUIVALENT: "green", "block": "red", "alert": "yellow", "none": "dim"}


def _clean(s: Any) -> str:
    """Policy text is untrusted: no control characters reach the terminal."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(s))


def _summary(d: dict[str, Any]) -> list[str]:
    ev = d["events"]

    def events(n: int) -> str:
        return f"{n:,} tested event{'' if n == 1 else 's'}"

    if not d["directions"]:
        return ["No tested event changes verdict or action."]
    out = [f"{MEANING[k]} ({k}, {events(ev['by_direction'][k])})" for k in d["directions"]]
    if ev["new_blocks"]:
        out.append(f"Blocked now and not before: {events(ev['new_blocks'])}.")
    if ev["lost_blocks"]:
        out.append(f"Blocked before and not now: {events(ev['lost_blocks'])}.")
    return out


def _coverage(ev: dict[str, Any]) -> str:
    how = ("events, every combination of the generated values" if ev["whole_grid"] else
           f"of {ev['grid']:,} combinations of the generated values, starting with the neighbors of matching events")
    return f"Replayed {ev['tested']:,} {how}. Counts describe this test grid, not your traffic."


def _why(r: dict[str, Any]) -> str:
    if r["direction"] == "widened":
        return f"old: {r['old_why']}"
    if r["direction"] == "narrowed":
        return f"new: {r['new_why']}"
    return f"{r['old_why']} -> {r['new_why']}"


def _where(r: dict[str, Any]) -> str:
    return r["pod"] + (f" ns={r['namespace']}" if r["namespace"] else "")


def print_rich(d: dict[str, Any], con: Any) -> None:
    from rich.table import Table
    from rich.text import Text

    def text(s: Any, style: str = "") -> Text:
        return Text(_clean(s), style=style)

    cls = d["classification"]
    con.print(Text.assemble(("Policy diff: ", "bold"), (cls, f"bold {COLOR[cls]}")))
    for line in _summary(d):
        con.print(text(line))
    for note in d["unmodeled_changes"]:
        con.print(text(f"Not modeled by the simulator, review by hand: {note}", "bold yellow"))
    for f in d["new_findings"]:
        con.print(text(f"New safety finding: {f}", "bold red"))
    for f in d["resolved_findings"]:
        con.print(text(f"Resolved safety finding: {f}", "green"))
    for n in d["rollout_notes"]:
        con.print(text(f"Rollout: {n}"))

    t = Table(title="In words", title_justify="left", show_header=False)
    t.add_column(no_wrap=True)
    t.add_column(overflow="fold")
    for k in ("old", "new"):
        t.add_row(k, text(d[k]["readback"]))
    con.print(t)
    if d["old"]["readback"] == d["new"]["readback"] and d["changes"]:
        con.print(text("The two sentences are identical although the policies differ. Use the table below.", "yellow"))

    if d["changes"]:
        t = Table(title="What was edited", title_justify="left")
        for c in ("field", "where", "old", "new"):
            t.add_column(c, overflow="fold")
        for c in d["changes"]:
            t.add_row(c["field"], text(c["where"]), text(c["old"], "red"), text(c["new"], "green"))
        con.print(t)
    else:
        con.print("No change in hook, scope, filters or action.")

    if d["examples"]:
        t = Table(title=f"Events that change ({len(d['examples'])} of {d['events']['changed']:,} shown)", title_justify="left")
        t.add_column("verdict", no_wrap=True)
        for c in ("event", "target", "process", "pod", "why"):
            t.add_column(c, overflow="fold")
        for r in d["examples"]:
            t.add_row(Text.assemble((r["old"], COLOR[r["old"]]), " -> ", (r["new"], COLOR[r["new"]])), r["event"],
                      text(r["target"]), text(r["process"]), text(_where(r)), text(_why(r)))
        con.print(t)
    con.print(text(_coverage(d["events"])))
    con.print(text(d["basis"], "italic"))


def to_markdown(d: dict[str, Any]) -> str:
    """For a pull request comment or a CI step summary."""
    def cell(s: Any) -> str:
        s = re.sub(r"([\\`*_\[\]<>|~])", r"\\\1", _clean(s).replace("&", "&amp;"))
        return s.replace("@", "&#64;")  # policy text must not notify anyone

    def table(head: list[str], rows: Iterable[list[Any]]) -> list[str]:
        return ["| " + " | ".join(head) + " |", "|" + "---|" * len(head),
                *("| " + " | ".join(map(cell, r)) + " |" for r in rows), ""]

    out = [f"### Policy diff: {d['classification']}", ""]
    out += [f"- {x}" for x in _summary(d)]
    out += [f"- **Not modeled by the simulator, review by hand:** {cell(x)}" for x in d["unmodeled_changes"]]
    out += [f"- **New safety finding:** {cell(x)}" for x in d["new_findings"]]
    out += [f"- Resolved safety finding: {cell(x)}" for x in d["resolved_findings"]]
    out += [f"- Rollout: {cell(x)}" for x in d["rollout_notes"]]
    out += ["", f"**Old:** {cell(d['old']['readback'])}", "", f"**New:** {cell(d['new']['readback'])}", ""]
    if d["changes"]:
        head = ["field", "where", "old", "new"]
        out += table(head, ([c[k] for k in head] for c in d["changes"]))
    if d["examples"]:
        out += [f"Events that change ({len(d['examples'])} of {d['events']['changed']:,} shown):", ""]
        out += table(["verdict", "event", "target", "process", "pod", "why"],
                     ([f"{r['old']} to {r['new']}", r["event"], r["target"], r["process"], _where(r), _why(r)]
                      for r in d["examples"]))
    return "\n".join(out + [f"{_coverage(d['events'])} {d['basis']}"])


def _read(arg: str) -> str:
    raw = sys.stdin.buffer.read() if arg == "-" else Path(arg).read_bytes()
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise DiffError(f"{'standard input' if arg == '-' else arg} is not UTF-8 text ({e.reason} at byte {e.start})") from e


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m tetrascribe.policy_diff",
                                description="What changes in behavior between two TracingPolicy files. " + BASIS,
                                epilog="Exit codes: 0 no gated change, 1 a gated change, 2 the policies cannot be compared.")
    p.add_argument("old", help="policy file, or - for standard input")
    p.add_argument("new", help="policy file, or - for standard input")
    fmt = p.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true", help="machine-readable output")
    fmt.add_argument("--markdown", action="store_true", help="output for a pull request comment or step summary")
    p.add_argument("--fail-on", default="any", metavar="LIST",
                   help=f"comma-separated changes that exit 1 (default any): {', '.join(GATES)}")
    p.add_argument("--examples", type=int, default=12, metavar="N", help="changed events to list, 0 for all (default 12)")
    p.add_argument("--max-events", type=int, default=MAX_EVENTS, metavar="N", help=f"replay budget (default {MAX_EVENTS})")
    a = p.parse_args(argv)
    fail_on = [g.strip() for g in a.fail_on.split(",") if g.strip()]
    if not fail_on or set(fail_on) - set(GATES):
        p.error(f"--fail-on takes {', '.join(GATES)}; got {a.fail_on!r}")
    if "none" in fail_on and len(fail_on) > 1:
        p.error("--fail-on none cannot be combined with other gates")
    if not 100 <= a.max_events <= MAX_EVENTS_CAP:
        p.error(f"--max-events must be between 100 and {MAX_EVENTS_CAP:,}")
    if a.examples < 0:
        p.error("--examples must be 0 (all) or more")
    if a.old == a.new == "-":
        p.error("only one policy can come from standard input")
    if isinstance(sys.stdout, io.TextIOWrapper):
        sys.stdout.reconfigure(errors="backslashreplace")  # a legacy Windows code page must not crash the report
    try:
        d = diff_policies(_read(a.old), _read(a.new), a.old, a.new, a.max_events, a.examples)
    except (DiffError, OSError) as e:
        if a.json:
            print(json.dumps({"schema_version": 1, "error": str(e),
                              "gate": {"fail_on": fail_on, "tripped": [], "exit_code": 2}}, indent=2))
        print(f"cannot compare: {_clean(e)}", file=sys.stderr)
        return 2
    tripped = gate(d, fail_on)
    code = 1 if tripped else 0
    d["gate"] = {"fail_on": fail_on, "tripped": tripped, "exit_code": code}
    if a.json:
        print(json.dumps(d, indent=2))
    elif a.markdown:
        print(to_markdown(d))
    else:
        from rich.console import Console

        con = Console()
        print_rich(d, con)
        con.print(f"[red]Exit 1, gate tripped: {', '.join(tripped)}[/]" if tripped else
                  f"[green]Exit 0, gate clear: {', '.join(fail_on)}[/]")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
