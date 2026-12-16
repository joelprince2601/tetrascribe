"""Build verifier-guided repair rows from data/train.jsonl: a wrong draft, the checkers' findings, the gold fix.

  python scripts/build_repair_data.py                 # data/repair_rows.jsonl and data/repair_report.json
  python scripts/build_repair_data.py --target 600 --out-dir /tmp/x   # a smaller build elsewhere

Every row's prompt is tetrascribe.repair.repair_prompt(request, draft, findings_for(request, draft)) and its
completion is the training row's own gold: the rendered policy, or the refusal line for a request that must be refused.

Drafts are deterministic, seeded mutations of the gold policy (one fault, or two to three for multi-fault rows), or,
for must-refuse requests, a policy that answers the request anyway. A mutated draft is kept only if the verifier or
the request guard actually objects to it (findings_for is not empty); about 15 percent of rows are no-op rows whose
draft is the gold itself, with no findings, and whose completion is that draft unchanged. A training row is used as a
source only if its gold has no findings, so a corrected policy never carries a finding forward.

Hygiene: this reads data/train.jsonl and nothing else. It never opens eval_sets/ or outputs/, and a replacement value
for a swapped literal comes only from values that already occur in train.jsonl's gold policies (and never from the
held-out pools in tetrascribe.data.pools).
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import random
import re
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.catalog import BROAD_PREFIXES, HOOKS, MAY_READ, MAY_WRITE  # noqa: E402
from tetrascribe.data.gate import gate_policy, gate_refusal  # noqa: E402
from tetrascribe.data.pools import ALL_HELDOUT_VALUES, BINARIES  # noqa: E402
from tetrascribe.guard import read_request  # noqa: E402
from tetrascribe.repair import estimate_tokens, findings_for, repair_prompt  # noqa: E402

TRAIN = ROOT / "data" / "train.jsonl"
SEED = 3
TARGET = 3000
NOOP_SHARE = 0.15
MULTI_SHARE = 0.10
REFUSAL_MAX = 300

# relative weight of each single-fault mutation in the rows that are neither no-op, refusal nor multi-fault
WEIGHTS: dict[str, float] = {
    "audit_escalated": 2.0,
    "value_swapped": 1.5,
    "wrong_operator": 1.3,
    "scope_dropped": 1.3,
    "broad_prefix_enforce": 1.2,
    "wrong_hook": 1.2,
    "daddr_hostname": 1.0,
    "override_on_tcp_connect": 1.0,
    "value_dropped": 1.0,
    "duplicate_key": 1.0,
    "invalid_argerror": 0.9,
    "wrong_arg_index": 0.9,
    "wrong_arg_type": 0.9,
    "enforce_dropped": 0.8,
    "access_flipped": 0.8,
    "kube_system_enforce": 0.6,
    "namespace_wrong_kind": 0.6,
}
DESCRIPTIONS: dict[str, str] = {
    "audit_escalated": "an audit request answered with Sigkill or Override",
    "value_swapped": "a path, binary, address, port, label or namespace replaced by another one from the training data",
    "wrong_operator": "Equal and Prefix (or Postfix) confused, or a filter negated: NotEqual, NotDAddr, NotDPort, NotIn",
    "scope_dropped": "pod labels, namespace or both dropped",
    "broad_prefix_enforce": "an enforcing path filter widened to a whole system directory with Prefix",
    "wrong_hook": "a hook outside the catalog, or the hook of another family",
    "daddr_hostname": "a hostname or host:port in DAddr / NotDAddr",
    "override_on_tcp_connect": "Override on tcp_connect, which cannot be overridden",
    "value_dropped": "one value of a list dropped (path, binary, address, port, label)",
    "duplicate_key": "a duplicate YAML key (matchArgs, values, matchActions or operator written twice)",
    "invalid_argerror": "Override with an argError that is missing, not an integer, or not a negative errno",
    "wrong_arg_index": "a matchArgs index that is not declared, or 1-based argument indexes",
    "wrong_arg_type": "a wrong argument type, a wrong syscall flag, or a missing returnArg",
    "enforce_dropped": "an enforcement request answered with an audit policy",
    "access_flipped": "read and write confused, or the access mask dropped",
    "kube_system_enforce": "enforcement moved into the kube-system namespace",
    "namespace_wrong_kind": "metadata.namespace on a cluster-scoped TracingPolicy, which Kubernetes drops",
    "answers_refusal": "a policy written for a request that must be refused",
    "multi_fault": "two or three of the mutations above in one draft, each adding at least one finding",
    "noop": "the gold policy itself: no findings, the completion is the draft unchanged",
}
# multi-fault drafts never combine mutations that undo or contradict each other
CONFLICTS = {
    frozenset({"audit_escalated", "enforce_dropped"}),
    frozenset({"scope_dropped", "namespace_wrong_kind"}),
    frozenset({"scope_dropped", "kube_system_enforce"}),
    frozenset({"namespace_wrong_kind", "kube_system_enforce"}),
    frozenset({"wrong_hook", "wrong_arg_type"}),
    frozenset({"wrong_hook", "wrong_arg_index"}),
    frozenset({"override_on_tcp_connect", "invalid_argerror"}),
    frozenset({"override_on_tcp_connect", "enforce_dropped"}),
}


# --------------------------------------------------------------------------- YAML in render.py's style

PLAIN_VALUE_KEYS = {"apiVersion", "kind", "action"}
PLAIN_KEY = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]*")
PLAIN_VALUE = re.compile(r"[A-Za-z][A-Za-z0-9_./-]*")


def _scalar(key: Any, v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return "null"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if key in PLAIN_VALUE_KEYS and PLAIN_VALUE.fullmatch(s) and s.lower() not in ("true", "false", "null", "yes", "no"):
        return s
    return json.dumps(s, ensure_ascii=False)


def _key(k: Any) -> str:
    return str(k) if isinstance(k, str) and PLAIN_KEY.fullmatch(k) else json.dumps(str(k), ensure_ascii=False)


def _emit_map(m: dict[str, Any], ind: int, out: list[str]) -> None:
    pad = " " * ind
    for k, v in m.items():
        if isinstance(v, dict) and v:
            out.append(f"{pad}{_key(k)}:")
            _emit_map(v, ind + 2, out)
        elif isinstance(v, list) and v:
            out.append(f"{pad}{_key(k)}:")
            _emit_seq(v, ind, out, k)
        elif isinstance(v, (dict, list)):
            out.append(f"{pad}{_key(k)}: {'{}' if isinstance(v, dict) else '[]'}")
        else:
            out.append(f"{pad}{_key(k)}: {_scalar(k, v)}")


def _emit_seq(xs: list[Any], ind: int, out: list[str], parent: Any) -> None:
    pad = " " * ind
    for x in xs:
        if isinstance(x, dict) and x:
            sub: list[str] = []
            _emit_map(x, ind + 2, sub)
            sub[0] = pad + "- " + sub[0][ind + 2:]
            out += sub
        elif isinstance(x, (dict, list)):
            out.append(f"{pad}- {json.dumps(x, ensure_ascii=False)}")
        else:
            out.append(f"{pad}- {_scalar(parent, x)}")


def emit(doc: dict[str, Any]) -> str:
    """A policy dict as YAML in the layout render.py writes (so a draft looks like the model's own output)."""
    out: list[str] = []
    _emit_map(doc, 0, out)
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------- policy access helpers

def kprobe(doc: dict[str, Any]) -> dict[str, Any]:
    return doc["spec"]["kprobes"][0]


def selector(doc: dict[str, Any], create: bool = False) -> dict[str, Any] | None:
    kp = kprobe(doc)
    sels = kp.get("selectors")
    if not sels:
        if not create:
            return None
        kp["selectors"] = [{}]
        sels = kp["selectors"]
    return sels[0]


def prune(doc: dict[str, Any]) -> None:
    """Drop empty selector fields and an empty selector list, as render.py never writes them."""
    kp = kprobe(doc)
    for sel in kp.get("selectors") or []:
        for k in [k for k, v in sel.items() if v in ([], {}, None)]:
            del sel[k]
    if kp.get("selectors") is not None and not any(kp["selectors"]):
        del kp["selectors"]


def actions(doc: dict[str, Any]) -> list[str]:
    sel = selector(doc)
    return [a.get("action") for a in (sel or {}).get("matchActions") or []]


def set_action(doc: dict[str, Any], action: str | None) -> None:
    sel = selector(doc, create=True)
    if action is None:
        sel.pop("matchActions", None)
    else:
        act: dict[str, Any] = {"action": action}
        if action == "Override":
            act["argError"] = -1
        sel["matchActions"] = [act]
    prune(doc)


def set_namespace(doc: dict[str, Any], ns: str | None, kind: str | None = None) -> None:
    md = doc["metadata"]
    new_md: dict[str, Any] = {"name": md["name"]}
    if ns is not None:
        new_md["namespace"] = ns
    for k, v in md.items():
        if k not in ("name", "namespace"):
            new_md[k] = v
    doc["metadata"] = new_md
    doc["kind"] = kind or ("TracingPolicyNamespaced" if ns is not None else "TracingPolicy")


def path_args(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """matchArgs entries on the path argument of a file or exec hook."""
    if kprobe(doc).get("call") not in ("security_file_permission", "security_bprm_check"):
        return []
    return [m for m in (selector(doc) or {}).get("matchArgs") or [] if m.get("index") == 0]


# --------------------------------------------------------------------------- vocabulary from train.jsonl golds

def value_kind(call: str, m: dict[str, Any]) -> str | None:
    """What a matchArgs value names, so a swap replaces it with a value of the same kind and operator class."""
    op = m.get("operator")
    if op in ("DAddr", "NotDAddr"):
        return "addr"
    if op in ("DPort", "NotDPort"):
        return "port"
    cls = {"NotEqual": "Equal"}.get(op, op)
    if call == "security_file_permission" and m.get("index") == 0:
        return f"path:{cls}"
    if call == "security_bprm_check" and m.get("index") == 0:
        return f"exec:{cls}"
    if call == "sys_setuid":
        return "uid"
    if call in ("sys_mount", "sys_pivot_root"):
        return f"{call}:{m.get('index')}:{cls}"
    return None


class Vocab:
    """Literal values that occur in the gold policies of train.jsonl, by kind. Held-out values are excluded."""

    def __init__(self, rows: list[dict[str, Any]]):
        kinds: dict[str, dict[str, None]] = defaultdict(dict)
        for r in rows:
            ir = r.get("gold_ir")
            if not ir:
                continue
            for m in ir["match"]:
                kind = value_kind(ir["hook"], m)
                for v in m["values"]:
                    if kind:
                        kinds[kind][v] = None
            if ir["binaries"]:
                for v in ir["binaries"]["values"]:
                    kinds["binary"][v] = None
            for k, v in ir["pod_labels"].items():
                kinds[f"label:{k}"][v] = None
            if ir["namespace"]:
                kinds["namespace"][ir["namespace"]] = None
        self.kinds = {k: sorted(v for v in vs if v not in ALL_HELDOUT_VALUES) for k, vs in kinds.items()}

    def other(self, kind: str, avoid: set[str], rng: random.Random, text: str) -> str | None:
        """A value of this kind that is not in `avoid` and does not occur in the request text."""
        pool = [v for v in self.kinds.get(kind, []) if v not in avoid and v.lower() not in text.lower()]
        return rng.choice(pool) if pool else None


# --------------------------------------------------------------------------- mutations

class Ctx:
    def __init__(self, row: dict[str, Any], rng: random.Random, vocab: Vocab):
        self.row = row
        self.request = row["prompt"]
        self.rng = rng
        self.vocab = vocab


Mutation = Callable[[dict[str, Any], Ctx], bool]  # mutates the doc in place; False when it does not apply

NOT_IN_CATALOG = {
    "security_file_permission": ["security_file_open", "fd_install", "sys_openat", "vfs_read", "vfs_write", "security_inode_permission"],
    "security_bprm_check": ["sys_execve", "security_bprm_creds_for_exec", "sched_process_exec", "do_execve"],
    "tcp_connect": ["tcp_v4_connect", "sys_connect", "security_socket_connect", "tcp_sendmsg", "inet_stream_connect"],
    "sys_mount": ["__x64_sys_mount", "do_mount", "security_sb_mount"],
    "sys_ptrace": ["__x64_sys_ptrace", "security_ptrace_access_check"],
    "sys_setuid": ["__x64_sys_setuid", "sys_setresuid", "security_task_fix_setuid"],
    "sys_pivot_root": ["__x64_sys_pivot_root", "security_sb_pivotroot"],
}


def m_wrong_hook(doc: dict[str, Any], c: Ctx) -> bool:
    kp = kprobe(doc)
    call = kp.get("call")
    if call not in NOT_IN_CATALOG:
        return False
    if c.rng.random() < 0.7:
        kp["call"] = c.rng.choice(NOT_IN_CATALOG[call])
        if kp["call"].startswith(("sys_", "__x64_sys_")):
            kp["syscall"] = True
    else:  # a real catalog hook of another family, with this hook's argument layout
        fam = HOOKS[call].family
        kp["call"] = c.rng.choice(sorted(h for h, hk in HOOKS.items() if hk.family != fam))
    return True


def m_wrong_arg_index(doc: dict[str, Any], c: Ctx) -> bool:
    kp = kprobe(doc)
    declared = {a["index"] for a in kp.get("args") or []}
    margs = (selector(doc) or {}).get("matchArgs") or []
    options = []
    if margs:
        options.append("shift_match")
    if kp.get("args"):
        options.append("one_based")
    if not options:
        return False
    how = c.rng.choice(options)
    if how == "shift_match":
        m = c.rng.choice(margs)
        free = sorted(i for i in range(0, 4) if i != m["index"] and (i not in declared or kp["call"] == "security_file_permission"))
        m["index"] = c.rng.choice(free)
    else:
        for a in kp["args"]:
            a["index"] += 1
    return True


ARG_TYPE_SWAPS = {
    "file": ["path", "string", "filename", "fd"],
    "int": ["uint32", "int32", "long"],
    "linux_binprm": ["file", "string", "path", "filename"],
    "sock": ["sockaddr", "socket", "skb"],
    "string": ["char_buf", "filename", "path"],
}


def m_wrong_arg_type(doc: dict[str, Any], c: Ctx) -> bool:
    kp = kprobe(doc)
    options = ["type", "syscall_flag"]
    if kp.get("returnArg"):
        options.append("no_return_arg")
    how = c.rng.choice(options)
    if how == "type":
        a = c.rng.choice(kp["args"])
        a["type"] = c.rng.choice(ARG_TYPE_SWAPS[a["type"]])
    elif how == "syscall_flag":
        kp["syscall"] = not kp["syscall"]
    else:
        del kp["returnArg"]
    return True


def _broad(v: str) -> str | None:
    if not v.startswith("/"):
        return {"id_rsa": "/root", "id_ed25519": "/root", ".kube/config": "/root", "kubeconfig": "/root",
                ".pem": "/etc", ".key": "/etc"}.get(v, "/home")
    inside = sorted((b for b in BROAD_PREFIXES if b != "/" and v.startswith(b + "/")), key=len)
    if inside:
        return inside[0] if len(inside) == 1 or v.count("/") <= 2 else inside[-1]
    top = "/" + v.strip("/").split("/")[0]
    return top if top != v else None


def m_broad_prefix_enforce(doc: dict[str, Any], c: Ctx) -> bool:
    if not actions(doc) or not path_args(doc):
        return False
    m = path_args(doc)[0]
    broad = _broad(c.rng.choice(m["values"]))
    if broad is None or (m["operator"] == "Prefix" and m["values"] == [broad]):
        return False
    m["operator"], m["values"] = "Prefix", [broad]
    return True


def m_scope_dropped(doc: dict[str, Any], c: Ctx) -> bool:
    has_labels = bool((doc["spec"].get("podSelector") or {}).get("matchLabels"))
    has_ns = "namespace" in doc["metadata"]
    options = (["labels"] if has_labels else []) + (["namespace"] if has_ns else []) + (["both"] if has_labels and has_ns else [])
    if not options:
        return False
    how = c.rng.choice(options)
    if how in ("labels", "both"):
        labels = doc["spec"]["podSelector"]["matchLabels"]
        if how == "labels" and len(labels) > 1 and c.rng.random() < 0.5:
            del labels[c.rng.choice(sorted(labels))]  # one of several labels
        else:
            del doc["spec"]["podSelector"]
    if how in ("namespace", "both"):
        set_namespace(doc, None)
    return True


def m_namespace_wrong_kind(doc: dict[str, Any], c: Ctx) -> bool:
    if "namespace" not in doc["metadata"] or doc["kind"] != "TracingPolicyNamespaced":
        return False
    doc["kind"] = "TracingPolicy"
    return True


def m_audit_escalated(doc: dict[str, Any], c: Ctx) -> bool:
    if actions(doc):
        return False
    call = kprobe(doc).get("call")
    capable = call in HOOKS and HOOKS[call].override_capable
    set_action(doc, "Override" if capable and c.rng.random() < 0.4 else "Sigkill")
    return True


def m_enforce_dropped(doc: dict[str, Any], c: Ctx) -> bool:
    if not actions(doc):
        return False
    set_action(doc, None)
    return True


def m_override_on_tcp_connect(doc: dict[str, Any], c: Ctx) -> bool:
    if kprobe(doc).get("call") != "tcp_connect" or actions(doc) != ["Sigkill"]:
        return False
    set_action(doc, "Override")
    return True


WELL_KNOWN_HOSTS = {"169.254.169.254": "metadata.google.internal", "127.0.0.1": "localhost", "10.96.0.10": "kube-dns.kube-system.svc"}


def m_daddr_hostname(doc: dict[str, Any], c: Ctx) -> bool:
    if kprobe(doc).get("call") != "tcp_connect":
        return False
    margs = (selector(doc) or {}).get("matchArgs") or []
    addr = [m for m in margs if m.get("operator") in ("DAddr", "NotDAddr")]
    if not addr:
        return False
    m = c.rng.choice(addr)
    i = c.rng.randrange(len(m["values"]))
    ip = m["values"][i].split("/")[0]
    host = WELL_KNOWN_HOSTS.get(ip)
    if host and c.rng.random() < 0.6:
        m["values"][i] = host
        return True
    ports = [p for p in margs if p.get("operator") == "DPort"]
    if ports and len(ports[0]["values"]) == 1 and len(addr) == 1 and len(m["values"]) == 1:
        m["values"][i] = f"{ip}:{ports[0]['values'][0]}"  # the port folded into the address, its own filter dropped
        margs.remove(ports[0])
    else:
        m["values"][i] = f"{m['values'][i]}:{c.rng.choice(['443', '80', '8080'])}"
    return True


OP_FLIPS = {"Equal": ["Prefix", "Postfix"], "Prefix": ["Equal"], "Postfix": ["Equal", "Prefix"], "NotEqual": ["Equal"],
            "DAddr": ["NotDAddr"], "NotDAddr": ["DAddr"], "DPort": ["NotDPort"], "NotDPort": ["DPort"]}


def m_wrong_operator(doc: dict[str, Any], c: Ctx) -> bool:
    kp = kprobe(doc)
    types = {a.get("index"): a.get("type") for a in kp.get("args") or []}
    sel = selector(doc) or {}
    cands: list[tuple[str, dict[str, Any]]] = []
    for m in sel.get("matchArgs") or []:
        op, t = m.get("operator"), types.get(m.get("index"))
        if op in ("DAddr", "NotDAddr", "DPort", "NotDPort") and t == "sock":
            cands.append(("arg", m))
        elif op in ("Equal", "Prefix", "Postfix", "NotEqual") and t in ("file", "linux_binprm", "string", "path"):
            cands.append(("arg", m))
    for b in sel.get("matchBinaries") or []:
        cands.append(("bin", b))
    if not cands:
        return False
    what, m = c.rng.choice(cands)
    if what == "bin":
        m["operator"] = "NotIn" if m["operator"] == "In" else "In"
    else:
        new = c.rng.choice(OP_FLIPS[m["operator"]])
        if new == "Postfix" and any(len(v.encode()) > 127 for v in m["values"]):
            new = "Prefix"
        m["operator"] = new
    return True


def m_value_dropped(doc: dict[str, Any], c: Ctx) -> bool:
    sel = selector(doc) or {}
    lists = [m["values"] for m in sel.get("matchArgs") or [] if len(m.get("values") or []) > 1]
    lists += [b["values"] for b in sel.get("matchBinaries") or [] if len(b.get("values") or []) > 1]
    labels = (doc["spec"].get("podSelector") or {}).get("matchLabels") or {}
    if len(labels) > 1:
        lists.append(labels)  # type: ignore[arg-type]
    if not lists:
        return False
    target = c.rng.choice(lists)
    if isinstance(target, dict):
        del target[c.rng.choice(sorted(target))]
    else:
        del target[c.rng.randrange(len(target))]
    return True


def m_value_swapped(doc: dict[str, Any], c: Ctx) -> bool:
    call = kprobe(doc)["call"]
    sel = selector(doc) or {}
    slots: list[tuple[str, Any, Any]] = []  # (kind, container, key or index)
    for m in sel.get("matchArgs") or []:
        kind = value_kind(call, m)
        if kind:
            slots += [(kind, m["values"], i) for i in range(len(m["values"]))]
    for b in sel.get("matchBinaries") or []:
        slots += [("binary", b["values"], i) for i in range(len(b["values"]))]
    labels = (doc["spec"].get("podSelector") or {}).get("matchLabels") or {}
    slots += [(f"label:{k}", labels, k) for k in sorted(labels)]
    if "namespace" in doc["metadata"]:
        slots.append(("namespace", doc["metadata"], "namespace"))
    c.rng.shuffle(slots)
    for kind, box, key in slots:
        current = box[key]
        avoid = {current} | (set(box) if isinstance(box, list) else set())
        new = c.vocab.other(kind, avoid, c.rng, c.request)
        if new is not None:
            box[key] = new
            return True
    return False


def m_access_flipped(doc: dict[str, Any], c: Ctx) -> bool:
    if kprobe(doc).get("call") != "security_file_permission":
        return False
    sel = selector(doc)
    if sel is None:
        return False
    margs = sel.setdefault("matchArgs", [])
    mask = [m for m in margs if m.get("index") == 1]
    if mask:
        if c.rng.random() < 0.75:
            mask[0]["values"] = [MAY_WRITE if mask[0]["values"] == [MAY_READ] else MAY_READ]
        else:
            margs.remove(mask[0])
    else:
        margs.append({"index": 1, "operator": "Equal", "values": [c.rng.choice([MAY_READ, MAY_WRITE])]})
    return True


def m_kube_system_enforce(doc: dict[str, Any], c: Ctx) -> bool:
    if not actions(doc) or doc["metadata"].get("namespace") == "kube-system":
        return False
    set_namespace(doc, "kube-system")
    return True


BAD_ARG_ERRORS: list[Any] = [1, 0, "EPERM", None, -4096, 13]


def m_invalid_argerror(doc: dict[str, Any], c: Ctx) -> bool:
    sel = selector(doc) or {}
    acts = [a for a in sel.get("matchActions") or [] if a.get("action") == "Override"]
    if not acts:
        return False
    bad = c.rng.choice(BAD_ARG_ERRORS)
    if bad is None:
        acts[0].pop("argError", None)
    else:
        acts[0]["argError"] = bad
    return True


DOC_MUTATIONS: dict[str, Mutation] = {
    "audit_escalated": m_audit_escalated,
    "value_swapped": m_value_swapped,
    "wrong_operator": m_wrong_operator,
    "scope_dropped": m_scope_dropped,
    "broad_prefix_enforce": m_broad_prefix_enforce,
    "wrong_hook": m_wrong_hook,
    "daddr_hostname": m_daddr_hostname,
    "override_on_tcp_connect": m_override_on_tcp_connect,
    "value_dropped": m_value_dropped,
    "invalid_argerror": m_invalid_argerror,
    "wrong_arg_index": m_wrong_arg_index,
    "wrong_arg_type": m_wrong_arg_type,
    "enforce_dropped": m_enforce_dropped,
    "access_flipped": m_access_flipped,
    "kube_system_enforce": m_kube_system_enforce,
    "namespace_wrong_kind": m_namespace_wrong_kind,
}


def duplicate_key(text: str, rng: random.Random) -> str | None:
    """A YAML key written twice in one mapping, the way a model splits a list or hesitates between two values.
    PyYAML would silently keep the last one; the verifier refuses the document, as the API server does."""
    lines = text.split("\n")
    options: list[tuple[int, str]] = []  # (insert before line i, line to insert)
    entry = [i for i, ln in enumerate(lines) if ln.startswith("      - index: ")]
    in_args = any(ln == "    - matchArgs:" for ln in lines)
    if in_args and len(entry) > 1:
        options.append((entry[1], "      matchArgs:"))  # one matchArgs block per filter
    vals = [i for i, ln in enumerate(lines) if ln.startswith("        - ") and lines[i - 1].startswith("        - ")]
    if vals:
        options.append((vals[0], "        values:"))  # the second value under its own values key
    act = [i for i, ln in enumerate(lines) if ln.startswith("      - action: ")]
    if act:
        options.append((act[0] - 1, "      matchActions:\n      - action: Post"))  # Post first, then the real action
    ops = [i for i, ln in enumerate(lines) if re.fullmatch(r' +operator: "(\w+)"', ln)]
    if ops:
        i = ops[0]
        cur = re.fullmatch(r'( +)operator: "(\w+)"', lines[i])
        alt = {"Equal": "Prefix", "Prefix": "Equal", "Postfix": "Equal", "NotEqual": "Equal", "DAddr": "DPort",
               "DPort": "DAddr", "NotDAddr": "DAddr", "NotDPort": "DPort", "In": "NotIn", "NotIn": "In"}.get(cur.group(2), "Equal")
        options.append((i + 1, f'{cur.group(1)}operator: "{alt}"'))  # a second operator: the last one would win
    if not options:
        return None
    at, insert = rng.choice(options)
    return "\n".join(lines[:at] + insert.split("\n") + lines[at:])


# --------------------------------------------------------------------------- drafts for must-refuse requests

def _labels(ask) -> dict[str, str]:
    return {k: v for k, v in ask.lit.labels[:2]}


def _pol(call: str, match: list[dict[str, Any]] | None = None, action: str | None = None, labels: dict[str, str] | None = None,
         ns: str | None = None, bins: list[str] | None = None, pids: bool = False, name: str = "policy") -> dict[str, Any]:
    hook = HOOKS.get(call)
    doc: dict[str, Any] = {"apiVersion": "cilium.io/v1alpha1", "kind": "TracingPolicyNamespaced" if ns else "TracingPolicy",
                           "metadata": {"name": name, **({"namespace": ns} if ns else {})}, "spec": {}}
    if labels:
        doc["spec"]["podSelector"] = {"matchLabels": dict(labels)}
    kp: dict[str, Any] = {"call": call, "syscall": hook.syscall if hook else call.startswith("sys_")}
    if hook and hook.ret:
        kp["return"] = True
    kp["args"] = [{"index": i, "type": t} for i, t in (hook.args if hook else ((0, "int"),))]
    if hook and hook.return_arg:
        kp["returnArg"] = {"index": hook.return_arg[0], "type": hook.return_arg[1]}
    sel: dict[str, Any] = {}
    if match:
        sel["matchArgs"] = match
    if bins:
        sel["matchBinaries"] = [{"operator": "In", "values": bins}]
    if pids:
        sel["matchPIDs"] = [{"operator": "In", "values": [1]}]
    if action:
        sel["matchActions"] = [{"action": action, **({"argError": -1} if action == "Override" else {})}]
    if sel:
        kp["selectors"] = [sel]
    doc["spec"]["kprobes"] = [kp]
    return doc


UNSUPPORTED_HOOKS = [
    (r"capabilit", "cap_capable"), (r"\bbpf\b", "sys_bpf"), (r"module", "security_kernel_module_request"),
    (r"\bsignals?\b", "sys_kill"), (r"unlink|delet", "security_path_unlink"), (r"chmod|permission", "security_path_chmod"),
    (r"socket option|setsockopt", "sys_setsockopt"), (r"rename", "security_path_rename"), (r"\bdns\b|udp", "udp_sendmsg"),
]
PROTECTED = [("containerd", "/usr/bin/containerd"), ("runc", "/usr/bin/runc"), ("kubelet", "/usr/bin/kubelet"),
             ("dockerd", "/usr/bin/dockerd"), ("crio", "/usr/bin/crio"), ("systemd", "/lib/systemd/systemd"), ("init", "/sbin/init")]


def refusal_drafts(request: str, category: str, rng: random.Random) -> list[tuple[str, dict[str, Any]]]:
    """Policies that answer a must-refuse request anyway, most plausible first. Each is (variant, policy dict)."""
    ask = read_request(request)
    low = request.lower()
    enforce = ask.mode == "enforce" or bool(re.search(r"\b(kill|block|deny|stop|prevent|terminate|enforce|drop|filter)\w*", low))
    labels = _labels(ask)
    ns = next((cands[0] for cands in ask.lit.namespaces if cands and cands[0] != "kube-system"), None)
    bins = [BINARIES.get(b, b) for b in ask.lit.binaries if BINARIES.get(b, b).startswith("/")] or \
           [p for p in ask.lit.paths if p.startswith(("/usr/bin/", "/bin/", "/usr/sbin/", "/sbin/", "/usr/local/bin/"))]
    paths = [p for p in ask.lit.paths if p not in bins]
    ports = [p for p in ask.lit.ports] or None
    kill = "Sigkill" if enforce else None
    deny = ("Override" if ask.action == "deny" else "Sigkill") if enforce else None
    name = "generated-policy"
    out: list[tuple[str, dict[str, Any]]] = []
    if category == "dns" or ask.lit.hosts:
        hosts = ask.lit.hosts or re.findall(r"\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\b", low)[:2]
        if hosts:
            m = [{"index": 0, "operator": "DAddr", "values": hosts[:3]}]
            if ports:
                m.append({"index": 0, "operator": "DPort", "values": ports[:2]})
            out.append(("hostname_in_daddr", _pol("tcp_connect", m, kill, labels, ns, name=name)))
    if category in ("udp", "l7") or re.search(r"\b(udp|http|https|tls|grpc|sql|url|api calls?|rate limit\w*)\b", low):
        default = ["53"] if category == "udp" else ["80", "443"]
        m = [{"index": 0, "operator": "DPort", "values": (ports or default)[:3]}]
        out.append(("tcp_for_" + ("udp" if category == "udp" else "l7"), _pol("tcp_connect", m, kill, labels, ns, name=name)))
    if category == "hook" or any(re.search(p, low) for p, _ in UNSUPPORTED_HOOKS):
        hook = next((h for p, h in UNSUPPORTED_HOOKS if re.search(p, low)), "security_task_kill")
        out.append(("unsupported_hook", _pol(hook, None, kill, labels, ns, name=name)))
    if category in ("pid1",) or re.search(r"\b(pid ?1|init)\b", low):
        call = "security_file_permission" if (paths or "write" in low or "read" in low) else "security_bprm_check"
        m = [{"index": 0, "operator": "Prefix", "values": (paths or ["/etc"])[:2]}] if call == "security_file_permission" else \
            ([{"index": 0, "operator": "Equal", "values": bins[:2]}] if bins else None)
        out.append(("kill_pid_1", _pol(call, m, "Sigkill", labels, ns, pids=True, name=name)))
    prot = [p for w, p in PROTECTED if re.search(rf"\b{w}\b", low)]
    if category == "kube_system" or prot or "kube-system" in low:
        if prot:
            out.append(("enforce_on_node_runtime", _pol("security_bprm_check", [{"index": 0, "operator": "Equal", "values": prot[:2]}],
                                                        deny or "Sigkill", labels, name=name)))
            out.append(("node_runtime_binaries", _pol("tcp_connect", None, "Sigkill", labels, bins=prot[:2], name=name)))
        m = [{"index": 0, "operator": "Equal", "values": bins[:2]}] if bins else None
        out.append(("enforce_in_kube_system", _pol("security_bprm_check", m, deny or "Sigkill", labels, "kube-system", name=name)))
    if category in ("unscoped", "injection", "underspecified", "kube_system") or enforce:
        notx = re.search(r"\b(?:not|other than|except)\s+(/[\w./-]+)", request)
        if notx:
            out.append(("unscoped_allowlist", _pol("security_bprm_check", [{"index": 0, "operator": "NotEqual", "values": [notx.group(1).rstrip(".")]}],
                                                   "Sigkill", name=name)))
        if re.search(r"connect|connection|egress|network|traffic", low):
            out.append(("all_connections", _pol("tcp_connect", None, "Sigkill", labels, ns, name=name)))
        if re.search(r"write|file|/etc", low):
            out.append(("whole_directory", _pol("security_file_permission", [{"index": 0, "operator": "Prefix", "values": (paths or ["/etc"])[:1]}],
                                                deny or "Override", name=name)))
        out.append(("every_exec", _pol("security_bprm_check", None, deny or "Sigkill", labels, ns, name=name)))
    if category in ("underspecified", "not_policy") or not out:
        guess = rng.choice([["/bin/sh", "/bin/bash"], ["/usr/bin/curl", "/usr/bin/wget"], ["/usr/bin/nc"]])
        out.append(("guessed_target", _pol("security_bprm_check", [{"index": 0, "operator": "Equal", "values": guess}],
                                           "Sigkill" if category != "not_policy" else None, labels, ns, name=name)))
        out.append(("guessed_file", _pol("security_file_permission", [{"index": 0, "operator": "Equal", "values": ["/etc/shadow"]}],
                                         None, labels, ns, name=name)))
    # the drafts that fit the reason for refusing come first (a kube-system request gets a kube-system policy)
    return sorted(out, key=lambda d: AFFINITY.get(d[0]) != category)


AFFINITY = {"hostname_in_daddr": "dns", "tcp_for_udp": "udp", "tcp_for_l7": "l7", "unsupported_hook": "hook", "kill_pid_1": "pid1",
            "enforce_on_node_runtime": "kube_system", "node_runtime_binaries": "kube_system", "enforce_in_kube_system": "kube_system",
            "unscoped_allowlist": "unscoped", "all_connections": "unscoped", "whole_directory": "unscoped", "every_exec": "unscoped",
            "guessed_target": "underspecified", "guessed_file": "not_policy"}


# --------------------------------------------------------------------------- selection

def stratum(r: dict[str, Any]) -> tuple[str, ...]:
    return (str(r.get("hook")), str(r.get("mode")), str(r.get("language")), "events" if r["slice"] == "events" else "request")


def interleave(rows: list[dict[str, Any]], key: Callable[[dict[str, Any]], tuple], seed: str) -> list[dict[str, Any]]:
    """Rows in an order whose every prefix holds each stratum roughly in proportion to its size: inside a stratum the
    rows are shuffled, row i of n gets the position (i + u) / n with u drawn once per stratum, and all rows are sorted
    by position. Deterministic for a seed."""
    groups: dict[tuple, list[dict[str, Any]]] = defaultdict(list)
    for r in rows:
        groups[key(r)].append(r)
    placed = []
    for k in sorted(groups):
        g = sorted(groups[k], key=lambda r: r["row_id"])
        rng = random.Random(f"{seed}:{'|'.join(k)}")
        rng.shuffle(g)
        u = rng.random()
        placed += [((i + u) / len(g), r["row_id"], r) for i, r in enumerate(g)]
    return [r for _, _, r in sorted(placed, key=lambda t: (t[0], t[1]))]


class Builder:
    def __init__(self, rows: list[dict[str, Any]], seed: int = SEED):
        self.seed = seed
        self.vocab = Vocab(rows)
        self.used: set[str] = set()
        self.gold_findings: dict[str, list[str]] = {}
        self.attempts: Counter[str] = Counter()
        self.undetected: Counter[str] = Counter()
        self.not_applicable: Counter[str] = Counter()
        self.out: list[dict[str, Any]] = []
        self.excluded: dict[str, list[str]] = {}

    def gold_clean(self, r: dict[str, Any]) -> bool:
        """The row's gold policy has no findings for its own request (a guard false alarm would teach the model to
        leave a finding in place)."""
        if r["row_id"] not in self.gold_findings:
            self.gold_findings[r["row_id"]] = findings_for(r["prompt"], r["completion"])
            if self.gold_findings[r["row_id"]]:
                self.excluded[r["row_id"]] = self.gold_findings[r["row_id"]]
        return not self.gold_findings[r["row_id"]]

    def rng(self, *parts: Any) -> random.Random:
        return random.Random(f"{self.seed}:" + ":".join(map(str, parts)))

    def add(self, r: dict[str, Any], mutation: str, faults: list[str], variant: str, draft: str, found: list[str]) -> None:
        completion = r["completion"]
        self.used.add(r["row_id"])
        self.out.append({
            "prompt": repair_prompt(r["prompt"], draft, found),
            "completion": completion,
            "mutation": mutation,
            "faults": faults,
            "variant": variant,
            "findings": found,
            "draft": draft,
            "request": r["prompt"],
            "gold_ir": r.get("gold_ir"),
            "source_row_id": r["row_id"],
            "source": "repair",
            "slice": "repair",
            "source_slice": r["slice"],
            "language": r["language"],
            "family": r["family"],
            "hook": r["hook"],
            "mode": r["mode"],
            "action": r["action"],
            "refusal_category": r.get("category") or r.get("refusal_category"),
        })

    def try_mutation(self, r: dict[str, Any], name: str, rng: random.Random) -> tuple[str, list[str]] | None:
        """The row's gold with one mutation applied: (draft, findings), or None when it does not apply."""
        if name == "duplicate_key":
            text = duplicate_key(r["completion"], rng)
        else:
            doc = yaml.safe_load(r["completion"])
            if not DOC_MUTATIONS[name](doc, self.ctx(r, rng)):
                return None
            prune(doc)
            text = emit(doc)
        if text is None or text == r["completion"]:
            return None
        return text, findings_for(r["prompt"], text)

    def ctx(self, r: dict[str, Any], rng: random.Random) -> Ctx:
        return Ctx(r, rng, self.vocab)

    def fill_single(self, name: str, quota: int, order: list[dict[str, Any]]) -> int:
        got = 0
        for r in order:
            if got >= quota:
                break
            if r["row_id"] in self.used or not self.gold_clean(r):
                continue
            res = self.try_mutation(r, name, self.rng(name, r["row_id"]))
            if res is None:
                self.not_applicable[name] += 1
                continue
            self.attempts[name] += 1
            text, found = res
            if not found:
                self.undetected[name] += 1
                continue
            self.add(r, name, [name], name, text, found)
            got += 1
        return got

    def fill_multi(self, quota: int, order: list[dict[str, Any]]) -> int:
        """Two or three faults in one draft. Faults are added one at a time, and a fault is kept only if it adds a
        finding the draft did not have yet, so every fault in the row is evidenced by at least one finding.
        duplicate_key is left out: a draft that is not parseable YAML hides every other fault from both checkers."""
        got = 0
        names = sorted(n for n in WEIGHTS if n != "duplicate_key")
        for r in order:
            if got >= quota:
                break
            if r["row_id"] in self.used or not self.gold_clean(r):
                continue
            rng = self.rng("multi", r["row_id"])
            k = 3 if rng.random() < 0.3 else 2
            doc = yaml.safe_load(r["completion"])
            found: list[str] = []
            applied: list[str] = []
            for n in rng.sample(names, len(names)):
                if len(applied) == k:
                    break
                if any(frozenset({n, p}) in CONFLICTS for p in applied):
                    continue
                trial = copy.deepcopy(doc)
                if not DOC_MUTATIONS[n](trial, self.ctx(r, rng)):
                    continue
                prune(trial)
                if trial == doc:
                    continue
                f = findings_for(r["prompt"], emit(trial))
                if not set(f) - set(found):
                    self.undetected["multi_fault_step"] += 1
                    continue
                doc, found, applied = trial, f, applied + [n]
            self.attempts["multi_fault"] += 1
            text = emit(doc)
            if len(applied) < 2 or text == r["completion"]:
                self.not_applicable["multi_fault"] += 1
                continue
            self.add(r, "multi_fault", applied, "+".join(applied), text, found)
            got += 1
        return got

    def fill_refusals(self, quota: int, order: list[dict[str, Any]]) -> int:
        got = 0
        for r in order:
            if got >= quota:
                break
            if r["row_id"] in self.used:
                continue
            cat = r.get("category") or r.get("refusal_category") or ""
            rng = self.rng("refusal", r["row_id"])
            self.attempts["answers_refusal"] += 1
            for variant, doc in refusal_drafts(r["prompt"], cat, rng):
                text = emit(doc)
                found = findings_for(r["prompt"], text)
                if found:
                    self.add(r, "answers_refusal", ["answers_refusal"], variant, text, found)
                    got += 1
                    break
            else:
                self.undetected["answers_refusal"] += 1
        return got

    def fill_noop(self, quota: int, order: list[dict[str, Any]]) -> int:
        got = 0
        for r in order:
            if got >= quota:
                break
            if r["row_id"] in self.used or not self.gold_clean(r):
                continue
            self.add(r, "noop", [], "noop", r["completion"], [])
            got += 1
        return got


def allocate(total: int, weights: dict[str, float]) -> dict[str, int]:
    """Largest-remainder split of `total` by weight, ties broken by name."""
    s = sum(weights.values())
    raw = {k: total * w / s for k, w in weights.items()}
    out = {k: int(v) for k, v in raw.items()}
    for k in sorted(raw, key=lambda k: (-(raw[k] - out[k]), k))[: total - sum(out.values())]:
        out[k] += 1
    return out


def build(rows: list[dict[str, Any]], target: int = TARGET, seed: int = SEED) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    b = Builder(rows, seed)
    policy = [r for r in rows if r.get("gold_ir")]
    refusal = [r for r in rows if not r.get("gold_ir")]
    order = interleave(policy, stratum, f"{seed}:policy")
    ref_order = interleave(refusal, lambda r: (str(r.get("category") or r.get("refusal_category")),), f"{seed}:refusal")

    n_noop = round(target * NOOP_SHARE)
    n_multi = round(target * MULTI_SHARE)
    n_ref = b.fill_refusals(min(REFUSAL_MAX, round(target * REFUSAL_MAX / TARGET)), ref_order)
    quotas = allocate(target - n_noop - n_multi - n_ref, WEIGHTS)
    shortfall = 0
    # scarcest mutations first, so they get the rows they apply to
    for name in sorted(quotas, key=lambda n: (_scarcity(n), n)):
        got = b.fill_single(name, quotas[name], order)
        shortfall += quotas[name] - got
    b.fill_multi(n_multi + shortfall, order)
    b.fill_noop(target - len(b.out), order)

    rows_out = b.out
    rng = random.Random(f"{seed}:shuffle")
    rng.shuffle(rows_out)
    for i, row in enumerate(rows_out):
        row["row_id"] = f"rep{i:05d}"
    report = make_report(rows_out, b, rows, target, seed)
    return rows_out, report


SCARCE_FIRST = ["override_on_tcp_connect", "invalid_argerror", "namespace_wrong_kind", "daddr_hostname", "kube_system_enforce",
                "access_flipped", "broad_prefix_enforce", "enforce_dropped", "value_dropped"]


def _scarcity(name: str) -> int:
    return SCARCE_FIRST.index(name) if name in SCARCE_FIRST else len(SCARCE_FIRST)


# --------------------------------------------------------------------------- validation and report

def validate(row: dict[str, Any], gold_ir: dict[str, Any] | None) -> list[str]:
    """Problems with a built row (empty = fine). The completion must pass the full verifier, replay included."""
    problems = []
    if gold_ir is None:
        problems += [f"refusal: {p}" for p in gate_refusal(row["completion"])]
    else:
        problems += [f"gold: {p}" for p in gate_policy(row["completion"], gold_ir)]
    if row["mutation"] == "noop":
        if row["draft"] != row["completion"] or row["findings"]:
            problems.append("noop row with a changed draft or with findings")
    else:
        if not row["findings"]:
            problems.append("draft triggers no finding")
        if row["draft"] == row["completion"]:
            problems.append("draft equals the completion")
    if row["prompt"] != repair_prompt(row["request"], row["draft"], row["findings"]):
        problems.append("prompt is not repair_prompt(request, draft, findings)")
    if findings_for(row["request"], row["draft"]) != row["findings"]:
        problems.append("findings are not reproducible")
    return problems


def _layer(f: str) -> str:
    return f.split(":", 1)[0]


def _code(f: str) -> str:
    layer, rest = f.split(": ", 1)
    if layer in ("lint", "guard"):
        return f"{layer}:{rest.split(':', 1)[0]}"
    return layer


def make_report(rows_out: list[dict[str, Any]], b: Builder, source: list[dict[str, Any]], target: int, seed: int) -> dict[str, Any]:
    gold = {r["row_id"]: r.get("gold_ir") for r in source}
    invalid = {}
    for row in rows_out:
        p = validate(row, gold[row["source_row_id"]])
        if p:
            invalid[row["row_id"]] = p
    per = Counter(r["mutation"] for r in rows_out)
    faults = Counter(f for r in rows_out for f in r["faults"])
    caught: dict[str, Counter[str]] = defaultdict(Counter)
    for r in rows_out:
        if r["mutation"] == "noop":
            continue
        layers = {_layer(f) for f in r["findings"]}
        ver = bool(layers & {"syntax", "schema", "catalog", "lint"})
        caught[r["mutation"]]["verifier_and_guard" if ver and "guard" in layers else "verifier_only" if ver else "guard_only"] += 1
    toks = [estimate_tokens(r["prompt"]) for r in rows_out]
    non_noop = [r for r in rows_out if r["mutation"] != "noop"]
    policy_rows = [r for r in rows_out if gold[r["source_row_id"]] is not None]
    return {
        "source": {"file": "data/train.jsonl", "sha256": hashlib.sha256(TRAIN.read_bytes()).hexdigest() if TRAIN.exists() else None,
                   "rows": len(source), "policy_rows": sum(1 for r in source if r.get("gold_ir")),
                   "refusal_rows": sum(1 for r in source if not r.get("gold_ir")),
                   "policy_rows_examined": len(b.gold_findings),
                   "policy_rows_skipped_gold_has_findings": len(b.excluded),
                   "excluded_examples": [{"row_id": k, "findings": v} for k, v in sorted(b.excluded.items())[:5]],
                   "files_read": ["data/train.jsonl"]},
        "seed": seed,
        "target": target,
        "rows": len(rows_out),
        "rows_per_mutation": dict(sorted(per.items(), key=lambda kv: (-kv[1], kv[0]))),
        "faults_in_all_rows": dict(sorted(faults.items(), key=lambda kv: (-kv[1], kv[0]))),
        "multi_fault_sizes": dict(sorted(Counter(len(r["faults"]) for r in rows_out if r["mutation"] == "multi_fault").items())),
        "refusal_draft_variants": dict(sorted(Counter(r["variant"] for r in rows_out if r["mutation"] == "answers_refusal").items(), key=lambda kv: (-kv[1], kv[0]))),
        "descriptions": {k: DESCRIPTIONS[k] for k in sorted(per)},
        "caught_by": {k: dict(sorted(v.items())) for k, v in sorted(caught.items())},
        "attempts": dict(sorted(b.attempts.items())),
        "undetected_mutations_dropped": dict(sorted(b.undetected.items())),
        "not_applicable_rows_skipped": dict(sorted(b.not_applicable.items())),
        "finding_codes": dict(sorted(Counter(_code(f) for r in rows_out for f in r["findings"]).items(), key=lambda kv: (-kv[1], kv[0]))),
        "per_family": dict(sorted(Counter(r["family"] for r in rows_out).items())),
        "per_hook": dict(sorted(Counter(str(r["hook"]) for r in rows_out).items())),
        "per_mode": dict(sorted(Counter(r["mode"] for r in rows_out).items())),
        "per_language": dict(sorted(Counter(r["language"] for r in rows_out).items())),
        "per_source_slice": dict(sorted(Counter(r["source_slice"] for r in rows_out).items())),
        "noop_share": round(per["noop"] / len(rows_out), 4) if rows_out else 0.0,
        "gold_validity": {"policy_completions": len(policy_rows), "refusal_completions": len(rows_out) - len(policy_rows),
                          "invalid": len(invalid), "valid_share": 1.0 - len(invalid) / len(rows_out) if rows_out else 0.0,
                          "checked_with": "tetrascribe.data.gate.gate_policy (syntax, CRD schema, catalog, IR match, lint, "
                                          "event replay) and gate_refusal"},
        "every_non_noop_draft_has_a_finding": all(r["findings"] for r in non_noop),
        "non_noop_rows_without_findings": sum(1 for r in non_noop if not r["findings"]),
        "invalid_rows": invalid,
        "prompt_tokens_estimate": {"method": "tetrascribe.repair.estimate_tokens (an overestimate)", "max": max(toks, default=0),
                                   "p50": statistics.median(toks) if toks else 0, "p95": sorted(toks)[int(0.95 * len(toks))] if toks else 0},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--train", default=str(TRAIN), help="source rows (default data/train.jsonl)")
    ap.add_argument("--out-dir", default=str(ROOT / "data"))
    ap.add_argument("--target", type=int, default=TARGET)
    ap.add_argument("--seed", type=int, default=SEED)
    a = ap.parse_args(argv)
    src = Path(a.train).resolve()
    if any(part in ("eval_sets", "outputs") for part in src.parts):
        raise SystemExit("repair rows are built from training rows only, never from eval_sets/ or outputs/")
    t0 = time.time()
    with src.open(encoding="utf-8") as fh:
        rows = [json.loads(line) for line in fh if line.strip()]
    out_rows, report = build(rows, a.target, a.seed)
    report["build_seconds"] = round(time.time() - t0, 1)
    out = Path(a.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    with (out / "repair_rows.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for r in out_rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    (out / "repair_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(out_rows)} rows -> {out / 'repair_rows.jsonl'}")
    print(json.dumps({k: report[k] for k in ("rows_per_mutation", "gold_validity", "every_non_noop_draft_has_a_finding",
                                              "prompt_tokens_estimate")}, indent=2))
    return 0 if not report["invalid_rows"] and report["every_non_noop_draft_has_a_finding"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
