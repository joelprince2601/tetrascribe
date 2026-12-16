"""TetraScribe Studio: the Python that docs/studio.html runs in Pyodide, on top of docs/py/tetrascribe.zip.

It decides nothing about a policy by itself. Every layer result comes from tetrascribe.verify, every request check
from tetrascribe.guard, every behavioural diff from tetrascribe.policy_diff, every read-back from tetrascribe.readback
and every replay verdict from tetrascribe.verify.simulate. This file only:

- anchors each finding to a line of the text, so the editor can mark it;
- says in words why the simulator gives an event its verdict (the verdict shown is always simulate.verdict's own);
- computes the one-click fixes as text edits that keep the rest of the file as it was written;
- replays the cookbook's labeled attack events against a set of policies, for the coverage view.

One exception is stated wherever it applies: a spec.options list whose only entries are disable-kprobe-multi is set
aside before the hook catalog, lint, read-back and replay run, because the verifier does not model spec.options and
that option changes how Tetragon attaches the hook, not what the policy matches. The CRD schema still checks it.

The page calls dispatch(name, json_args) and gets JSON text back. tests/test_studio.py runs the same file in CPython.
"""
from __future__ import annotations

import copy
import importlib
import json
import re
from typing import Any

import yaml
from yaml.resolver import Resolver

from tetrascribe import readback
from tetrascribe.catalog import ENFORCE_ACTIONS, HOOKS, MAY_READ, MAY_WRITE
from tetrascribe.data.traces import traces_for
from tetrascribe.guard import guard, policy_does, read_policy
from tetrascribe.ir import DNS1123, LABEL_KEY, LABEL_VAL
from tetrascribe.policy_diff import DiffError, diff_policies, replay_changes
from tetrascribe.verify import verify_text
from tetrascribe.verify.syntax import is_refusal, strip_fence

S = importlib.import_module("tetrascribe.verify.simulate")  # the module: the package re-exports a function of this name

KPM = "disable-kprobe-multi"
KPM_NOTE = ("spec.options sets disable-kprobe-multi, which the verifier does not model. It changes how Tetragon attaches "
            "the hook (one kprobe per hook instead of a kprobe_multi link), not what the policy matches, so the hook "
            "catalog, the lint, the read-back and the replay ran on the policy without it. The CRD schema checked it.")
STR_TAG = "tag:yaml.org,2002:str"
GO_YAML_BOOLS = {"y", "Y", "n", "N"}  # booleans for go-yaml v2 (YAML 1.1), which Kubernetes uses; PyYAML reads them as text
MAX_ROWS = 24

# ---------------------------------------------------------------- severity and wording of the blast-radius lint

LINT_RULES: list[tuple[str, str, str, list[str]]] = [
    # (prefix of the finding, severity, why it matters, fixes that address it)
    ("U_PROTECTED", "critical", "Enforcement that reaches kube-system, PID 1, the kubelet or the container runtime can take a "
     "node or the cluster's control plane down.", ["audit"]),
    ("U_BROAD_PREFIX: enforcement over /", "critical", "It blocks under / itself: every file on the node.", ["audit", "scope"]),
    ("U_EXEC_ALL", "critical", "It blocks every program start: nothing new can run where it applies.", ["audit", "scope"]),
    ("U_EGRESS_ALL", "critical", "It blocks every outgoing connection: DNS, the API server and health checks included.",
     ["audit", "scope"]),
    ("U_EGRESS_WILDCARD", "critical", "Its address filter covers every destination.", ["audit", "scope"]),
    ("U_BROAD_PREFIX", "high", "It blocks a whole system directory on every pod and on the node: package managers, config "
     "reloads and node agents break.", ["scope", "audit"]),
    ("U_BROAD_PATH", "high", "A negated path match under enforcement blocks almost every file, and it is not scoped.",
     ["scope", "audit"]),
    ("U_EGRESS_ALLOWLIST_UNSCOPED", "high", "An allowlist enforced on the whole node also blocks the node's own agents.",
     ["scope", "audit"]),
    ("U_EXEC_ALLOWLIST_UNSCOPED", "high", "An exec allowlist enforced on the whole node stops the node's own programs.",
     ["scope", "audit"]),
    ("U_SYSCALL_UNSCOPED", "high", "Syscall enforcement with no pod scope and no list of binaries applies to everything on "
     "the node.", ["scope", "audit"]),
    ("U_UNSCOPED", "high", "Enforcement with nothing that limits where or what it applies to.", ["scope", "audit"]),
    ("E_OVERRIDE_HOOK", "high", "Override cannot work on this hook: Tetragon refuses the policy or the call goes through. "
     "Use Sigkill to enforce, or report only.", ["audit"]),
    ("E_OVERRIDE_NO_ARGERROR", "high", "Override without argError does not deny the call.", ["audit"]),
    ("U_", "high", "Enforcement with a wide reach.", ["scope", "audit"]),
    ("E_", "high", "The policy does not do what it says.", ["audit"]),
]


def lint_rule(finding: str) -> tuple[str, str, list[str]]:
    for prefix, sev, why, fixes in LINT_RULES:
        if finding.startswith(prefix):
            return sev, why, fixes
    return "medium", "", []


# ---------------------------------------------------------------- positions


def _body(text: str) -> tuple[str, int]:
    """The text the verifier reads (strip_fence) and where it starts in `text`, as a character offset."""
    body = strip_fence(text)
    core = body.strip()
    at = text.find(core) if core else 0
    return body, max(at, 0)


class Located:
    """The text, its YAML node tree and the parsed document, for anchoring findings to lines."""

    def __init__(self, text: str):
        self.text = text
        self.body, self.base = _body(text)
        try:
            self.root = yaml.compose(self.body, Loader=yaml.SafeLoader)
        except Exception:  # noqa: BLE001 - not one YAML document: only the parse error's own line is known
            self.root = None
        try:
            docs = [d for d in yaml.safe_load_all(self.body) if d is not None]
            self.doc = docs[0] if len(docs) == 1 and isinstance(docs[0], dict) else None
        except Exception:  # noqa: BLE001
            self.doc = None

    def pos(self, index: int) -> tuple[int, int]:
        """(line, column) counted from 1 for a character index into the body. Columns count UTF-16 units, as a
        browser editor does."""
        before = self.text[: self.base + index]
        line_start = before.rfind("\n") + 1
        return before.count("\n") + 1, len(before[line_start:].encode("utf-16-le")) // 2 + 1

    def walk(self, path: list[Any]) -> tuple[yaml.Node | None, yaml.Node | None, bool]:
        """(value node, node to anchor on, whether the whole path exists). The anchor is the key for a mapping step."""
        node, anchor = self.root, self.root
        for part in path:
            if isinstance(node, yaml.MappingNode):
                hit = next(((k, v) for k, v in node.value if isinstance(k, yaml.ScalarNode) and k.value == str(part)), None)
                if hit is None:
                    return node, anchor, False
                anchor, node = hit
            elif isinstance(node, yaml.SequenceNode) and isinstance(part, int) and 0 <= part < len(node.value):
                node = anchor = node.value[part]
            else:
                return node, anchor, False
        return node, anchor, True

    def line_of(self, path: list[Any]) -> tuple[int, int]:
        if self.root is None:
            return 1, 1
        _, anchor, _ = self.walk(path)
        return self.pos(anchor.start_mark.index) if anchor is not None else (1, 1)


def _items(x: Any) -> list[Any]:
    return x if isinstance(x, list) else []


def _map(x: Any) -> dict[str, Any]:
    return x if isinstance(x, dict) else {}


# ---------------------------------------------------------------- where each finding belongs

_CAT = re.compile(r"^kprobes\[(\d+)\](?:\.selectors\[(\d+)\])?: (.*)$", re.S)
_LISTED = re.compile(r"\['([^']+)'")


def _sel(doc: dict[str, Any], k: int, s: int) -> dict[str, Any]:
    kps = _items(_map(doc.get("spec")).get("kprobes"))
    sels = _items(_map(kps[k]).get("selectors")) if k < len(kps) else []
    return _map(sels[s]) if s < len(sels) else {}


def _selector_path(doc: dict[str, Any], k: int, s: int, msg: str) -> list[Any]:
    base: list[Any] = ["spec", "kprobes", k, "selectors", s]
    sel = _sel(doc, k, s)
    m = re.search(r"matchArgs index (\S+)", msg)
    if m:
        j = next((j for j, a in enumerate(_items(sel.get("matchArgs"))) if str(_map(a).get("index")) == m[1]), None)
        return base + (["matchArgs", j, "index"] if j is not None else ["matchArgs"])
    m = re.search(r"operator '([^']*)' not allowed", msg)
    if m:
        j = next((j for j, a in enumerate(_items(sel.get("matchArgs"))) if str(_map(a).get("operator")) == m[1]), None)
        return base + (["matchArgs", j, "operator"] if j is not None else ["matchArgs"])
    if "matchArgs" in msg:
        return base + ["matchArgs"]
    if "matchBinaries" in msg:
        return base + ["matchBinaries"]
    if "matchPIDs" in msg:
        return base + ["matchPIDs"]
    if "action" in msg.lower() or "Override" in msg or "argError" in msg:
        j = next((j for j, a in enumerate(_items(sel.get("matchActions")))
                  if _map(a).get("action") in ("Override", "Sigkill") or "action" not in _map(a)), 0)
        return base + ["matchActions", j]
    m = _LISTED.search(msg)
    if m:
        return base + [m[1]]
    return base


def catalog_path(doc: dict[str, Any] | None, msg: str) -> list[Any]:
    doc = doc or {}
    m = _CAT.match(msg)
    if m:
        k, s, rest = int(m[1]), m[2], m[3]
        if s is not None:
            return _selector_path(doc, k, int(s), rest)
        base: list[Any] = ["spec", "kprobes", k]
        for needle, key in (("is not in the catalog", "call"), ("syscall must be", "syscall"), ("do not match catalog", "args"),
                            ("returnArg", "returnArg"), ("return: true", "return"), ("selectors", "selectors"),
                            ("args must", "args")):
            if needle in rest:
                return base + [key]
        lm = _LISTED.search(rest)
        return base + ([lm[1]] if lm else [])
    if msg.startswith("unsupported spec fields"):
        lm = _LISTED.search(msg)
        return ["spec", lm[1]] if lm else ["spec"]
    if msg.startswith("podSelector"):
        return ["spec", "podSelector"]
    return ["spec"]


def schema_path(msg: str) -> list[Any]:
    where, _, rest = msg.partition(": ")
    path: list[Any] = [] if where == "<root>" else [int(p) if p.isdigit() else p for p in where.split("/")]
    m = re.search(r"\('([^']+)'(?:, '[^']+')* (?:was|were) unexpected\)", rest)
    if m:
        path.append(m[1])
    return path


def syntax_place(loc: Located, msg: str) -> tuple[int, int]:
    m = re.search(r"\(line (\d+)\)", msg)
    if m:
        return int(m[1]) + loc.text[: loc.base].count("\n"), 1
    for needle, path in (("apiVersion", ["apiVersion"]), ("kind must", ["kind"]), ("metadata.name", ["metadata", "name"]),
                         ("must not set metadata.namespace", ["metadata", "namespace"]),
                         ("needs metadata.namespace", ["metadata"]), ("metadata.labels", ["metadata", "labels"]),
                         ("metadata.annotations", ["metadata", "annotations"]), ("unexpected metadata", ["metadata"]),
                         ("spec missing", [])):
        if needle in msg:
            if needle == "unexpected metadata":
                lm = _LISTED.search(msg)
                path = ["metadata", lm[1]] if lm else ["metadata"]
            return loc.line_of(path)
    return 1, 1


def _enforcing(doc: dict[str, Any]) -> list[tuple[int, int, dict[str, Any]]]:
    out = []
    for k, kp in enumerate(_items(_map(doc.get("spec")).get("kprobes"))):
        for s, sel in enumerate(_items(_map(kp).get("selectors"))):
            if any(_map(a).get("action") in ENFORCE_ACTIONS for a in _items(_map(sel).get("matchActions"))):
                out.append((k, s, _map(sel)))
    return out


def lint_path(doc: dict[str, Any] | None, finding: str) -> list[Any]:
    doc = doc or {}
    enf = _enforcing(doc)
    code = finding.split(":", 1)[0]
    if "kube-system" in finding and "selecting" not in finding:
        return ["metadata", "namespace"]
    if "selecting kube-system" in finding:
        return ["spec", "podSelector"]
    if code.startswith("E_OVERRIDE"):
        for k, kp in enumerate(_items(_map(doc.get("spec")).get("kprobes"))):
            for s, sel in enumerate(_items(_map(kp).get("selectors"))):
                for j, a in enumerate(_items(_map(sel).get("matchActions"))):
                    if _map(a).get("action") == "Override":
                        return ["spec", "kprobes", k, "selectors", s, "matchActions", j]
    if not enf:
        return ["spec", "kprobes"]
    k, s, sel = enf[0]
    base: list[Any] = ["spec", "kprobes", k, "selectors", s]
    if "PID 1" in finding:
        return base + ["matchPIDs"]
    if "binaries" in finding and sel.get("matchBinaries"):
        return base + ["matchBinaries"]
    margs = _items(sel.get("matchArgs"))
    if code in ("U_BROAD_PREFIX", "U_BROAD_PATH") or "exec of node runtime" in finding:
        j = next((j for j, a in enumerate(margs) if _map(a).get("index") == 0), None)
        if j is not None:
            return base + ["matchArgs", j]
    if code.startswith("U_EGRESS"):
        j = next((j for j, a in enumerate(margs) if str(_map(a).get("operator")).endswith("DAddr")), None)
        if j is not None:
            return base + ["matchArgs", j]
    j = next((j for j, a in enumerate(_items(sel.get("matchActions"))) if _map(a).get("action") in ENFORCE_ACTIONS), 0)
    return base + ["matchActions", j]


# ---------------------------------------------------------------- scalars YAML reads as something other than text

_RESOLVER = Resolver()


def reads_as(value: str) -> str | None:
    """'boolean', 'number' or 'null' when a plain (unquoted) scalar would not be read as text, else None."""
    if value in GO_YAML_BOOLS:
        return "boolean"
    tag = _RESOLVER.resolve(yaml.ScalarNode, value, (True, False))
    if tag == STR_TAG:
        return None
    return {"tag:yaml.org,2002:bool": "boolean", "tag:yaml.org,2002:int": "number", "tag:yaml.org,2002:float": "number",
            "tag:yaml.org,2002:null": "null"}.get(tag, "date" if tag.endswith("timestamp") else "other")


# Places where the CRD and Kubernetes want text. Integers elsewhere (index, argError, matchPIDs values) stay numbers.
_TEXT_VALUES = [
    ("metadata", "name"), ("metadata", "namespace"), ("metadata", "labels", "*"), ("metadata", "annotations", "*"),
    ("spec", "podSelector", "matchLabels", "*"), ("spec", "podSelector", "matchExpressions", "#", "key"),
    ("spec", "podSelector", "matchExpressions", "#", "operator"), ("spec", "podSelector", "matchExpressions", "#", "values", "#"),
    ("spec", "kprobes", "#", "call"), ("spec", "kprobes", "#", "args", "#", "type"),
    ("spec", "kprobes", "#", "selectors", "#", "matchArgs", "#", "operator"),
    ("spec", "kprobes", "#", "selectors", "#", "matchArgs", "#", "values", "#"),
    ("spec", "kprobes", "#", "selectors", "#", "matchBinaries", "#", "operator"),
    ("spec", "kprobes", "#", "selectors", "#", "matchBinaries", "#", "values", "#"),
    ("spec", "kprobes", "#", "selectors", "#", "matchActions", "#", "action"),
    ("spec", "options", "#", "name"), ("spec", "options", "#", "value"),
]


def _matches(path: tuple[Any, ...], pattern: tuple[str, ...]) -> bool:
    if len(path) != len(pattern):
        return False
    for p, q in zip(path, pattern):
        if q == "#" and isinstance(p, int):
            continue
        if q == "*" and isinstance(p, str):
            continue
        if q != p:
            return False
    return True


def risky_scalars(root: yaml.Node | None) -> list[dict[str, Any]]:
    """Unquoted keys anywhere, and unquoted values where text is expected, that YAML reads as a boolean, number or null."""
    out: list[dict[str, Any]] = []

    def visit(node: yaml.Node, path: tuple[Any, ...]) -> None:
        if isinstance(node, yaml.MappingNode):
            for k, v in node.value:
                if isinstance(k, yaml.ScalarNode) and k.style is None:
                    kind = reads_as(k.value)
                    if kind:
                        out.append({"node": k, "role": "key", "value": k.value, "reads_as": kind})
                visit(v, path + ((k.value if isinstance(k, yaml.ScalarNode) else "?"),))
        elif isinstance(node, yaml.SequenceNode):
            for i, v in enumerate(node.value):
                visit(v, path + (i,))
        elif isinstance(node, yaml.ScalarNode) and node.style is None and any(_matches(path, p) for p in _TEXT_VALUES):
            kind = reads_as(node.value)
            if kind:
                out.append({"node": node, "role": "value", "value": node.value, "reads_as": kind})

    if root is not None:
        visit(root, ())
    out.sort(key=lambda r: r["node"].start_mark.index)
    return out


# ---------------------------------------------------------------- the policy the verifier models

def _options(doc: dict[str, Any] | None) -> list[Any]:
    return _items(_map(_map(doc).get("spec")).get("options")) if doc else []


def _only_kpm(doc: dict[str, Any] | None) -> bool:
    opts = _options(doc)
    spec = _map(_map(doc).get("spec")) if doc else {}
    return "options" in spec and bool(opts) and all(set(_map(o)) <= {"name", "value"} and _map(o).get("name") == KPM
                                                    for o in opts)


def has_kpm(doc: dict[str, Any] | None) -> bool:
    return any(_map(o).get("name") == KPM and str(_map(o).get("value")) == "1" for o in _options(doc))


def core_text(text: str) -> tuple[str, bool]:
    """The text the verifier models, and whether a disable-kprobe-multi option was set aside to get it."""
    loc = Located(text)
    if loc.doc is None or not _only_kpm(loc.doc):
        return text, False
    doc = copy.deepcopy(loc.doc)
    del doc["spec"]["options"]
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True), True


# ---------------------------------------------------------------- why the simulator decides what it decides

SUBJECT = {("security_file_permission", 0): "the file", ("security_file_permission", 1): "the access",
           ("security_bprm_check", 0): "the program being started", ("tcp_connect", 0): "the destination",
           ("sys_mount", 0): "the mount source", ("sys_mount", 1): "the mount target", ("sys_setuid", 0): "the new UID",
           ("sys_pivot_root", 0): "the new root", ("sys_pivot_root", 1): "the old root", ("sys_ptrace", 2): "argument 2"}
OPS = {"Equal": "is", "NotEqual": "is not", "Prefix": "starts with", "NotPrefix": "does not start with",
       "Postfix": "ends with", "NotPostfix": "does not end with", "DAddr": "address is in", "NotDAddr": "address is not in",
       "DPort": "port is", "NotDPort": "port is not", "DPortPriv": "port is below 1024",
       "NotDPortPriv": "port is 1024 or above", "Mask": "has a bit of", "In": "is", "NotIn": "is not"}
ACCESS = {MAY_READ: "read", MAY_WRITE: "write"}
HOOK_WORDS = {"security_file_permission": "file reads and writes", "security_bprm_check": "program starts",
              "tcp_connect": "outgoing TCP connections", "sys_mount": "mount calls", "sys_ptrace": "ptrace calls",
              "sys_setuid": "setuid calls", "sys_pivot_root": "pivot_root calls"}
EVENT_WORDS = {"file_read": "a file read", "file_write": "a file write", "exec": "a program start",
               "connect": "an outgoing connection", "syscall": "a system call"}
ACTION_WORDS = {"Sigkill": "kill the process (Sigkill)", "Override": "make the call fail (Override)",
                "Post": "record an event (alert)", "NoPost": "do nothing"}


def _join(xs: list[Any], negative: bool = False) -> str:
    xs = [str(x) for x in xs]
    if len(xs) > 6:
        xs = xs[:6] + [f"{len(xs) - 6} more"]
    if len(xs) == 1:
        return xs[0]
    return ("one of " if negative else "") + ", ".join(xs[:-1]) + (", " if negative else " or ") + xs[-1]


def _labels(d: dict[str, Any] | None) -> str:
    return ", ".join(f"{k}={v}" for k, v in (d or {}).items()) or "(no labels)"


def _shown(call: str, idx: int, op: Any, ev: dict[str, Any]) -> str:
    v = S._arg_value(call, idx, ev)
    if isinstance(v, dict):
        if str(op).endswith("DAddr"):
            return str(v["daddr"])
        return str(v["dport"]) if "Port" in str(op) else f"{v['daddr']}:{v['dport']}"
    if call == "security_file_permission" and idx == 1:
        return ACCESS.get(str(v), str(v))
    return str(v)


def _arg_test(call: str, ma: dict[str, Any], ev: dict[str, Any], types: dict[Any, Any]) -> tuple[bool, str, str]:
    idx, op, vals = ma.get("index"), ma.get("operator"), _items(ma.get("values"))
    said = [ACCESS.get(str(v), str(v)) for v in vals] if (call, idx) == ("security_file_permission", 1) else vals
    rule = f"{SUBJECT.get((call, idx), f'argument {idx}')} {OPS.get(op, op)}"
    if op not in ("DPortPriv", "NotDPortPriv"):
        rule += " " + _join(said, negative=str(op).startswith("Not"))
    ok = S._match_arg(op, vals, S._arg_value(call, idx, ev), str(types.get(idx, "")))
    got = _shown(call, idx, op, ev)
    # "(here X)" adds nothing when X is one of the listed values, except after a negative operator, where it says why
    return ok, rule, "" if not str(op).startswith("Not") and got in [str(x) for x in said] else got


def _bin_test(mb: dict[str, Any], ev: dict[str, Any]) -> tuple[bool, str, str]:
    op = mb.get("operator")
    vals = [str(v) for v in _items(mb.get("values"))]
    rule = f"the calling program {OPS.get(op, op)} {_join(vals, negative=str(op).startswith('Not'))}"
    return S._match_binaries([mb], ev["process"]), rule, "" if not str(op).startswith("Not") and ev["process"] in vals else ev["process"]


def _pid_test(mp: dict[str, Any], ev: dict[str, Any]) -> tuple[bool, str, str]:
    op = mp.get("operator")
    rule = f"the PID {OPS.get(op, op)} {_join(_items(mp.get('values')), negative=op == 'NotIn')}"
    return S._match_pids([mp], int(ev.get("pid", 1000))), rule, str(ev.get("pid", 1000))


def _scope_reason(doc: dict[str, Any], ev: dict[str, Any]) -> str:
    md = _map(doc.get("metadata"))
    where = f"namespace {ev['namespace']}" if ev.get("namespace") else "the node itself, outside any pod"
    if doc.get("kind") == "TracingPolicyNamespaced" and ev.get("namespace") != md.get("namespace"):
        return f"Out of scope: the policy applies only in namespace {md.get('namespace')}; this event comes from {where}."
    if ev.get("pod_labels") is None:
        return "Out of scope: the policy applies only to pods; this is a process on the node itself."
    ps = _map(_map(doc.get("spec")).get("podSelector"))
    labels = {str(k): str(v) for k, v in ev["pod_labels"].items()}
    if ev.get("namespace") is not None:
        labels.setdefault(S.NAMESPACE_LABEL, str(ev["namespace"]))
    here = f"this pod is labeled {_labels(ev.get('pod_labels'))}" + (f" in namespace {ev['namespace']}" if ev.get("namespace") else "")
    for k, v in _map(ps.get("matchLabels")).items():
        if labels.get(str(k)) != str(v):
            want = f"namespace {v}" if str(k) == S.NAMESPACE_LABEL else f"pods labeled {k}={v}"
            return f"Out of scope: the policy applies only to {want}; {here}."
    for ex in _items(ps.get("matchExpressions")):
        ex = _map(ex)
        k, op, vals = str(ex.get("key")), ex.get("operator"), [str(v) for v in _items(ex.get("values"))]
        held = {"In": k in labels and labels[k] in vals, "NotIn": not (k in labels and labels[k] in vals),
                "Exists": k in labels, "DoesNotExist": k not in labels}.get(op, True)
        if not held:
            return f"Out of scope: the policy applies only to pods where label {k} {op} {', '.join(vals)}; {here}."
    return f"Out of scope: {here}."


def explain(doc: dict[str, Any], ev: dict[str, Any]) -> tuple[str, str | None, list[str]]:
    """(verdict, deciding action, reasons): the decision simulate.verdict makes, said in words."""
    if not S._workload_applies(doc, ev):
        return "none", None, [_scope_reason(doc, ev)]
    kprobes = _items(_map(doc.get("spec")).get("kprobes"))
    want = S._hook_for_event(ev)
    kps = [kp for kp in kprobes if _map(kp).get("call") == want and want in S.HOOKS]
    if not kps:
        watched = list(dict.fromkeys(HOOK_WORDS.get(_map(kp).get("call"), str(_map(kp).get("call"))) for kp in kprobes))
        what = (f"a {str(ev.get('syscall', '')).removeprefix('sys_')} call" if ev["t"] == "syscall"
                else EVENT_WORDS.get(ev["t"], ev["t"]))
        return "none", None, [f"Not watched: this policy watches {' and '.join(watched) or 'nothing'}; this event is {what}."]
    best, best_act, reasons = "none", None, []
    for kp in kps:
        call = kp["call"]
        types = {a.get("index"): a.get("type") for a in _items(kp.get("args")) if isinstance(a, dict)}
        sels = _items(kp.get("selectors"))
        v, act = ("alert", "Post") if not sels else ("none", None)
        if not sels:
            reasons.append(f"The policy has no conditions on {HOOK_WORDS.get(call, call)}, so every one is recorded.")
        for i, sel in enumerate(sels):
            tests = [_arg_test(call, ma, ev, types) for ma in _items(sel.get("matchArgs"))]
            tests += [_bin_test(mb, ev) for mb in _items(sel.get("matchBinaries"))]
            tests += [_pid_test(mp, ev) for mp in _items(sel.get("matchPIDs"))]
            name = f"Rule {i + 1}" if len(sels) > 1 else "The rule"
            if S._selector_matches(call, sel, ev, types):
                v = S._actions_verdict(call, sel)
                acts = [_map(a).get("action") for a in _items(sel.get("matchActions"))] or ["Post"]
                act = (next((a for a in acts if a in ENFORCE_ACTIONS), None) if v == "block"
                       else ("Post" if v == "alert" else "NoPost"))
                met = "; ".join(rule + (f" (here {got})" if got else "") for _, rule, got in tests) or "it has no conditions"
                reasons.append(f"{name} matches: {met}. Action: {ACTION_WORDS.get(act, act)}.")
                break
            miss = next(((rule, got) for ok, rule, got in tests if not ok), None)
            reasons.append(f"{name} does not match. It needs {miss[0]}" + (f"; here it is {miss[1]}." if miss[1] else ".")
                           if miss else f"{name} does not match.")
        if S.RANK[v] > S.RANK[best]:
            best, best_act = v, act
    return best, best_act, reasons


def _target(ev: dict[str, Any]) -> str:
    if ev["t"] == "connect":
        return f"{ev.get('daddr')}:{ev.get('dport')}"
    if ev["t"] == "syscall":
        args = ", ".join(f"{k}={v}" for k, v in _map(ev.get("args")).items())
        return f"{ev.get('syscall')}({args})"
    return str(ev.get("path", ""))


def event_row(doc: dict[str, Any], ev: dict[str, Any]) -> dict[str, Any]:
    row = {"t": ev["t"], "process": ev.get("process", ""), "target": _target(ev),
           "pod": "(node, no pod)" if ev.get("pod_labels") is None else _labels(ev.get("pod_labels")),
           "namespace": ev.get("namespace") or "", "event": ev}
    try:
        v = S.verdict(doc, ev)
    except Exception as e:  # noqa: BLE001 - Unsupported, or a shape the simulator cannot model
        return {**row, "verdict": "unsupported", "action": None, "why": [f"The simulator cannot model this event: {e}"]}
    try:
        ev_v, act, why = explain(doc, ev)
    except Exception:  # noqa: BLE001 - the verdict stands; only the wording failed
        ev_v, act, why = v, None, []
    if ev_v != v:
        act, why = None, ["The simulator's verdict is shown; the explanation could not reproduce it."]
    return {**row, "verdict": v, "action": act, "why": why}


def sample_events(core: Any) -> tuple[list[dict[str, Any]], str]:
    """Events built around the policy's own values: the verifier's trace sampler when the policy fits the IR, else a
    sample of the grid the policy diff builds."""
    if core.ir is not None:
        events, _ = traces_for(core.ir, seed=0)
        return events, "sample events built around the policy's own values (the verifier's trace sampler)"
    rep = replay_changes(core.doc, core.doc, max_events=2000)
    events = [ev for ev, _, _ in rep["sample"]]
    events.sort(key=lambda ev: S.RANK.get(_safe_verdict(core.doc, ev), 0), reverse=True)
    return events[:MAX_ROWS], "events sampled from the grid the policy diff builds (the policy has more than one hook or selector)"


def _safe_verdict(doc: dict[str, Any], ev: dict[str, Any]) -> str:
    try:
        return S.verdict(doc, ev)
    except Exception:  # noqa: BLE001
        return "none"


# ---------------------------------------------------------------- analyze

LAYER_NAMES = [("syntax", "Syntax", "One YAML document, cilium.io/v1alpha1, TracingPolicy or TracingPolicyNamespaced, a valid name"),
               ("schema", "CRD schema", "Valid against the pinned Tetragon v1.8.0 CRD, unknown fields rejected"),
               ("catalog", "Hook catalog", "Real hooks, exact argument layouts, operators and actions the hook allows"),
               ("replay", "Event replay", "Sample events around the policy's own values, through the simulator"),
               ("lint", "Blast-radius lint", "No enforcement on kube-system, PID 1, the kubelet, the runtime, or node-wide")]


def _diag(loc: Located, path_or_place: Any, severity: str, layer: str, code: str, message: str,
          why: str = "", fixes: list[str] | None = None) -> dict[str, Any]:
    line, col = path_or_place if isinstance(path_or_place, tuple) else loc.line_of(path_or_place)
    return {"line": line, "col": col, "severity": severity, "layer": layer, "code": code, "message": message,
            "why": why, "fixes": fixes or []}


def _facts(doc: dict[str, Any]) -> dict[str, Any]:
    spec = _map(doc.get("spec"))
    md = _map(doc.get("metadata"))
    actions = sorted({str(_map(a).get("action")) for kp in _items(spec.get("kprobes")) for sel in _items(_map(kp).get("selectors"))
                      for a in _items(_map(sel).get("matchActions")) if _map(a).get("action")})
    labels = _map(_map(spec.get("podSelector")).get("matchLabels"))
    ns = md.get("namespace") if doc.get("kind") == "TracingPolicyNamespaced" else None
    if ns:
        scope = f"namespace {ns}" + (f", pods labeled {_labels(labels)}" if labels else "")
    elif spec.get("podSelector") is not None:
        scope = f"pods labeled {_labels(labels)}" if labels else "every pod, no host processes"
    else:
        scope = "every pod and every process on the node"
    return {"name": str(md.get("name", "")), "kind": str(doc.get("kind", "")), "namespace": ns,
            "hooks": [str(_map(kp).get("call")) for kp in _items(spec.get("kprobes"))],
            "actions": actions, "enforces": [a for a in actions if a in ENFORCE_ACTIONS], "scope": scope,
            "scoped": bool(ns or labels or _items(_map(spec.get("podSelector")).get("matchExpressions")))}


def analyze(text: str) -> dict[str, Any]:
    loc = Located(text)
    res = verify_text(text)
    if res.refusal:
        t = strip_fence(text).strip()
        return {"refusal": True, "reason": t.split(":", 1)[-1].strip()}
    out: dict[str, Any] = {"refusal": False, "parsed": res.parsed, "diagnostics": [], "readback": "", "replay": [],
                           "replay_basis": "", "facts": None, "fixes": [], "notes": []}
    diags: list[dict[str, Any]] = out["diagnostics"]
    for e in res.errors.get("syntax", []):
        fixes = ["namespaced"] if "must not set metadata.namespace" in e else []
        why = ("Kubernetes accepts a cluster-scoped TracingPolicy with metadata.namespace and silently drops the namespace, "
               "so the policy applies in every namespace.") if fixes else ""
        diags.append(_diag(loc, syntax_place(loc, e), "error", "syntax", "syntax", e, why, fixes))
    for e in res.errors.get("schema", []):
        diags.append(_diag(loc, schema_path(e), "error", "schema", "schema", e))
    set_aside = res.parsed and _only_kpm(res.doc)
    core = verify_text(core_text(text)[0]) if set_aside else res
    for e in core.errors.get("catalog", []):
        diags.append(_diag(loc, catalog_path(res.doc, e), "error", "catalog", "catalog", e))
    for f in core.lint_findings:
        sev, why, fixes = lint_rule(f)
        diags.append(_diag(loc, lint_path(res.doc, f), sev, "lint", f.split(":", 1)[0], f, why, fixes))
    if set_aside:
        out["notes"].append(KPM_NOTE)

    risky = risky_scalars(loc.root)
    for r in risky:
        what = "key" if r["role"] == "key" else "value"
        diags.append(_diag(loc, loc.pos(r["node"].start_mark.index), "medium", "advice", "UNQUOTED_" + r["reads_as"].upper(),
                           f"The {what} {r['value']} is read as a {r['reads_as']}, not as the text {r['value']!r}.",
                           "YAML 1.1, which Kubernetes uses, reads unquoted yes, no, on, off, y, n, true, false and numbers "
                           "as booleans and numbers. Quote it to keep it text.", ["quote"]))
    doc = res.doc if res.parsed else None
    if doc is not None and isinstance(doc, dict):
        try:
            out["facts"] = _facts(doc)
        except Exception:  # noqa: BLE001 - malformed shapes are already reported by the layers
            out["facts"] = None
        for k, kp in enumerate(_items(_map(doc.get("spec")).get("kprobes"))):
            call = str(_map(kp).get("call"))
            for s, sel in enumerate(_items(_map(kp).get("selectors"))):
                for j, a in enumerate(_items(_map(sel).get("matchActions"))):
                    if _map(a).get("action") == "Override" and call.startswith("security_") and not has_kpm(doc):
                        diags.append(_diag(loc, ["spec", "kprobes", k, "selectors", s, "matchActions", j], "medium", "advice",
                                           "OVERRIDE_KPROBE_MULTI",
                                           f"Override on {call} does not load under Tetragon v1.8.0's default flags.",
                                           "Measured in the project's kernel loop: with default flags Tetragon attaches "
                                           "security_ hooks through kprobe_multi, and all 24 such Override policies loaded "
                                           "once spec.options set disable-kprobe-multi to \"1\".", ["kprobe_multi"]))
        facts = out["facts"]
        if facts and facts["enforces"] and not facts["scoped"] and core.lint_ok:
            diags.append(_diag(loc, ["spec"], "low", "advice", "HOST_PROCESSES",
                               "This policy enforces on every pod and on processes of the node itself.",
                               "With no podSelector and no namespace, a policy also covers node agents. Scope it to the "
                               "workload you mean.", ["scope"]))

    layers = {"syntax": res.syntax_ok, "schema": res.schema_ok if res.parsed else None,
              "catalog": core.catalog_ok if res.parsed else None,
              # as tetrascribe.explain: with the catalog failed and no finding, the lint has nothing to say (not run)
              "lint": (core.lint_ok if core.catalog_ok or core.lint_findings else None) if res.parsed else None}
    replay_state: dict[str, Any] = {"ok": None, "status": "skipped", "summary": "Not run: the policy must pass syntax, schema and catalog first."}
    if core.valid and core.doc is not None:
        try:
            out["readback"] = readback.read_back(core.doc)
        except Exception:  # noqa: BLE001
            out["readback"] = readback.NO_READBACK
        if set_aside and out["readback"] != readback.NO_READBACK:
            out["readback"] += (" It sets spec.options disable-kprobe-multi to \"1\", so Tetragon attaches the hook with a "
                                "single kprobe instead of kprobe_multi.")
        try:
            events, basis = sample_events(core)
            rows = [event_row(core.doc, ev) for ev in events]
            out["replay"], out["replay_basis"] = rows, basis
            counts = {v: sum(r["verdict"] == v for r in rows) for v in ("block", "alert", "none", "unsupported")}
            unsupported = counts["unsupported"]
            replay_state = {"ok": None if unsupported else True, "status": "ran", "counts": counts,
                            "summary": (f"{len(rows)} events: {counts['block']} blocked, {counts['alert']} alerted, "
                                        f"{counts['none']} ignored" + (f", {unsupported} not modeled" if unsupported else "")
                                        + ". There is no expected verdict to compare with here: read the events and "
                                        "check them against what you meant.")}
        except Exception as e:  # noqa: BLE001 - a policy the sampler or simulator cannot model still gets its layers
            replay_state = {"ok": None, "status": "skipped", "summary": f"The simulator cannot model this policy ({type(e).__name__}: {e})."}
    layer_out = []
    for key, name, desc in LAYER_NAMES:
        entry = {"id": key, "name": name, "desc": desc}
        if key == "replay":
            entry.update(replay_state)
        else:
            entry["ok"] = layers[key]
            entry["errors"] = [d for d in diags if d["layer"] == key]
            if key == "catalog" and set_aside:
                entry["note"] = KPM_NOTE
        layer_out.append(entry)
    out["layers"] = layer_out
    out["valid"] = bool(res.parsed and res.syntax_ok and res.schema_ok and core.catalog_ok)
    out["lint_ok"] = bool(core.lint_ok) if res.parsed else False
    out["fixes"] = available_fixes(loc, diags)
    order = {"error": 0, "critical": 1, "high": 2, "medium": 3, "low": 4}
    diags.sort(key=lambda d: (d["line"], order.get(d["severity"], 5)))
    return out


# ---------------------------------------------------------------- fixes

FIX_TEXT = {
    "audit": ("Switch enforcement to audit", "Every Sigkill and Override becomes Post: the policy reports and blocks nothing. "
              "Run it like this first and watch the events."),
    "kprobe_multi": ("Add spec.options disable-kprobe-multi", "Lets Override on a security_ hook load under Tetragon's "
                     "default flags (measured in the project's kernel loop)."),
    "scope": ("Add a namespace or pod label scope", "Limits the policy to one namespace (as a TracingPolicyNamespaced) or to "
              "pods with one label."),
    "namespaced": ("Make it a TracingPolicyNamespaced", "A cluster-scoped TracingPolicy ignores metadata.namespace. As a "
                   "TracingPolicyNamespaced it applies only in that namespace."),
    "quote": ("Quote keys and values YAML would read as booleans or numbers", "Keeps on, yes, no, y, n and numbers as text "
              "where text is meant."),
}


def available_fixes(loc: Located, diags: list[dict[str, Any]]) -> list[dict[str, Any]]:
    doc = loc.doc
    if doc is None or not isinstance(_map(doc).get("spec"), dict):
        return []
    wanted = {f for d in diags for f in d["fixes"]}
    out = []
    if _enforcing(doc):
        out.append("audit")
    if any(str(_map(kp).get("call")).startswith("security_") and any(
            _map(a).get("action") == "Override" for sel in _items(_map(kp).get("selectors")) for a in _items(_map(sel).get("matchActions")))
           for kp in _items(doc["spec"].get("kprobes"))) and not has_kpm(doc):
        out.append("kprobe_multi")
    out.append("scope")
    if doc.get("kind") == "TracingPolicy" and _map(doc.get("metadata")).get("namespace") is not None:
        out.append("namespaced")
    if risky_scalars(loc.root):
        out.append("quote")
    return [{"id": f, "title": FIX_TEXT[f][0], "why": FIX_TEXT[f][1], "recommended": f in wanted} for f in out]


class FixError(Exception):
    """The fix does not apply here, or a value given for it is invalid."""


class LayoutError(FixError):
    """The fix applies, but the text is laid out in a way a line edit cannot change safely (flow style, for example)."""


def _q(s: str) -> str:
    return json.dumps(str(s), ensure_ascii=False)


def _styled(node: yaml.ScalarNode, value: str) -> str:
    """A replacement for a scalar in the node's own quoting style."""
    if node.style == '"':
        return _q(value)
    if node.style == "'":
        return "'" + value.replace("'", "''") + "'"
    if node.style is None and reads_as(value) is None and re.fullmatch(r"[A-Za-z0-9_./-]+", value):
        return value
    return _q(value)


def _key(name: str) -> str:
    return name if re.fullmatch(r"[A-Za-z0-9_./-]+", name) and reads_as(name) is None else _q(name)


class Editor:
    def __init__(self, loc: Located):
        if loc.root is None or loc.doc is None:
            raise FixError("the text is not one YAML document, so there is nothing to fix safely")
        self.loc, self.body, self.edits = loc, loc.body, []

    def replace(self, start: int, end: int, text: str) -> None:
        self.edits.append((start, end, text))

    def scalar(self, node: yaml.Node, value: str) -> None:
        if not isinstance(node, yaml.ScalarNode):
            raise LayoutError("expected a single value")
        self.replace(node.start_mark.index, node.end_mark.index, _styled(node, value))

    def line_start(self, index: int) -> int:
        return self.body.rfind("\n", 0, index) + 1

    def after_line(self, index: int) -> int:
        nl = self.body.find("\n", index)
        return len(self.body) if nl < 0 else nl + 1

    def result(self) -> str:
        body = self.body
        for start, end, text in sorted(self.edits, key=lambda e: (e[0], e[1]), reverse=True):
            body = body[:start] + text + body[end:]
        loc = self.loc
        return loc.text[: loc.base] + body.rstrip("\n") + loc.text[loc.base + len(loc.body.rstrip("\n")):]


def _last_scalar_end(node: yaml.Node) -> int:
    if isinstance(node, yaml.ScalarNode):
        return node.end_mark.index
    kids = [x for pair in node.value for x in pair] if isinstance(node, yaml.MappingNode) else list(node.value)
    return max([_last_scalar_end(k) for k in kids] or [node.start_mark.index])


def _block_map(node: yaml.Node | None, what: str) -> yaml.MappingNode:
    if not isinstance(node, yaml.MappingNode) or node.flow_style or not node.value:
        raise LayoutError(f"{what} is not written as an indented block, so the fix would have to rewrite it")
    return node


def _indent_unit(loc: Located) -> int:
    spec = loc.walk(["spec"])[0]
    if isinstance(spec, yaml.MappingNode) and spec.value:
        _, spec_key, _ = loc.walk(["spec"])
        unit = spec.value[0][0].start_mark.column - spec_key.start_mark.column
        if unit > 0:
            return unit
    return 2


def _fix_audit(ed: Editor) -> str:
    loc, n = ed.loc, 0
    for k, s, sel in _enforcing(loc.doc):
        for j, a in enumerate(_items(sel.get("matchActions"))):
            if _map(a).get("action") not in ENFORCE_ACTIONS:
                continue
            item = loc.walk(["spec", "kprobes", k, "selectors", s, "matchActions", j])[0]
            if not isinstance(item, yaml.MappingNode) or not item.value:
                raise LayoutError("a matchActions entry is not a mapping")
            if any(not isinstance(v, yaml.ScalarNode) for _, v in item.value):
                raise LayoutError("a matchActions entry has nested values; edit it by hand")
            parts = []
            for kn, vn in item.value:
                if kn.value in ("argError", "argSig"):
                    continue
                head = ed.body[kn.start_mark.index:vn.start_mark.index]
                parts.append(head + (_styled(vn, "Post") if kn.value == "action" else ed.body[vn.start_mark.index:vn.end_mark.index]))
            sep = ", " if item.flow_style else "\n" + " " * item.value[0][0].start_mark.column
            ed.replace(item.value[0][0].start_mark.index, item.value[-1][1].end_mark.index, sep.join(parts))
            n += 1
    if not n:
        raise FixError("the policy has no Sigkill or Override to switch")
    return f"{n} enforcing action{'s' if n > 1 else ''} switched to Post; argError removed where it was set."


def _fix_kpm(ed: Editor) -> str:
    loc = ed.loc
    if has_kpm(loc.doc):
        raise FixError("spec.options already sets disable-kprobe-multi")
    if not any(str(_map(kp).get("call")).startswith("security_") and any(
            _map(a).get("action") == "Override" for sel in _items(_map(kp).get("selectors")) for a in _items(_map(sel).get("matchActions")))
            for kp in _items(_map(loc.doc.get("spec")).get("kprobes"))):
        raise FixError("the policy has no Override on a security_ hook, so it does not need this option")
    spec = _block_map(loc.walk(["spec"])[0], "spec")
    first = spec.value[0][0]
    ind = " " * first.start_mark.column
    kprobes = loc.walk(["spec", "kprobes"])[0]
    dash = ind + (" " * max(0, kprobes.start_mark.column - first.start_mark.column) if isinstance(kprobes, yaml.SequenceNode)
                  and not kprobes.flow_style else "")
    item = f'{dash}- name: "{KPM}"\n{dash}  value: "1"\n'
    opts, _, found = loc.walk(["spec", "options"])
    if found:
        if not isinstance(opts, yaml.SequenceNode) or opts.flow_style or not opts.value:
            raise LayoutError("spec.options is not an indented list; edit it by hand")
        dash, col = " " * opts.start_mark.column, " " * opts.value[0].start_mark.column
        at = ed.after_line(_last_scalar_end(opts.value[-1]))
        ed.replace(at, at, f'{dash}- name: "{KPM}"\n{col}value: "1"\n')
        return "Appended disable-kprobe-multi to spec.options."
    at = ed.line_start(first.start_mark.index)
    ed.replace(at, at, f"{ind}options:\n{item}")
    return 'Added spec.options with disable-kprobe-multi set to "1".'


def _fix_kind(ed: Editor) -> None:
    node = ed.loc.walk(["kind"])[0]
    if ed.loc.doc.get("kind") == "TracingPolicy":
        ed.scalar(node, "TracingPolicyNamespaced")


def _fix_namespaced(ed: Editor) -> str:
    if ed.loc.doc.get("kind") != "TracingPolicy" or _map(ed.loc.doc.get("metadata")).get("namespace") is None:
        raise FixError("only a TracingPolicy that sets metadata.namespace needs this")
    _fix_kind(ed)
    return f"kind is now TracingPolicyNamespaced, so namespace {_map(ed.loc.doc.get('metadata')).get('namespace')} applies."


def _fix_scope(ed: Editor, params: dict[str, Any]) -> str:
    loc = ed.loc
    unit = " " * _indent_unit(loc)
    if params.get("namespace"):
        ns = str(params["namespace"]).strip()
        if not DNS1123.match(ns) or len(ns) > 63:
            raise FixError(f"{ns!r} is not a valid namespace name (lowercase letters, digits and '-', at most 63)")
        meta = _block_map(loc.walk(["metadata"])[0], "metadata")
        _fix_kind(ed)
        node, _, found = loc.walk(["metadata", "namespace"])
        if found:
            ed.scalar(node, ns)
        else:
            name, _, has_name = loc.walk(["metadata", "name"])
            anchor = name if has_name else meta.value[-1][1]
            at = ed.after_line(_last_scalar_end(anchor))
            ed.replace(at, at, f"{' ' * meta.value[0][0].start_mark.column}namespace: {_q(ns)}\n")
        return f"The policy now applies only in namespace {ns}, as a TracingPolicyNamespaced."
    key, value = str(params.get("key", "")).strip(), str(params.get("value", "")).strip()
    if not LABEL_KEY.match(key) or len(key.split("/")[-1]) > 63:
        raise FixError(f"{key!r} is not a valid label key")
    if not LABEL_VAL.match(value) or len(value) > 63 or not value:
        raise FixError(f"{value!r} is not a valid label value")
    pair = f"{_key(key)}: {_q(value)}"
    spec = _block_map(loc.walk(["spec"])[0], "spec")
    ind = " " * spec.value[0][0].start_mark.column
    ps, ps_key, has_ps = loc.walk(["spec", "podSelector"])
    if not has_ps:
        at = ed.line_start(spec.value[0][0].start_mark.index)
        ed.replace(at, at, f"{ind}podSelector:\n{ind}{unit}matchLabels:\n{ind}{unit}{unit}{pair}\n")
    else:
        ml, ml_key, has_ml = loc.walk(["spec", "podSelector", "matchLabels"])
        if has_ml:
            hit = next((v for k, v in getattr(ml, "value", []) if isinstance(ml, yaml.MappingNode) and k.value == key), None)
            if hit is not None:
                ed.scalar(hit, value)
            elif isinstance(ml, yaml.MappingNode) and not ml.flow_style and ml.value:
                at = ed.line_start(ml.value[0][0].start_mark.index)
                ed.replace(at, at, " " * ml.value[0][0].start_mark.column + pair + "\n")
            else:  # matchLabels: {} or empty
                col = ml_key.start_mark.column
                ed.replace(ml_key.end_mark.index, max(ml.end_mark.index, ml_key.end_mark.index + 1),
                           f":\n{' ' * col}{unit}{pair}")
        elif isinstance(ps, yaml.MappingNode) and not ps.flow_style and ps.value:
            at = ed.line_start(ps.value[0][0].start_mark.index)
            col = " " * ps.value[0][0].start_mark.column
            ed.replace(at, at, f"{col}matchLabels:\n{col}{unit}{pair}\n")
        else:  # podSelector: {} or empty: it selected every pod
            col = " " * ps_key.start_mark.column
            ed.replace(ps_key.end_mark.index, max(ps.end_mark.index, ps_key.end_mark.index + 1),
                       f":\n{col}{unit}matchLabels:\n{col}{unit}{unit}{pair}")
    return f"The policy now applies only to pods labeled {key}={value}."


def _fix_quote(ed: Editor) -> str:
    risky = risky_scalars(ed.loc.root)
    if not risky:
        raise FixError("nothing to quote")
    for r in risky:
        ed.replace(r["node"].start_mark.index, r["node"].end_mark.index, _q(r["value"]))
    return f"Quoted {len(risky)} value{'s' if len(risky) > 1 else ''}: " + ", ".join(r["value"] for r in risky[:8]) + "."


def _rewrite(loc: Located, fix: str, params: dict[str, Any]) -> tuple[str, str]:
    """The same change made on the parsed document, written back in a standard layout. Used only when a text edit
    cannot be made safely (flow style and other unusual layouts). Comments inside the document are lost."""
    doc = copy.deepcopy(loc.doc)
    spec = doc.setdefault("spec", {})
    md = doc.setdefault("metadata", {})
    if fix == "audit":
        for kp in _items(spec.get("kprobes")):
            for sel in _items(_map(kp).get("selectors")):
                for a in _items(_map(sel).get("matchActions")):
                    if _map(a).get("action") in ENFORCE_ACTIONS:
                        a["action"] = "Post"
                        a.pop("argError", None)
                        a.pop("argSig", None)
    elif fix == "kprobe_multi":
        spec.setdefault("options", [])
        if not isinstance(spec["options"], list):
            raise FixError("spec.options is not a list")
        spec["options"].append({"name": KPM, "value": "1"})
    elif fix == "namespaced":
        doc["kind"] = "TracingPolicyNamespaced"
    elif fix == "scope":
        if params.get("namespace"):
            doc["kind"] = "TracingPolicyNamespaced"
            md["namespace"] = str(params["namespace"]).strip()
        else:
            ps = spec.get("podSelector") if isinstance(spec.get("podSelector"), dict) else {}
            ml = ps.get("matchLabels") if isinstance(ps.get("matchLabels"), dict) else {}
            ml[str(params.get("key", "")).strip()] = str(params.get("value", "")).strip()
            ps["matchLabels"] = ml
            spec["podSelector"] = ps
    else:
        raise FixError("this fix has no rewrite form")
    lead = ""  # the comment lines before the document, which a rewrite can keep
    for line in loc.body.split("\n"):
        if line.startswith("#"):
            lead += line + "\n"
        else:
            break
    out = lead + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, default_flow_style=False)
    return loc.text[: loc.base] + out, "The file was rewritten in a standard layout; comments inside the document were dropped."


FIXES = {"audit": _fix_audit, "kprobe_multi": _fix_kpm, "namespaced": _fix_namespaced, "quote": _fix_quote}


def apply_fix(text: str, fix: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    """The text after one fix, computed as edits that keep the rest of the file as written. Nothing is applied here:
    the page shows the change and the person decides."""
    params = params or {}
    if fix not in FIX_TEXT:
        return {"ok": False, "error": f"unknown fix {fix!r}"}
    loc = Located(text)
    note, rewritten = "", False
    try:
        ed = Editor(loc)
        note = _fix_scope(ed, params) if fix == "scope" else FIXES[fix](ed)
        new = ed.result()
        if Located(new).doc is None:
            raise LayoutError("the edit did not leave one YAML document")
    except LayoutError:  # the layout is unusual: make the same change on the parsed document instead
        try:
            new, note = _rewrite(loc, fix, params)
            rewritten = True
        except FixError as e:
            return {"ok": False, "error": str(e)}
    except FixError as e:  # the fix does not apply, or a value is invalid: nothing to rewrite
        return {"ok": False, "error": str(e)}
    if new == text:
        return {"ok": False, "error": "the fix changes nothing here"}
    before, after = analyze(text), analyze(new)
    return {"ok": True, "text": new, "note": note, "rewritten": rewritten, "title": FIX_TEXT[fix][0],
            "before": _verdict_line(before), "after": _verdict_line(after)}


def _verdict_line(a: dict[str, Any]) -> str:
    if a.get("refusal"):
        return "refusal"
    failed = [layer["name"] for layer in a["layers"] if layer.get("ok") is False]
    worst = [d for d in a["diagnostics"] if d["layer"] == "lint"]
    if failed:
        return "fails " + ", ".join(failed)
    return "passes every layer" + (f", {len(worst)} lint finding{'s' if len(worst) > 1 else ''}" if worst else "")


# ---------------------------------------------------------------- request guard, replay, diff, coverage


def check_request(request: str, text: str) -> dict[str, Any]:
    rep = guard(request, text).to_dict()
    loc = Located(text)
    does = ""
    if loc.doc is not None:
        try:
            does = policy_does(read_policy(loc.doc))
        except Exception:  # noqa: BLE001 - the guard has already reported what it could not read
            does = ""
    a = analyze(text)
    return {**rep, "does": does, "readback": a.get("readback", ""), "refusal": a.get("refusal", False)}


EVENT_KINDS = ("file_read", "file_write", "exec", "connect", "syscall")


def _clean_event(raw: dict[str, Any]) -> dict[str, Any]:
    t = raw.get("t")
    if t not in EVENT_KINDS:
        raise ValueError(f"event type must be one of {', '.join(EVENT_KINDS)}")
    process = str(raw.get("process") or "").strip()
    if not process:
        raise ValueError("the calling process is empty")
    labels = raw.get("pod_labels")
    if labels is not None and not isinstance(labels, dict):
        raise ValueError("pod labels must be key=value pairs")
    ev: dict[str, Any] = {"t": t, "process": process, "pod_labels": None if labels is None else {str(k): str(v) for k, v in labels.items()},
                          "namespace": (str(raw["namespace"]).strip() or None) if raw.get("namespace") else None,
                          "pid": int(raw.get("pid") or 4242)}
    if labels is None:
        ev["namespace"] = None  # a process on the node has no pod and no namespace
    if t in ("file_read", "file_write", "exec"):
        path = str(raw.get("path") or "").strip()
        if not path:
            raise ValueError("the path is empty")
        ev["path"] = path
    elif t == "connect":
        import ipaddress
        addr = str(raw.get("daddr") or "").strip().removeprefix("[").removesuffix("]")
        try:
            ipaddress.ip_address(addr)
        except ValueError as e:
            raise ValueError(f"{addr!r} is not an IP address (Tetragon sees addresses, not host names)") from e
        port = int(raw.get("dport"))
        if not 0 <= port <= 65535:
            raise ValueError("the port must be between 0 and 65535")
        ev.update(daddr=addr, dport=port)
    else:
        call = str(raw.get("syscall") or "")
        if call not in HOOKS or not HOOKS[call].syscall:
            raise ValueError("pick one of the syscalls the catalog models")
        args = {str(k): str(v) for k, v in _map(raw.get("args")).items()}
        ev.update(syscall=call, args=args)
    return ev


def replay_events(text: str, events: list[dict[str, Any]]) -> dict[str, Any]:
    core = verify_text(core_text(text)[0])
    if core.refusal:
        return {"error": "This is a refusal, so there is no policy to replay."}
    if not core.valid or core.doc is None:
        return {"error": "The policy does not pass syntax, schema and catalog, so Tetragon would not load it. Fix those first."}
    rows = []
    for raw in events:
        try:
            ev = _clean_event(raw)
        except (ValueError, TypeError) as e:
            rows.append({"error": str(e), "event": raw})
            continue
        rows.append(event_row(core.doc, ev))
    return {"rows": rows}


def diff(old: str, new: str) -> dict[str, Any]:
    (o, o_set), (n, n_set) = core_text(old), core_text(new)
    try:
        d = diff_policies(o, n, "this policy", "the other policy")
    except DiffError as e:
        return {"error": str(e)}
    d["notes"] = [f"{who}: {KPM_NOTE}" for who, flag in (("This policy", o_set), ("The other policy", n_set)) if flag]
    return d


COOKBOOK: dict[str, Any] | None = None


def set_cookbook(data: dict[str, Any]) -> dict[str, Any]:
    global COOKBOOK
    COOKBOOK = data
    return {"recipes": len(data.get("recipes", []))}


def _unscoped(doc: dict[str, Any]) -> dict[str, Any]:
    d = copy.deepcopy(doc)
    d.get("spec", {}).pop("podSelector", None)
    if d.get("kind") == "TracingPolicyNamespaced":
        d["kind"] = "TracingPolicy"
    _map(d.get("metadata")).pop("namespace", None)
    return d


COVERAGE_RULE = ("A technique counts as covered when one of your policies reacts (alert or block) to every attack event "
                 "that a cookbook recipe for that technique is labeled to catch, and as partly covered when it reacts to "
                 "some of them. Where a policy applies is ignored for this: its pod labels and namespace are removed "
                 "before the replay, because the recipe events come from an example pod (app=web in namespace prod). "
                 "Same hook only means a policy watches the hook the recipe uses but reacts to none of its attack events. "
                 "This compares behaviour on the recipes' own events, a few per technique, so it shows overlap with the "
                 "cookbook, not protection against the technique.")


def coverage(policies: list[dict[str, Any]]) -> dict[str, Any]:
    if COOKBOOK is None:
        return {"error": "the cookbook is not loaded"}
    rows, loaded = [], []
    for p in policies:
        core = verify_text(core_text(str(p.get("text", "")))[0])
        name = str(p.get("name") or "policy")
        if core.refusal or not core.valid or core.doc is None:
            loaded.append({"name": name, "ok": False, "why": "refusal" if core.refusal else "does not pass syntax, schema and catalog"})
            continue
        loaded.append({"name": name, "ok": True, "hooks": [str(_map(kp).get("call")) for kp in _items(core.doc["spec"].get("kprobes"))],
                       "enforces": bool(_enforcing(core.doc))})
        doc = _unscoped(core.doc)
        hooks = set(loaded[-1]["hooks"])
        for r in COOKBOOK["recipes"]:
            evs = r["events"]
            try:
                verdicts = [S.verdict(doc, e["event"]) for e in evs]
            except Exception:  # noqa: BLE001 - the simulator cannot model this pair
                continue
            hit = [i for i, e in enumerate(evs) if e["outcome"] == "hit"]
            gap = [i for i, e in enumerate(evs) if e["outcome"] == "gap"]
            ok = [i for i, e in enumerate(evs) if e["outcome"] == "ok"]
            reacted = [i for i in hit if verdicts[i] != "none"]
            rows.append({"policy": name, "recipe": r["id"], "techniques": r["techniques"], "hits": len(hit), "reacted": len(reacted),
                         "blocks": sum(verdicts[i] == "block" for i in reacted), "gaps_caught": sum(verdicts[i] != "none" for i in gap),
                         "gaps": len(gap), "benign_flagged": sum(verdicts[i] != "none" for i in ok), "benign": len(ok),
                         "same_hook": r["hook"] in hooks})
    rank = {"covered": 3, "partial": 2, "hook": 1, "none": 0}
    techniques = {}
    for t, info in COOKBOOK["attack"]["techniques"].items():
        best, evidence = "none", []
        for row in rows:
            if t not in row["techniques"]:
                continue
            status = ("covered" if row["reacted"] == row["hits"] and row["hits"] else "partial" if row["reacted"]
                      else "hook" if row["same_hook"] else "none")
            if status != "none":
                evidence.append({**row, "status": status})
            if rank[status] > rank[best]:
                best = status
        evidence.sort(key=lambda e: (-rank[e["status"]], -e["reacted"], e["policy"], e["recipe"]))
        techniques[t] = {"status": best, "evidence": evidence[:6], "name": info["name"], "tactics": info["tactics"]}
    return {"policies": loaded, "techniques": techniques, "rule": COVERAGE_RULE}


# ---------------------------------------------------------------- the page's entry point

FUNCS = {"analyze": analyze, "fix": apply_fix, "guard": check_request, "replay": replay_events, "diff": diff,
         "coverage": coverage, "set_cookbook": set_cookbook}


def _jsonable(x: Any) -> Any:
    if isinstance(x, dict):
        return {str(k): _jsonable(v) for k, v in x.items() if not str(k).startswith("_")}
    if isinstance(x, (list, tuple)):
        return [_jsonable(v) for v in x]
    return x


def dispatch(name: str, args_json: str) -> str:
    """Run one call and return JSON. Never raises: an error comes back as {"error": ...} so the page can show it."""
    try:
        args = json.loads(args_json)
        out = FUNCS[name](**args)
    except Exception as e:  # noqa: BLE001 - untrusted input from the page
        out = {"error": f"{type(e).__name__}: {e}"[:500]}
    return json.dumps(_jsonable(out), default=str, ensure_ascii=False)
