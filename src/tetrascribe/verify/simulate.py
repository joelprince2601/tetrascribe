"""Layer 4: behavior simulator. Replays normalized events against a policy dict.

This models the policy language, not the kernel. Assumptions (also in the README):
- Selectors on a hook are tried in order; the first selector whose filters all match decides
  the actions (this is what makes the upstream NoPost / Post pattern work).
- Within a selector all filters are ANDed; values inside one filter are ORed.
- Prefix / Postfix are plain byte-string prefix / suffix tests, as in Tetragon
  (so Prefix "/etc/shadow" also matches "/etc/shadow-backup"). Postfix values, and Equal values on
  string arguments, are compared after the trailing NUL characters Tetragon strips are removed.
- DAddr / NotDAddr take IPs or CIDRs; DPort / NotDPort take port numbers or 'min:max' ranges.
  Values are read as Tetragon reads them; a value it would not load raises Unsupported.
- matchBinaries tests the binary of the calling process. For exec this is the parent
  (the process calling execve), and matchArgs index 0 is the binary being executed.
- A podSelector (even an empty one, which selects every pod) never matches a host process (no pod).
  Its matchLabels and matchExpressions are evaluated as Tetragon's policy filter does
  (pkg/labels/labels.go): over the pod's labels plus k8s:io.kubernetes.pod.namespace, which Tetragon
  adds to every pod. TracingPolicyNamespaced only applies to pods in its namespace.
- Override blocks only with a negative errno (-4095..-1) as argError; any other Override, and
  matchBinaries.followChildren or matchPIDs.isNamespacePID / followForks, raise Unsupported.
- No TOCTOU, no rate limits, no kernel version effects.

Event shape:
  {"t": "file_read|file_write|exec|connect|syscall", "process": "/usr/bin/cat",
   "path": "/etc/shadow", "daddr": "10.0.0.5", "dport": 443, "syscall": "sys_mount",
   "pod_labels": {"app": "web"} | null, "namespace": "prod" | null, "pid": 1234}

Verdicts: "none", "alert" (Post), "block" (Sigkill or Override).
"""
from __future__ import annotations

import ipaddress
from typing import Any

from ..catalog import HOOKS, MAY_READ, MAY_WRITE
from .catalog_check import UNMODELLED, arg_error_ok, go_int, ip_net, port_range, stored_value

RANK = {"none": 0, "alert": 1, "block": 2}
NAMESPACE_LABEL = "k8s:io.kubernetes.pod.namespace"  # Tetragon adds it to every pod's labels (pkg/labels/labels.go)


class Unsupported(Exception):
    pass


def _hook_for_event(ev: dict[str, Any]) -> str | None:
    t = ev["t"]
    if t in ("file_read", "file_write"):
        return "security_file_permission"
    if t == "exec":
        return "security_bprm_check"
    if t == "connect":
        return "tcp_connect"
    if t == "syscall":
        return ev.get("syscall")
    return None


def _arg_value(call: str, index: int, ev: dict[str, Any]) -> Any:
    if call == "security_file_permission":
        if index == 0:
            return ev["path"]
        if index == 1:
            return MAY_READ if ev["t"] == "file_read" else MAY_WRITE
    if call == "security_bprm_check" and index == 0:
        return ev["path"]
    if call == "tcp_connect" and index == 0:
        return {"daddr": ev["daddr"], "dport": ev["dport"]}
    args = ev.get("args") or {}
    if str(index) in args:
        return args[str(index)]
    raise Unsupported(f"no value for {call} arg {index}")


def _to_int(v: Any) -> int:
    """An integer as Tetragon's strconv.ParseInt(v, 0, ...) reads it (so "04" is octal 4); ValueError otherwise."""
    return go_int(str(v).strip())


def _in_net(addr: str, value: str) -> bool:
    try:
        net = ip_net(value)
    except ValueError as e:
        raise Unsupported(f"bad address {value!r}") from e
    return ipaddress.ip_address(addr) in net


def _port_in(port: int, value: str) -> bool:
    try:
        lo, hi = port_range(value)
    except ValueError as e:
        raise Unsupported(f"bad port {value!r}") from e
    return lo <= port <= hi


def _match_arg(op: str, values: list[Any], val: Any, arg_type: str = "") -> bool:
    vals = [stored_value(op, arg_type, str(v)) for v in values]  # as Tetragon stores them (trailing NULs)
    if op in ("DAddr", "NotDAddr", "DPort", "NotDPort", "DPortPriv", "NotDPortPriv"):
        if not isinstance(val, dict):
            raise Unsupported(f"{op} on non-socket arg")
        if op == "DAddr":
            return any(_in_net(val["daddr"], v) for v in vals)
        if op == "NotDAddr":
            return not any(_in_net(val["daddr"], v) for v in vals)
        if op == "DPort":
            return any(_port_in(int(val["dport"]), v) for v in vals)
        if op == "NotDPort":
            return not any(_port_in(int(val["dport"]), v) for v in vals)
        if op == "DPortPriv":
            return int(val["dport"]) < 1024
        return int(val["dport"]) >= 1024
    if isinstance(val, dict):
        raise Unsupported(f"{op} on socket arg")
    s = str(val)
    if op == "Equal":
        if s.lstrip("-").isdigit():
            return any(_safe_int_eq(s, v) for v in vals)
        return s in vals
    if op == "NotEqual":
        if s.lstrip("-").isdigit():
            return not any(_safe_int_eq(s, v) for v in vals)
        return s not in vals
    if op == "Prefix":
        return any(s.startswith(v) for v in vals)
    if op == "NotPrefix":
        return not any(s.startswith(v) for v in vals)
    if op == "Postfix":
        return any(s.endswith(v) for v in vals)
    if op == "NotPostfix":
        return not any(s.endswith(v) for v in vals)
    if op == "Mask":
        return any(_to_int(s) & _to_int(v) for v in vals)
    raise Unsupported(f"operator {op} not simulated")


def _safe_int_eq(a: str, b: str) -> bool:
    try:
        return _to_int(a) == _to_int(b)
    except ValueError:
        return a == b


def _match_binaries(filters: list[dict[str, Any]], process: str) -> bool:
    for f in filters:
        _modelled(f, "matchBinaries")
        op, vals = f.get("operator"), [str(v) for v in f.get("values") or []]
        ok = {
            "In": process in vals,
            "NotIn": process not in vals,
            "Prefix": any(process.startswith(v) for v in vals),
            "NotPrefix": not any(process.startswith(v) for v in vals),
            "Postfix": any(process.endswith(v) for v in vals),
            "NotPostfix": not any(process.endswith(v) for v in vals),
        }.get(op)
        if ok is None:
            raise Unsupported(f"matchBinaries operator {op}")
        if not ok:
            return False
    return True


def _modelled(f: dict[str, Any], what: str) -> None:
    for field in UNMODELLED[what]:
        if f.get(field):
            raise Unsupported(f"{what}.{field} is not modelled")


def _match_pids(filters: list[dict[str, Any]], pid: int) -> bool:
    for f in filters:
        _modelled(f, "matchPIDs")
        vals = [int(v) for v in f.get("values") or []]
        if f.get("operator") == "In" and pid not in vals:
            return False
        if f.get("operator") == "NotIn" and pid in vals:
            return False
        if f.get("operator") not in ("In", "NotIn"):
            raise Unsupported("matchPIDs operator")
    return True


def _workload_applies(doc: dict[str, Any], ev: dict[str, Any]) -> bool:
    if doc.get("kind") == "TracingPolicyNamespaced":
        if ev.get("namespace") is None or ev.get("namespace") != (doc.get("metadata") or {}).get("namespace"):
            return False
    ps = (doc.get("spec") or {}).get("podSelector")
    if ps is not None:  # null is an absent field; {} selects every pod, and only pods
        if ev.get("pod_labels") is None:
            return False
        labels = {str(k): str(v) for k, v in ev["pod_labels"].items()}
        if ev.get("namespace") is not None:
            labels.setdefault(NAMESPACE_LABEL, str(ev["namespace"]))
        for k, v in (ps.get("matchLabels") or {}).items():
            if labels.get(str(k)) != str(v):
                return False
        for ex in ps.get("matchExpressions") or []:
            k, op, vals = str(ex.get("key")), ex.get("operator"), [str(v) for v in ex.get("values") or []]
            if op == "In" and (k not in labels or labels[k] not in vals):
                return False
            if op == "NotIn" and k in labels and labels[k] in vals:
                return False
            if op == "Exists" and k not in labels:
                return False
            if op == "DoesNotExist" and k in labels:
                return False
            if op not in ("In", "NotIn", "Exists", "DoesNotExist"):
                raise Unsupported(f"podSelector operator {op}")
    return True


def _selector_matches(call: str, sel: dict[str, Any], ev: dict[str, Any], declared: dict[int, str] | set[int]) -> bool:
    """`declared` maps each declared arg index to its type (a set of indexes is still accepted: types unknown)."""
    for ma in sel.get("matchArgs") or []:
        idx = ma.get("index")
        if idx not in declared:
            raise Unsupported(f"matchArgs on undeclared index {idx}")
        arg_type = str(declared[idx]) if isinstance(declared, dict) else ""
        if not _match_arg(ma.get("operator"), ma.get("values") or [], _arg_value(call, idx, ev), arg_type):
            return False
    if sel.get("matchBinaries") and not _match_binaries(sel["matchBinaries"], ev["process"]):
        return False
    if sel.get("matchPIDs") and not _match_pids(sel["matchPIDs"], int(ev.get("pid", 1000))):
        return False
    return True


def _actions_verdict(call: str, sel: dict[str, Any]) -> str:
    entries = sel.get("matchActions") or []
    acts = [a.get("action") for a in entries]
    if not acts:
        return "alert"
    for a in entries:
        if a.get("action") == "Override" and not (HOOKS[call].override_capable and arg_error_ok(a)):
            raise Unsupported(f"Override with argError {a.get('argError')!r} on {call} does not deny the call")
    if any(a in ("Sigkill", "Override") for a in acts):
        return "block"
    if "Post" in acts:
        return "alert"
    if all(a == "NoPost" for a in acts):
        return "none"
    raise Unsupported(f"actions {acts}")


def verdict(doc: dict[str, Any], ev: dict[str, Any]) -> str:
    if not _workload_applies(doc, ev):
        return "none"
    want = _hook_for_event(ev)
    best = "none"
    for kp in (doc.get("spec") or {}).get("kprobes") or []:
        call = kp.get("call")
        if call != want or call not in HOOKS:
            continue
        declared = {a.get("index"): a.get("type") for a in kp.get("args") or []}
        sels = kp.get("selectors") or []
        if not sels:
            v = "alert"
        else:
            v = "none"
            for sel in sels:
                if _selector_matches(call, sel, ev, declared):
                    v = _actions_verdict(call, sel)
                    break
        if RANK[v] > RANK[best]:
            best = v
    return best


def simulate(doc: dict[str, Any], events: list[dict[str, Any]]) -> list[str]:
    """Verdict per event. Raises Unsupported if the policy uses features outside the model."""
    return [verdict(doc, ev) for ev in events]
