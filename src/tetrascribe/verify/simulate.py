"""Layer 4: behavior simulator. Replays normalized events against a policy dict.

This models the policy language, not the kernel. Assumptions (also in the README):
- Selectors on a hook are tried in order; the first selector whose filters all match decides
  the actions (this is what makes the upstream NoPost / Post pattern work).
- Within a selector all filters are ANDed; values inside one filter are ORed.
- Prefix / Postfix are plain byte-string prefix / suffix tests, as in Tetragon
  (so Prefix "/etc/shadow" also matches "/etc/shadow-backup").
- DAddr / NotDAddr take IPs or CIDRs; DPort / NotDPort take port numbers.
- matchBinaries tests the binary of the calling process. For exec this is the parent
  (the process calling execve), and matchArgs index 0 is the binary being executed.
- podSelector requires every matchLabels pair on the event's pod; host processes (no pod)
  never match a podSelector. TracingPolicyNamespaced only applies to pods in its namespace.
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

RANK = {"none": 0, "alert": 1, "block": 2}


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
    return int(str(v).strip(), 0)


def _in_net(addr: str, value: str) -> bool:
    try:
        return ipaddress.ip_address(addr) in ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError as e:
        raise Unsupported(f"bad address {value!r}") from e


def _match_arg(op: str, values: list[Any], val: Any) -> bool:
    vals = [str(v) for v in values]
    if op in ("DAddr", "NotDAddr", "DPort", "NotDPort", "DPortPriv", "NotDPortPriv"):
        if not isinstance(val, dict):
            raise Unsupported(f"{op} on non-socket arg")
        if op == "DAddr":
            return any(_in_net(val["daddr"], v) for v in vals)
        if op == "NotDAddr":
            return not any(_in_net(val["daddr"], v) for v in vals)
        if op == "DPort":
            return any(_to_int(v) == int(val["dport"]) for v in vals)
        if op == "NotDPort":
            return not any(_to_int(v) == int(val["dport"]) for v in vals)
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


def _match_pids(filters: list[dict[str, Any]], pid: int) -> bool:
    for f in filters:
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
    if ps:
        labels = ev.get("pod_labels")
        if labels is None:
            return False
        for k, v in (ps.get("matchLabels") or {}).items():
            if labels.get(k) != str(v):
                return False
        for ex in ps.get("matchExpressions") or []:
            k, op, vals = ex.get("key"), ex.get("operator"), [str(v) for v in ex.get("values") or []]
            if op == "In" and labels.get(k) not in vals:
                return False
            if op == "NotIn" and labels.get(k) in vals:
                return False
            if op == "Exists" and k not in labels:
                return False
            if op == "DoesNotExist" and k in labels:
                return False
    return True


def _selector_matches(call: str, sel: dict[str, Any], ev: dict[str, Any], declared: set[int]) -> bool:
    for ma in sel.get("matchArgs") or []:
        idx = ma.get("index")
        if idx not in declared:
            raise Unsupported(f"matchArgs on undeclared index {idx}")
        if not _match_arg(ma.get("operator"), ma.get("values") or [], _arg_value(call, idx, ev)):
            return False
    if sel.get("matchBinaries") and not _match_binaries(sel["matchBinaries"], ev["process"]):
        return False
    if sel.get("matchPIDs") and not _match_pids(sel["matchPIDs"], int(ev.get("pid", 1000))):
        return False
    return True


def _actions_verdict(sel: dict[str, Any]) -> str:
    acts = [a.get("action") for a in sel.get("matchActions") or []]
    if not acts:
        return "alert"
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
        declared = {a.get("index") for a in kp.get("args") or []}
        sels = kp.get("selectors") or []
        if not sels:
            v = "alert"
        else:
            v = "none"
            for sel in sels:
                if _selector_matches(call, sel, ev, declared):
                    v = _actions_verdict(sel)
                    break
        if RANK[v] > RANK[best]:
            best = v
    return best


def simulate(doc: dict[str, Any], events: list[dict[str, Any]]) -> list[str]:
    """Verdict per event. Raises Unsupported if the policy uses features outside the model."""
    return [verdict(doc, ev) for ev in events]
