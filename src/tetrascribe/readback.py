"""What a TracingPolicy does, in plain English, built from the policy's own fields.

The read-back is total over the policies the verifier accepts: every matchArgs entry, every binary operator, the PID
filter, the action and the scope are said, in selector order. When there is no podSelector and no namespace it says
the policy covers processes on the host too. For any shape outside that (an unknown hook, operator, field or action)
it says NO_READBACK instead of guessing.

It does not reuse the template grammar that wrote the training intents (data/intents.py): that grammar only has to
cover the shapes the generator samples, and on other shapes it can state the opposite of the policy.

Wording rules, relied on by scripts/build_cookbook.py: an enforcing rule starts with "Kill" or "Block", a report-only
rule with "Report"; "other than" and "outside" appear only for negated filters; every matched value is written
bare, separated by spaces or commas. A value is said as Tetragon stores it (a Postfix without its trailing NUL
characters), and a character that is not printable is written as an escape such as \x00.
"""
from __future__ import annotations

from typing import Any

from .catalog import HOOKS, MAY_READ, MAY_WRITE
from .verify.catalog_check import arg_error_ok, go_int, port_range, stored_value
from .verify.simulate import NAMESPACE_LABEL

NO_READBACK = "no read-back available"
ERRNO = {-1: "EPERM", -2: "ENOENT", -13: "EACCES", -22: "EINVAL", -95: "EOPNOTSUPP"}
ARG_NAMES = {
    ("sys_mount", 0): "the mount source", ("sys_mount", 1): "the mount target",
    ("sys_pivot_root", 0): "the new root", ("sys_pivot_root", 1): "the old root",
    ("sys_setuid", 0): "the new UID", ("sys_ptrace", 2): "argument 2",
}
SELECTOR_KEYS = {"matchArgs", "matchBinaries", "matchActions", "matchPIDs"}
FILE_NOTE = ("security_file_permission sees read and write calls: it does not see file access through mmap, or "
             "truncation (Tetragon's file-monitoring example adds security_mmap_file and security_path_truncate for those).")
EXEC_PARENT_NOTE = ("On exec, the binary filter tests the process that calls exec (the parent), "
                    "not the binary being started.")


class NotCovered(Exception):
    """A shape this read-back does not describe."""


def join(items: list[str], conj: str = "or") -> str:
    items = list(items)
    if not items:
        raise NotCovered("empty value list")
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + f" {conj} {items[-1]}"


def _list(x: Any, what: str) -> list[Any]:
    if x is None:
        return []
    if not isinstance(x, list):
        raise NotCovered(f"{what} is not a list")
    return x


def say(v: str) -> str:
    """A value as written, except that a character that is not printable becomes an escape (\\x00, \\x1b, \\u202e)."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in v)


def _strs(x: Any, what: str) -> list[str]:
    vals = _list(x, what)
    if not vals or not all(isinstance(v, str) and v for v in vals):
        raise NotCovered(f"{what} needs non-empty string values")
    return [say(v) for v in vals]


def _maps(x: Any, what: str) -> list[dict[str, Any]]:
    out = _list(x, what)
    if not all(isinstance(e, dict) for e in out):
        raise NotCovered(f"{what} entries are not mappings")
    return out


# conditions ----------------------------------------------------------------------------------------------------------

def _string_cond(op: str, vals: list[str], noun: str) -> str:
    """'whose path starts with /etc/ or /root/', with the noun phrase supplied by the caller."""
    phrase = {
        "Equal": f"is {join(vals)}",
        "NotEqual": f"is anything other than {join(vals, 'and')}",
        "Prefix": f"starts with {join(vals)}",
        "NotPrefix": f"does not start with {join(vals)}",
        "Postfix": f"ends with {join(vals)}",
        "NotPostfix": f"does not end with {join(vals)}",
    }.get(op)
    if phrase is None:
        raise NotCovered(f"operator {op}")
    return f"{noun} {phrase}"


def _int_cond(op: str, vals: list[str], noun: str, names: dict[int, str] | None = None) -> str:
    try:
        nums = [go_int(v) for v in vals]
    except ValueError as e:
        raise NotCovered(str(e)) from e
    said = [f"{v} ({names[n]})" if names and n in names else v for v, n in zip(vals, nums)]
    if op == "Equal":
        return f"{noun} is {join(said)}"
    if op == "NotEqual":
        return f"{noun} is anything other than {join(said, 'and')}"
    if op == "Mask":
        return f"{noun} shares a bit with {join(said)}"
    raise NotCovered(f"operator {op} on an integer")


def _ports(vals: list[str]) -> str:
    singles, ranges = [], []
    for v in vals:
        try:
            lo, hi = port_range(v)
        except ValueError as e:
            raise NotCovered(str(e)) from e
        if ":" in v:
            ranges.append(f"ports {v} ({lo} to {hi})")
        else:
            singles.append(v)
    parts = ([f"port {join(singles)}"] if singles else []) + ranges
    return join(parts)


def _sock_cond(op: str, vals: list[str] | None) -> str:
    if op in ("DPortPriv", "NotDPortPriv"):
        return "on a port below 1024" if op == "DPortPriv" else "on a port of 1024 or above"
    if vals is None:
        raise NotCovered(f"{op} without values")
    if op == "DAddr":
        return "to " + join([f"an address in {v}" if "/" in v else v for v in vals])
    if op == "NotDAddr":
        return f"to an address outside {join(vals, 'and')}"
    if op == "DPort":
        return "on " + _ports(vals)
    if op == "NotDPort":
        singles = [v for v in vals if ":" not in v]
        if len(singles) != len(vals):
            return "on a port that is not in " + _ports(vals)
        return f"on a port other than {join(vals, 'and')}"
    raise NotCovered(f"operator {op} on a socket")


def _who(sel: dict[str, Any]) -> str:
    mbs = _maps(sel.get("matchBinaries"), "matchBinaries")
    pids = _maps(sel.get("matchPIDs"), "matchPIDs")
    parts = []
    for mb in mbs:
        if set(mb) - {"operator", "values", "followChildren"} or mb.get("followChildren"):
            raise NotCovered("matchBinaries field")
        op, vals = mb.get("operator"), _strs(mb.get("values"), "matchBinaries values")
        parts.append({
            "In": f"running {join(vals)}",
            "NotIn": f"running any binary other than {join(vals, 'and')}",
            "Prefix": f"whose binary path starts with {join(vals)}",
            "NotPrefix": f"whose binary path does not start with {join(vals)}",
            "Postfix": f"whose binary path ends with {join(vals)}",
            "NotPostfix": f"whose binary path does not end with {join(vals)}",
        }.get(op) or _raise(f"matchBinaries operator {op}"))
    for mp in pids:
        if set(mp) - {"operator", "values", "isNamespacePID", "followForks"} or mp.get("isNamespacePID") or mp.get("followForks"):
            raise NotCovered("matchPIDs field")
        vals = _list(mp.get("values"), "matchPIDs values")
        if not vals or not all(isinstance(v, int) and not isinstance(v, bool) for v in vals):
            raise NotCovered("matchPIDs values")
        said = [str(v) for v in vals]
        if mp.get("operator") == "In":
            parts.append(f"with PID {join(said)}")
        elif mp.get("operator") == "NotIn":
            parts.append(f"with a PID other than {join(said, 'and')}")
        else:
            raise NotCovered("matchPIDs operator")
    return ("a process " + " and ".join(parts)) if parts else "any process"


def _raise(why: str) -> str:
    raise NotCovered(why)


def _args_by_index(call: str, sel: dict[str, Any], types: dict[int, str]) -> dict[int, list[dict[str, Any]]]:
    out: dict[int, list[dict[str, Any]]] = {}
    for ma in _maps(sel.get("matchArgs"), "matchArgs"):
        if set(ma) - {"index", "operator", "values"}:
            raise NotCovered("matchArgs field")
        idx = ma.get("index")
        if not isinstance(idx, int) or isinstance(idx, bool) or idx not in types:
            raise NotCovered(f"matchArgs index {idx!r} on {call}")
        out.setdefault(idx, []).append(ma)
    return out


def _event(call: str, sel: dict[str, Any], types: dict[int, str]) -> str:
    """'<who> <does what>' for one selector."""
    who = _who(sel)
    by_index = _args_by_index(call, sel, types)

    def vals(ma: dict[str, Any]) -> list[str]:
        raw = _list(ma.get("values"), "matchArgs values")
        if not raw or not all(isinstance(v, str) for v in raw):
            raise NotCovered("matchArgs needs string values")
        return _strs([stored_value(str(ma.get("operator")), types[ma["index"]], v) for v in raw], "matchArgs values")

    if call == "security_file_permission":
        if set(by_index) - {0, 1}:
            raise NotCovered("security_file_permission argument")
        paths = [_string_cond(ma.get("operator"), vals(ma), "") .strip() for ma in by_index.get(0, [])]
        masks = by_index.get(1, [])
        verb, extra = ("reads or writes" if not masks else ""), []
        if len(masks) == 1 and masks[0].get("operator") == "Equal":  # the usual read or write filter
            try:
                got = frozenset(go_int(v) for v in vals(masks[0]))
            except ValueError as e:
                raise NotCovered(str(e)) from e
            verb = {frozenset({int(MAY_READ)}): "reads", frozenset({int(MAY_WRITE)}): "writes to",
                    frozenset({int(MAY_READ), int(MAY_WRITE)}): "reads or writes"}.get(got, "")
        if not verb:  # any other access-mask filter is said as it is written
            verb = "accesses"
            names = {int(MAY_READ): "read", int(MAY_WRITE): "write"}
            extra = [_int_cond(ma.get("operator"), vals(ma), "the access mask", names) for ma in masks]
        obj = f"a file whose path {' and '.join(paths)}" if paths else "any file"
        tail = f", where {' and '.join(extra)}" if extra else ""
        return f"{who} {verb} {obj}{tail}"
    if call == "security_bprm_check":
        if set(by_index) - {0}:
            raise NotCovered("security_bprm_check argument")
        paths = [_string_cond(ma.get("operator"), vals(ma), "").strip() for ma in by_index.get(0, [])]
        obj = f"a binary whose path {' and '.join(paths)}" if paths else "any binary"
        return f"{who} executes {obj}"
    if call == "tcp_connect":
        addrs, ports = [], []
        for ma in by_index.get(0, []):
            op = ma.get("operator")
            cond = _sock_cond(op, None if op in ("DPortPriv", "NotDPortPriv") else vals(ma))
            (addrs if op in ("DAddr", "NotDAddr") else ports).append(cond)
        conds = [c for c in (" and ".join(addrs), " and ".join(ports)) if c]
        return f"{who} opens a TCP connection" + ("" if not conds else " " + " ".join(conds))
    if HOOKS[call].family == "syscall_by_binary":
        conds = []
        for idx, entries in sorted(by_index.items()):
            noun = ARG_NAMES.get((call, idx), f"argument {idx}")
            for ma in entries:
                if types[idx] == "int":
                    conds.append(_int_cond(ma.get("operator"), vals(ma), noun))
                else:
                    conds.append(_string_cond(ma.get("operator"), vals(ma), noun))
        name = call.removeprefix("sys_")
        return f"{who} calls {name}" + ("" if not conds else ", where " + " and ".join(conds))
    raise NotCovered(f"hook {call}")


def _action(call: str, sel: dict[str, Any]) -> str:
    acts = _maps(sel.get("matchActions"), "matchActions")
    names = [a.get("action") for a in acts]
    if not names or set(names) == {"Post"}:
        return "Report, without blocking,"
    said: list[str] = []
    for a in sorted(acts, key=lambda a: ("Sigkill", "Override", "Post", "NoPost").index(a.get("action"))
                    if a.get("action") in ("Sigkill", "Override", "Post", "NoPost") else -1):
        act = a.get("action")
        if act == "Sigkill":
            said.append("kill the process (SIGKILL)")
        elif act == "Override":
            if not (HOOKS[call].override_capable and arg_error_ok(a)):
                raise NotCovered("Override that does not deny")
            e = a["argError"]
            said.append(f"block the call (it fails with error {e}" + (f", {ERRNO[e]})" if e in ERRNO else ")"))
        elif act == "Post":
            said.append("report it")
        elif act == "NoPost":
            said.append("send no event")
        else:
            raise NotCovered(f"action {act}")
    said = list(dict.fromkeys(said))
    text = join(said, "and")
    return text[0].upper() + text[1:]


def scope(doc: dict[str, Any]) -> str:
    """Who the policy applies to, ending with the host when there is no pod selector and no namespace."""
    spec = doc.get("spec")
    md = doc.get("metadata") or {}
    if not isinstance(spec, dict) or not isinstance(md, dict):
        raise NotCovered("spec or metadata")
    ns = md.get("namespace") if doc.get("kind") == "TracingPolicyNamespaced" else None
    in_ns = f" in namespace {ns}" if ns else ""
    ps = spec.get("podSelector")
    if ps is None:
        return f"in every pod{in_ns}" if ns else "on every node, including processes on the host"
    if not isinstance(ps, dict) or set(ps) - {"matchLabels", "matchExpressions"}:
        raise NotCovered("podSelector")
    labels = ps.get("matchLabels") or {}
    if not isinstance(labels, dict):
        raise NotCovered("matchLabels")
    pairs = [f"{say(str(k))}={say(str(v))}" for k, v in labels.items() if k != NAMESPACE_LABEL]
    conds = [f"labeled {join(pairs, 'and')}"] if pairs else []
    if NAMESPACE_LABEL in labels:
        conds.append(f"in namespace {say(str(labels[NAMESPACE_LABEL]))}")
    for e in _maps(ps.get("matchExpressions"), "matchExpressions"):
        k, op = e.get("key"), e.get("operator")
        if not isinstance(k, str) or set(e) - {"key", "operator", "values"}:
            raise NotCovered("matchExpressions entry")
        if k == NAMESPACE_LABEL and op in ("Exists", "DoesNotExist") and not e.get("values"):
            # Tetragon gives every pod this label: Exists adds nothing, DoesNotExist matches no pod at all
            if op == "DoesNotExist":
                return (f"in no pod (Tetragon gives every pod the label {NAMESPACE_LABEL}, so the podSelector "
                        f"matches nothing and this never applies)")
            continue
        k = say(k)
        if op in ("In", "NotIn"):
            vals = _strs(e.get("values"), "matchExpressions values")
            if op == "In":
                conds.append(f"in namespace {join(vals)}" if k == NAMESPACE_LABEL else f"where label {k} is {join(vals)}")
            else:
                conds.append(f"in any namespace except {join(vals, 'and')}" if k == NAMESPACE_LABEL
                             else f"where label {k} is absent or has none of the values {', '.join(vals)}")
        elif op == "Exists" and not e.get("values"):
            conds.append(f"that have a label {k}")
        elif op == "DoesNotExist" and not e.get("values"):
            conds.append(f"that have no label {k}")
        else:
            raise NotCovered(f"matchExpressions operator {op}")
    if not conds:
        return f"in every pod{in_ns} (host processes are not covered)"
    return "in pods " + ", ".join(conds) + in_ns


def sentences(doc: dict[str, Any]) -> list[str]:
    """One sentence per selector (an empty selector list is one report-everything rule), raising NotCovered."""
    where = scope(doc)
    out = []
    for kp in _maps((doc.get("spec") or {}).get("kprobes"), "kprobes") or _raise("no kprobes"):
        call = kp.get("call")
        if not isinstance(call, str) or call not in HOOKS:
            raise NotCovered(f"hook {call!r}")
        types = {}
        for a in _maps(kp.get("args"), "args"):
            if not isinstance(a.get("index"), int) or not isinstance(a.get("type"), str):
                raise NotCovered("args entry")
            types[a["index"]] = a["type"]
        sels = _maps(kp.get("selectors"), "selectors") or [{}]
        for i, sel in enumerate(sels):
            if set(sel) - SELECTOR_KEYS:
                raise NotCovered("selector field")
            line = f"{_action(call, sel)} when {_event(call, sel, types)}, {where}."
            out.append(line if i == 0 else f"Otherwise, {line[0].lower()}{line[1:]}")
    return out


def notes(doc: dict[str, Any]) -> list[str]:
    """Caveats a reader needs: what the hook does not see, byte prefixes, and whose binary an exec filter tests."""
    out: list[str] = []
    loose: list[str] = []
    for kp in (doc.get("spec") or {}).get("kprobes") or []:
        if kp.get("call") == "security_file_permission":
            out.append(FILE_NOTE)
        for sel in kp.get("selectors") or []:
            if kp.get("call") == "security_bprm_check" and sel.get("matchBinaries"):
                out.append(EXEC_PARENT_NOTE)
            for f in (sel.get("matchArgs") or []) + (sel.get("matchBinaries") or []):
                if f.get("operator") in ("Prefix", "NotPrefix"):
                    loose += [v for v in f.get("values") or [] if isinstance(v, str) and v and not v.endswith("/")]
    if loose:
        v = say(loose[0])
        out.append(f"Prefix compares bytes, not directories: {v} also matches {v}x. End it with / to mean a directory.")
    return list(dict.fromkeys(out))


def read_back(doc: dict[str, Any]) -> str:
    """The whole read-back as one paragraph, or NO_READBACK for a shape it does not cover."""
    try:
        return " ".join(sentences(doc) + notes(doc))
    except (NotCovered, KeyError, TypeError, AttributeError, ValueError, IndexError):
        return NO_READBACK
