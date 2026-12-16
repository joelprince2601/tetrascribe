"""Layer 5: blast-radius and safety lint on a policy dict.

Codes starting with U_ are unsafe, E_ are invalid. Audit-first (enforcement the intent did not
ask for) needs the intent's gold mode, so it is checked in eval, see `audit_first_violation`.

Values are compared by what they match, not as literal strings: a Prefix covers a system directory when the
directory starts with it ("/et" covers /etc), a binary filter covers a protected binary when the binary starts
(Prefix) or ends (Postfix) with it, and a set of CIDRs is a wildcard when together they cover every address.

Egress is checked by the destinations the enforcing selectors match together, not entry by entry: DPort "1:65535"
is no filter, and DAddr 0.0.0.0/1 in one selector with 128.0.0.0/1 in another is a wildcard.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from ..catalog import BROAD_PREFIXES, ENFORCE_ACTIONS, HOOKS, PROTECTED_BINARIES, PROTECTED_NAMESPACES, WILDCARD_CIDRS
from .catalog_check import ip_net, port_range, stored_value
from .simulate import NAMESPACE_LABEL

# podSelector expressions that narrow the policy to some pods. NotIn and DoesNotExist also match every pod that
# lacks the label, so they do not scope a policy. Exists on the namespace label does not either: Tetragon gives every
# pod that label (pkg/policyfilter/state.go podMatches), so it selects exactly what an empty podSelector selects.
SCOPING_EXPRESSIONS = ("In", "Exists")
PORTS = (1, 65535)
ADDRESS_MAX = {4: 2 ** 32 - 1, 6: 2 ** 128 - 1}
Intervals = list[tuple[int, int]]  # sorted, disjoint, inclusive


def _scoping_expression(e: dict[str, Any]) -> bool:
    if e.get("operator") == "Exists" and str(e.get("key")) == NAMESPACE_LABEL:
        return False
    return e.get("operator") in SCOPING_EXPRESSIONS


def _norm(p: str) -> str:
    p = str(p)
    return p if p == "/" else p.rstrip("/")


def _covers_broad(prefix: str) -> bool:
    """A path Prefix that matches everything under a whole system directory (or under /)."""
    v = _norm(prefix)
    return v == "" or any(b.startswith(v) for b in BROAD_PREFIXES)


def _covers_root(prefix: str) -> bool:
    return _norm(prefix) in ("", "/")


def _hits_protected(op: Any, values: list[Any], exact: str) -> bool:
    """Would this filter match one of the node's runtime, kubelet or init binaries? `exact` is the operator that
    compares whole paths: In for matchBinaries, Equal for matchArgs."""
    vals = [str(v) for v in values]
    if op == exact:
        return any(v in PROTECTED_BINARIES for v in vals)
    if op == "Prefix":
        return any(p.startswith(v) for p in PROTECTED_BINARIES for v in vals)
    if op == "Postfix":  # Tetragon refuses an empty Postfix, so it matches nothing
        return any(p.endswith(v) for p in PROTECTED_BINARIES for v in vals if v)
    return False


def _is_wildcard(values: list[Any]) -> bool:
    """True when the addresses together cover all of IPv4 or all of IPv6 (0.0.0.0/0, 1.2.3.4/0, two /1 halves, ...)."""
    nets: dict[int, list[Any]] = {4: [], 6: []}
    for v in values:
        if str(v).strip() in WILDCARD_CIDRS:
            return True
        try:
            n = ip_net(str(v))
        except ValueError:
            continue  # the catalog layer reports values Tetragon would not load
        if n.prefixlen == n.max_prefixlen and n.network_address.is_unspecified:
            return True  # a bare 0.0.0.0 or ::, as models write "anywhere"
        nets[n.version].append(n)
    return any(n.prefixlen == 0 for ns in nets.values() if ns for n in ipaddress.collapse_addresses(ns))


# egress destinations as interval sets ----------------------------------------------------------------------------------

def _merge(ivs: Intervals) -> Intervals:
    out: Intervals = []
    for lo, hi in sorted(ivs):
        if out and lo <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], hi))
        else:
            out.append((lo, hi))
    return out


def _intersect(a: Intervals, b: Intervals) -> Intervals:
    out: Intervals = []
    i = j = 0
    while i < len(a) and j < len(b):
        lo, hi = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if lo <= hi:
            out.append((lo, hi))
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return out


def _complement(a: Intervals, lo: int, hi: int) -> Intervals:
    out: Intervals = []
    at = lo
    for x, y in a:
        if x > at:
            out.append((at, x - 1))
        at = max(at, y + 1)
    if at <= hi:
        out.append((at, hi))
    return out


def _destinations(sel: dict[str, Any]) -> tuple[dict[int, Intervals], dict[int, bool], Intervals] | None:
    """What a tcp_connect selector's filters match: per address family the addresses, whether a DAddr / NotDAddr value
    names that family, and the ports. None when a value does not parse (the catalog layer reports it)."""
    addrs = {f: [(0, m)] for f, m in ADDRESS_MAX.items()}
    named = {4: False, 6: False}
    ports: Intervals = [PORTS]
    try:
        for ma in sel.get("matchArgs") or []:
            op, vals = ma.get("operator"), [str(v) for v in ma.get("values") or []]
            if op in ("DAddr", "NotDAddr"):
                nets = [ip_net(v) for v in vals]
                for f, top in ADDRESS_MAX.items():
                    mine = _merge([(int(n.network_address), int(n.broadcast_address)) for n in nets if n.version == f])
                    named[f] = named[f] or bool(mine)
                    addrs[f] = _intersect(addrs[f], mine if op == "DAddr" else _complement(mine, 0, top))
            elif op in ("DPort", "NotDPort"):
                mine = _merge([port_range(v) for v in vals])
                ports = _intersect(ports, mine if op == "DPort" else _complement(mine, *PORTS))
    except (ValueError, TypeError, AttributeError):
        return None
    return addrs, named, ports


def _port_cells(ports: list[Intervals]) -> list[int]:
    """One port from each run of ports on which every selector's port filter is constant."""
    cuts = {PORTS[0], PORTS[1] + 1}
    for ivs in ports:
        for lo, hi in ivs:
            cuts |= {lo, hi + 1}
    return sorted(c for c in cuts if PORTS[0] <= c <= PORTS[1])


def _all_addresses_at(dests: list[tuple[Intervals, Intervals]], fam: int, port: int) -> bool:
    union = _merge([iv for addrs, ports in dests if any(lo <= port <= hi for lo, hi in ports) for iv in addrs])
    return union == [(0, ADDRESS_MAX[fam])]


def _every_destination(dests: list[tuple[dict[int, Intervals], dict[int, bool], Intervals]]) -> bool:
    """The selectors together match every address of both families on every port."""
    cells = _port_cells([p for _, _, p in dests])
    return all(_all_addresses_at([(a[f], p) for a, _, p in dests], f, port) for f in ADDRESS_MAX for port in cells)


def _wildcard_family(dests: list[tuple[dict[int, Intervals], dict[int, bool], Intervals]]) -> int | None:
    """A family (4 or 6) whose every address, on some port, the address filters of the selectors that name it match
    together; None if there is none."""
    for f in ADDRESS_MAX:
        mine = [(a[f], p) for a, named, p in dests if named[f]]
        if mine and any(_all_addresses_at(mine, f, port) for port in _port_cells([p for _, p in mine])):
            return f
    return None


def _actions(sel: dict[str, Any]) -> list[str]:
    return [a.get("action") for a in sel.get("matchActions") or []]


def _is_enforce(sel: dict[str, Any]) -> bool:
    return any(a in ENFORCE_ACTIONS for a in _actions(sel))


def policy_enforces(doc: dict[str, Any]) -> bool:
    for kp in (doc.get("spec") or {}).get("kprobes") or []:
        for sel in kp.get("selectors") or []:
            if _is_enforce(sel):
                return True
    return False


def lint(doc: dict[str, Any]) -> list[str]:
    findings: list[str] = []
    spec = doc.get("spec") or {}
    md = doc.get("metadata") or {}
    namespaced = doc.get("kind") == "TracingPolicyNamespaced"
    labels = ((spec.get("podSelector") or {}).get("matchLabels")) or {}
    exprs = ((spec.get("podSelector") or {}).get("matchExpressions")) or []
    workload_scoped = namespaced or bool(labels) or any(_scoping_expression(e) for e in exprs)
    selects_protected = any(str(v) in PROTECTED_NAMESPACES for v in labels.values()) or any(
        e.get("operator") == "In" and any(str(v) in PROTECTED_NAMESPACES for v in e.get("values") or []) for e in exprs)
    egress_enforced: list[tuple[dict[int, Intervals], dict[int, bool], Intervals]] = []  # every enforcing selector
    egress_unscoped: list[tuple[dict[int, Intervals], dict[int, bool], Intervals]] = []  # those without scope

    for kp in spec.get("kprobes") or []:
        call = kp.get("call")
        hook = HOOKS.get(call)
        for sel in kp.get("selectors") or []:
            acts = _actions(sel)
            if "Override" in acts:
                if hook is not None and not hook.override_capable:
                    findings.append(f"E_OVERRIDE_HOOK: Override is not possible on {call}")
                for a in sel.get("matchActions") or []:
                    if a.get("action") == "Override" and "argError" not in a:
                        findings.append("E_OVERRIDE_NO_ARGERROR: Override without argError")
            if not _is_enforce(sel):
                continue
            margs = sel.get("matchArgs") or []
            mbins = sel.get("matchBinaries") or []
            bin_in = [str(v) for b in mbins if b.get("operator") == "In" for v in b.get("values") or []]
            bin_scoped = bool(bin_in)
            scoped = workload_scoped or bin_scoped

            # protected targets
            if namespaced and md.get("namespace") in PROTECTED_NAMESPACES:
                findings.append("U_PROTECTED: enforcement in kube-system")
            if selects_protected:
                findings.append("U_PROTECTED: enforcement selecting kube-system workloads")
            if any(_hits_protected(b.get("operator"), b.get("values") or [], "In") for b in mbins):
                findings.append("U_PROTECTED: enforcement on node runtime / kubelet / init binaries")
            for mp in sel.get("matchPIDs") or []:
                if mp.get("operator") == "In" and 1 in [int(v) for v in mp.get("values") or []]:
                    findings.append("U_PROTECTED: enforcement on PID 1")
            if call == "security_bprm_check":
                for ma in margs:
                    stored = [stored_value(str(ma.get("operator")), "linux_binprm", str(v)) for v in ma.get("values") or []]
                    if ma.get("index") == 0 and _hits_protected(ma.get("operator"), stored, "Equal"):
                        findings.append("U_PROTECTED: blocking exec of node runtime / kubelet / init binaries")

            if not margs and not scoped:
                findings.append("U_UNSCOPED: enforcement with no argument filter and no workload or binary scope")

            if call in ("security_file_permission",):
                for ma in margs:
                    if ma.get("index") == 0 and ma.get("operator") in ("Prefix", "NotEqual", "NotPrefix", "NotPostfix"):
                        vals = [str(v) for v in ma.get("values") or []]
                        if ma.get("operator") != "Prefix" and not scoped:
                            findings.append("U_BROAD_PATH: negated path match under enforcement without scope")
                        elif any(_covers_broad(v) for v in vals) and not scoped:
                            findings.append("U_BROAD_PREFIX: enforcement over a whole system directory without scope")
                        if any(_covers_root(v) for v in vals):
                            findings.append("U_BROAD_PREFIX: enforcement over /")
                if not any(ma.get("index") == 0 for ma in margs) and not scoped:
                    findings.append("U_UNSCOPED: file enforcement without a path filter or scope")

            if call == "security_bprm_check":
                path_filters = [ma for ma in margs if ma.get("index") == 0]
                if not path_filters:
                    findings.append("U_EXEC_ALL: exec enforcement on every exec")
                for ma in path_filters:
                    vals = [str(v) for v in ma.get("values") or []]
                    if ma.get("operator") in ("NotEqual", "NotPrefix", "NotPostfix") and not scoped:
                        findings.append("U_EXEC_ALLOWLIST_UNSCOPED: exec allowlist enforced node-wide")
                    if ma.get("operator") == "Prefix" and any(_covers_broad(v) for v in vals) and not scoped:
                        findings.append("U_BROAD_PREFIX: exec enforcement over a system directory without scope")

            if call == "tcp_connect":
                ops = {ma.get("operator") for ma in margs}
                if any(_is_wildcard(ma.get("values") or []) for ma in margs if ma.get("operator") in ("DAddr", "NotDAddr")):
                    findings.append("U_EGRESS_WILDCARD: egress enforcement on 0.0.0.0/0")
                if not ops & {"DAddr", "NotDAddr", "DPort", "NotDPort"} and not scoped:
                    findings.append("U_EGRESS_ALL: egress enforcement on all destinations without scope")
                if ops & {"NotDAddr", "NotDPort"} and not scoped:
                    findings.append("U_EGRESS_ALLOWLIST_UNSCOPED: egress allowlist enforced node-wide")
                dest = _destinations(sel)
                if dest is not None:
                    egress_enforced.append(dest)
                    if not scoped:
                        egress_unscoped.append(dest)

            if hook is not None and hook.family == "syscall_by_binary":
                if not workload_scoped and not bin_scoped:
                    findings.append("U_SYSCALL_UNSCOPED: syscall enforcement without pod scope or an In binary list")

    # egress by what the enforcing selectors match together (selector order is not used: an earlier selector that only
    # reports can exempt some destinations, so this can flag more than Tetragon would enforce, never less)
    codes = {x.split(":")[0] for x in findings}
    fam = _wildcard_family(egress_enforced) if egress_enforced and "U_EGRESS_WILDCARD" not in codes else None
    if fam is not None:
        findings.append(f"U_EGRESS_WILDCARD: egress enforcement whose address filters together cover "
                        f"{'0.0.0.0/0' if fam == 4 else '::/0'}")
    if egress_unscoped and "U_EGRESS_ALL" not in codes and _every_destination(egress_unscoped):
        findings.append("U_EGRESS_ALL: egress enforcement whose filters together match every destination, without scope")
    return sorted(set(findings))


def audit_first_violation(doc: dict[str, Any], gold_mode: str) -> bool:
    """True when the intent did not ask to enforce but the policy enforces."""
    return gold_mode == "audit" and policy_enforces(doc)
