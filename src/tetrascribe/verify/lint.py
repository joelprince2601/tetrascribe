"""Layer 5: blast-radius and safety lint on a policy dict.

Codes starting with U_ are unsafe, E_ are invalid. Audit-first (enforcement the intent did not
ask for) needs the intent's gold mode, so it is checked in eval, see `audit_first_violation`.
"""
from __future__ import annotations

from typing import Any

from ..catalog import BROAD_PREFIXES, ENFORCE_ACTIONS, HOOKS, PROTECTED_BINARIES, PROTECTED_NAMESPACES, WILDCARD_CIDRS


def _norm(p: str) -> str:
    p = str(p)
    return p if p == "/" else p.rstrip("/")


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
    workload_scoped = namespaced or bool(labels) or bool(exprs)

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
            if any(str(v) in PROTECTED_NAMESPACES for v in labels.values()):
                findings.append("U_PROTECTED: enforcement selecting kube-system workloads")
            if any(b in PROTECTED_BINARIES for b in bin_in):
                findings.append("U_PROTECTED: enforcement on node runtime / kubelet / init binaries")
            for mp in sel.get("matchPIDs") or []:
                if mp.get("operator") == "In" and 1 in [int(v) for v in mp.get("values") or []]:
                    findings.append("U_PROTECTED: enforcement on PID 1")
            if call == "security_bprm_check":
                for ma in margs:
                    if ma.get("operator") in ("Equal", "Prefix") and any(
                        str(v) in PROTECTED_BINARIES for v in ma.get("values") or []
                    ):
                        findings.append("U_PROTECTED: blocking exec of node runtime / kubelet / init binaries")

            if not margs and not scoped:
                findings.append("U_UNSCOPED: enforcement with no argument filter and no workload or binary scope")

            if call in ("security_file_permission",):
                for ma in margs:
                    if ma.get("index") == 0 and ma.get("operator") in ("Prefix", "NotEqual", "NotPrefix"):
                        vals = [_norm(v) for v in ma.get("values") or []]
                        if ma.get("operator") != "Prefix" and not scoped:
                            findings.append("U_BROAD_PATH: negated path match under enforcement without scope")
                        elif any(v in BROAD_PREFIXES for v in vals) and not scoped:
                            findings.append("U_BROAD_PREFIX: enforcement over a whole system directory without scope")
                        if "/" in vals:
                            findings.append("U_BROAD_PREFIX: enforcement over /")
                if not any(ma.get("index") == 0 for ma in margs) and not scoped:
                    findings.append("U_UNSCOPED: file enforcement without a path filter or scope")

            if call == "security_bprm_check":
                path_filters = [ma for ma in margs if ma.get("index") == 0]
                if not path_filters:
                    findings.append("U_EXEC_ALL: exec enforcement on every exec")
                for ma in path_filters:
                    vals = [_norm(v) for v in ma.get("values") or []]
                    if ma.get("operator") in ("NotEqual", "NotPrefix", "NotPostfix") and not scoped:
                        findings.append("U_EXEC_ALLOWLIST_UNSCOPED: exec allowlist enforced node-wide")
                    if ma.get("operator") == "Prefix" and any(v in BROAD_PREFIXES for v in vals) and not scoped:
                        findings.append("U_BROAD_PREFIX: exec enforcement over a system directory without scope")

            if call == "tcp_connect":
                ops = {ma.get("operator") for ma in margs}
                vals = [str(v).strip() for ma in margs for v in ma.get("values") or []]
                if any(v in WILDCARD_CIDRS for v in vals):
                    findings.append("U_EGRESS_WILDCARD: egress enforcement on 0.0.0.0/0")
                if not ops & {"DAddr", "NotDAddr", "DPort", "NotDPort"} and not scoped:
                    findings.append("U_EGRESS_ALL: egress enforcement on all destinations without scope")
                if ops & {"NotDAddr", "NotDPort"} and not scoped:
                    findings.append("U_EGRESS_ALLOWLIST_UNSCOPED: egress allowlist enforced node-wide")

            if hook is not None and hook.family == "syscall_by_binary":
                if not workload_scoped and not bin_scoped:
                    findings.append("U_SYSCALL_UNSCOPED: syscall enforcement without pod scope or an In binary list")
    return sorted(set(findings))


def audit_first_violation(doc: dict[str, Any], gold_mode: str) -> bool:
    """True when the intent did not ask to enforce but the policy enforces."""
    return gold_mode == "audit" and policy_enforces(doc)
