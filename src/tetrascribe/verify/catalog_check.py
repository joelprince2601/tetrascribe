"""Layer 3: the policy only uses hooks, arg layouts, operators and actions from the catalog."""
from __future__ import annotations

from typing import Any

from ..catalog import BINARY_OPS, HOOKS, OPS_BY_TYPE, SUPPORTED_ACTIONS

ALLOWED_SPEC_KEYS = {"podSelector", "kprobes"}
ALLOWED_SELECTOR_KEYS = {"matchArgs", "matchBinaries", "matchActions", "matchPIDs"}
EXTRA_BINARY_OPS = ("Prefix", "NotPrefix", "Postfix", "NotPostfix")
MAX_SELECTORS = 5


def check_catalog(doc: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    spec = doc.get("spec") or {}
    extra = set(spec) - ALLOWED_SPEC_KEYS
    if extra:
        errs.append(f"unsupported spec fields for this model: {sorted(extra)}")
    ps = spec.get("podSelector")
    if ps is not None and set(ps) - {"matchLabels", "matchExpressions"}:
        errs.append("podSelector supports matchLabels / matchExpressions only")
    kprobes = spec.get("kprobes")
    if not isinstance(kprobes, list) or not kprobes:
        return errs + ["spec.kprobes missing or empty"]
    for ki, kp in enumerate(kprobes):
        where = f"kprobes[{ki}]"
        call = kp.get("call")
        hook = HOOKS.get(call)
        if hook is None:
            errs.append(f"{where}: hook {call!r} is not in the catalog")
            continue
        if kp.get("syscall", True) != hook.syscall:
            errs.append(f"{where}: syscall must be {str(hook.syscall).lower()} for {call}")
        declared = {(a.get("index"), a.get("type")) for a in kp.get("args") or []}
        if declared != set(hook.args):
            errs.append(f"{where}: args {sorted(declared)} do not match catalog {sorted(hook.args)}")
        if "returnArg" in kp:
            ra = kp["returnArg"] or {}
            if (ra.get("index"), ra.get("type")) not in {hook.return_arg, hook.accept_return_arg} - {None}:
                errs.append(f"{where}: unexpected returnArg")
        if kp.get("return", False) and not hook.ret:
            errs.append(f"{where}: return: true is not used for {call}")
        extra_kp = set(kp) - {"call", "syscall", "return", "args", "returnArg", "selectors"}
        if extra_kp:
            errs.append(f"{where}: unsupported kprobe fields {sorted(extra_kp)}")
        arg_types = {a.get("index"): a.get("type") for a in kp.get("args") or []}
        sels = kp.get("selectors") or []
        if len(sels) > MAX_SELECTORS:
            errs.append(f"{where}: more than {MAX_SELECTORS} selectors")
        for si, sel in enumerate(sels):
            sw = f"{where}.selectors[{si}]"
            bad = set(sel) - ALLOWED_SELECTOR_KEYS
            if bad:
                errs.append(f"{sw}: unsupported selector fields {sorted(bad)}")
            for ma in sel.get("matchArgs") or []:
                if "args" in ma:
                    errs.append(f"{sw}: matchArgs.args is not supported, use index")
                    continue
                t = arg_types.get(ma.get("index"))
                if t is None:
                    errs.append(f"{sw}: matchArgs index {ma.get('index')} is not a declared arg")
                elif ma.get("operator") not in OPS_BY_TYPE.get(t, ()):
                    errs.append(f"{sw}: operator {ma.get('operator')!r} not allowed for arg type {t}")
                if not ma.get("values"):
                    errs.append(f"{sw}: matchArgs needs values")
            for mb in sel.get("matchBinaries") or []:
                if mb.get("operator") not in BINARY_OPS + EXTRA_BINARY_OPS:
                    errs.append(f"{sw}: matchBinaries operator {mb.get('operator')!r}")
                if not mb.get("values"):
                    errs.append(f"{sw}: matchBinaries needs values")
            for act in sel.get("matchActions") or []:
                a = act.get("action")
                if a not in SUPPORTED_ACTIONS:
                    errs.append(f"{sw}: action {a!r} is not supported by this model")
                if a == "Override":
                    if not hook.override_capable:
                        errs.append(f"{sw}: Override is not available on {call}")
                    if not isinstance(act.get("argError"), int):
                        errs.append(f"{sw}: Override needs an integer argError")
    return errs
