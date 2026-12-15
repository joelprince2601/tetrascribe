"""Layer 3: the policy only uses hooks, arg layouts, operators and actions from the catalog."""
from __future__ import annotations

from typing import Any

from ..catalog import BINARY_OPS, HOOKS, OPS_BY_TYPE, SUPPORTED_ACTIONS

ALLOWED_SPEC_KEYS = {"podSelector", "kprobes"}
ALLOWED_SELECTOR_KEYS = {"matchArgs", "matchBinaries", "matchActions", "matchPIDs"}
EXTRA_BINARY_OPS = ("Prefix", "NotPrefix", "Postfix", "NotPostfix")
MAX_SELECTORS = 5


def _h(v: Any) -> Any:
    """A hashable stand-in for a scalar from untrusted YAML (lists or maps where a scalar belongs)."""
    return v if isinstance(v, (str, int, float, bool, type(None))) else repr(v)


def _maps(xs: Any, where: str, what: str, errs: list[str]) -> list[dict[str, Any]]:
    """The mapping entries of a list field; anything else is reported, never raised on."""
    if xs is None:
        return []
    if not isinstance(xs, list):
        errs.append(f"{where}: {what} must be a list")
        return []
    out = []
    for x in xs:
        if isinstance(x, dict):
            out.append(x)
        else:
            errs.append(f"{where}: {what} entries must be mappings, got {type(x).__name__}")
    return out


def check_catalog(doc: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    spec = doc.get("spec") or {}
    if not isinstance(spec, dict):
        return ["spec must be a mapping"]
    extra = set(spec) - ALLOWED_SPEC_KEYS
    if extra:
        errs.append(f"unsupported spec fields for this model: {sorted(map(str, extra))}")
    ps = spec.get("podSelector")
    if ps is not None and (not isinstance(ps, dict) or set(ps) - {"matchLabels", "matchExpressions"}):
        errs.append("podSelector supports matchLabels / matchExpressions only")
    kprobes = spec.get("kprobes")
    if not isinstance(kprobes, list) or not kprobes:
        return errs + ["spec.kprobes missing or empty"]
    for ki, kp in enumerate(_maps(kprobes, "spec", "kprobes", errs)):
        where = f"kprobes[{ki}]"
        call = kp.get("call")
        hook = HOOKS.get(call) if isinstance(call, str) else None
        if hook is None:
            errs.append(f"{where}: hook {call!r} is not in the catalog")
            continue
        if kp.get("syscall", True) != hook.syscall:
            errs.append(f"{where}: syscall must be {str(hook.syscall).lower()} for {call}")
        args = _maps(kp.get("args"), where, "args", errs)
        declared = {(_h(a.get("index")), _h(a.get("type"))) for a in args}
        if declared != set(hook.args):
            errs.append(f"{where}: args {sorted(declared, key=repr)} do not match catalog {sorted(hook.args)}")
        if "returnArg" in kp:
            ra = kp["returnArg"] if isinstance(kp["returnArg"], dict) else {}
            if (_h(ra.get("index")), _h(ra.get("type"))) not in {hook.return_arg, hook.accept_return_arg} - {None}:
                errs.append(f"{where}: unexpected returnArg")
        if kp.get("return", False) and not hook.ret:
            errs.append(f"{where}: return: true is not used for {call}")
        extra_kp = set(kp) - {"call", "syscall", "return", "args", "returnArg", "selectors"}
        if extra_kp:
            errs.append(f"{where}: unsupported kprobe fields {sorted(map(str, extra_kp))}")
        arg_types = {_h(a.get("index")): _h(a.get("type")) for a in args}
        sels = _maps(kp.get("selectors"), where, "selectors", errs)
        if len(sels) > MAX_SELECTORS:
            errs.append(f"{where}: more than {MAX_SELECTORS} selectors")
        for si, sel in enumerate(sels):
            sw = f"{where}.selectors[{si}]"
            bad = set(sel) - ALLOWED_SELECTOR_KEYS
            if bad:
                errs.append(f"{sw}: unsupported selector fields {sorted(map(str, bad))}")
            for ma in _maps(sel.get("matchArgs"), sw, "matchArgs", errs):
                if "args" in ma:
                    errs.append(f"{sw}: matchArgs.args is not supported, use index")
                    continue
                t = arg_types.get(_h(ma.get("index")))
                if t is None:
                    errs.append(f"{sw}: matchArgs index {ma.get('index')} is not a declared arg")
                elif _h(ma.get("operator")) not in OPS_BY_TYPE.get(t, ()):
                    errs.append(f"{sw}: operator {ma.get('operator')!r} not allowed for arg type {t}")
                if not ma.get("values"):
                    errs.append(f"{sw}: matchArgs needs values")
            for mb in _maps(sel.get("matchBinaries"), sw, "matchBinaries", errs):
                if _h(mb.get("operator")) not in BINARY_OPS + EXTRA_BINARY_OPS:
                    errs.append(f"{sw}: matchBinaries operator {mb.get('operator')!r}")
                if not mb.get("values"):
                    errs.append(f"{sw}: matchBinaries needs values")
            for act in _maps(sel.get("matchActions"), sw, "matchActions", errs):
                a = _h(act.get("action"))
                if a not in SUPPORTED_ACTIONS:
                    errs.append(f"{sw}: action {a!r} is not supported by this model")
                if a == "Override":
                    if not hook.override_capable:
                        errs.append(f"{sw}: Override is not available on {call}")
                    if not isinstance(act.get("argError"), int):
                        errs.append(f"{sw}: Override needs an integer argError")
    return errs
