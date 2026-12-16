"""Layer 3: the policy only uses hooks, arg layouts, operators and actions from the catalog.

Values are checked against their operator the way Tetragon parses them when it loads a policy
(pkg/selectors/kernel.go at the pinned v1.8.0), and the selector limits it enforces at load time are enforced here.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Any

from ..catalog import BINARY_OPS, HOOKS, OPS_BY_TYPE, SUPPORTED_ACTIONS

ALLOWED_SPEC_KEYS = {"podSelector", "kprobes"}
ALLOWED_SELECTOR_KEYS = {"matchArgs", "matchBinaries", "matchActions", "matchPIDs"}
EXTRA_BINARY_OPS = ("Prefix", "NotPrefix", "Postfix", "NotPostfix")
MAX_SELECTORS = 5

# Tetragon v1.8.0 load-time limits (pkg/selectors/kernel.go, kernels with large BPF programs, 5.3 and later)
MAX_MATCH_ARGS = 5  # ParseMatchArgs: "supports up to 5 filters"
MAX_MATCH_ACTIONS = 3  # ParseMatchActions: "only 3 actions are support for selector"
MAX_INT_VALUES = 4  # writeMatchValues (Equal, NotEqual, Mask on integers): MAX_MATCH_VALUES in bpf/process/types/basic.h
MAX_POSTFIX_BYTES = 127  # writePostfix: StringPostfixMaxLength (128) - 1
MAX_PREFIX_BYTES = 256  # writePrefix: StringPrefixMaxLength
# Override sets the hook's return value. Only a negative errno (-4095..-1, the kernel's MAX_ERRNO range) denies the
# call: 0 or a positive value on a security_ hook means "allowed" to the caller.
ARG_ERROR_MIN, ARG_ERROR_MAX = -4095, -1
# Fields the simulator and read-back do not model: accepting them would mean replaying a different policy.
UNMODELLED = {"matchBinaries": ("followChildren",), "matchPIDs": ("isNamespacePID", "followForks")}

STRING_TYPES = ("file", "linux_binprm", "path", "string")
GO_INT = re.compile(r"[+-]?(0[xX](_?[0-9a-fA-F])+|0[oO](_?[0-7])+|0[bB](_?[01])+|0(_?[0-7])*|[1-9](_?[0-9])*)")
DECIMAL = re.compile(r"[0-9]+")
PREFIX_BITS = re.compile(r"0|[1-9][0-9]*")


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


# value parsers, shared with the simulator and the lint ---------------------------------------------------------------

def go_int(v: str) -> int:
    """strconv.ParseInt(v, 0, 64) as Go reads it: sign, 0x / 0o / 0b / leading-0 octal, underscores between digits."""
    if not isinstance(v, str) or not GO_INT.fullmatch(v):
        raise ValueError(f"not an integer: {v!r}")
    s = v.replace("_", "")
    sign = -1 if s.startswith("-") else 1
    s = s.lstrip("+-")
    if len(s) > 1 and s[0] == "0" and s[1] not in "xXoObB":
        return sign * int(s, 8)
    return sign * int(s, 0)


def port_range(v: str) -> tuple[int, int]:
    """A DPort value: one port or 'min:max' (Tetragon swaps a reversed range). Ports are decimal, 1 to 65535."""
    parts = v.split(":") if isinstance(v, str) else []
    if len(parts) not in (1, 2) or not all(DECIMAL.fullmatch(p) for p in parts):
        raise ValueError(f"not a port or a min:max port range: {v!r}")
    nums = [int(p) for p in parts]
    if not all(1 <= n <= 65535 for n in nums):
        raise ValueError(f"port out of range 1-65535: {v!r}")
    return min(nums), max(nums)


def ip_net(v: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """A DAddr value as Tetragon's parseAddr reads it (netip.ParseAddr or netip.ParsePrefix): an address, or a CIDR
    whose host bits may be set. Netmask forms, spaces and out-of-range prefix lengths are rejected."""
    if not isinstance(v, str) or not v or v != v.strip():
        raise ValueError(f"not an IP address or CIDR: {v!r}")
    addr, slash, bits = v.partition("/")
    if slash and not PREFIX_BITS.fullmatch(bits):
        raise ValueError(f"bad prefix length in {v!r}")
    if "%" in addr:
        raise ValueError(f"zoned address not accepted: {v!r}")
    return ipaddress.ip_network(v, strict=False)


def stored_value(op: str, arg_type: str, v: str) -> str:
    """The string Tetragon stores for a matchArgs value. writePostfix strips trailing NUL characters for every argument
    type except char_buf (none in this catalog), and writeMatchStrings does so for Equal / NotEqual on `string`
    arguments (ArgPostfixSelectorValue, ArgStringSelectorValue). Prefix values are stored as written."""
    if op in ("Postfix", "NotPostfix") or (op in ("Equal", "NotEqual") and arg_type == "string"):
        return v.rstrip("\0")
    return v


def value_problem(op: str, arg_type: str, v: Any) -> str | None:
    """Why Tetragon would not load this matchArgs value for this operator and argument type (None if it would)."""
    if not isinstance(v, str):
        return f"value {v!r} must be a string"
    if v == "":
        return "empty value (an empty Prefix matches every path, an empty Postfix does not load)"
    if stored_value(op, arg_type, v) == "":
        return (f"{op} value is only NUL characters: Tetragon strips trailing NULs, which leaves an empty value"
                + (" and refuses it" if "Postfix" in op else ""))
    try:
        if op in ("DAddr", "NotDAddr"):
            ip_net(v)
        elif op in ("DPort", "NotDPort"):
            port_range(v)
        elif arg_type == "int" and op in ("Equal", "NotEqual", "Mask"):
            n = go_int(v)
            if not -(2 ** 31) <= n < 2 ** 31:
                return f"value {v!r} does not fit in a 32-bit int"
    except ValueError as e:
        return str(e)
    size = len(stored_value(op, arg_type, v).encode("utf-8"))
    if op in ("Postfix", "NotPostfix") and size > MAX_POSTFIX_BYTES:
        return f"{op} value is {size} bytes, Tetragon accepts at most {MAX_POSTFIX_BYTES}"
    if op in ("Prefix", "NotPrefix") and size > MAX_PREFIX_BYTES:
        return f"{op} value is {size} bytes, Tetragon accepts at most {MAX_PREFIX_BYTES}"
    return None


def arg_error_ok(act: dict[str, Any]) -> bool:
    e = act.get("argError")
    return isinstance(e, int) and not isinstance(e, bool) and ARG_ERROR_MIN <= e <= ARG_ERROR_MAX


def _unmodelled(entry: dict[str, Any], what: str, sw: str, errs: list[str]) -> None:
    for f in UNMODELLED[what]:
        if entry.get(f):
            errs.append(f"{sw}: {what}.{f} is not modelled by this verifier, so the policy cannot be checked")


def _bin_values(mb: dict[str, Any], sw: str, errs: list[str]) -> None:
    op = _h(mb.get("operator"))
    for v in mb.get("values") or []:
        if not isinstance(v, str) or v == "":
            errs.append(f"{sw}: matchBinaries values must be non-empty strings, got {v!r}")
            continue
        size = len(v.encode("utf-8"))
        if op in ("Postfix", "NotPostfix") and size > MAX_POSTFIX_BYTES:
            errs.append(f"{sw}: matchBinaries {op} value is {size} bytes, Tetragon accepts at most {MAX_POSTFIX_BYTES}")
        if op in ("Prefix", "NotPrefix") and size > MAX_PREFIX_BYTES:
            errs.append(f"{sw}: matchBinaries {op} value is {size} bytes, Tetragon accepts at most {MAX_PREFIX_BYTES}")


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
        if kp.get("return") is True and "returnArg" not in kp:
            errs.append(f"{where}: return: true needs a returnArg (the CRD's CEL rule rejects it otherwise)")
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
            margs = _maps(sel.get("matchArgs"), sw, "matchArgs", errs)
            if len(margs) > MAX_MATCH_ARGS:
                errs.append(f"{sw}: {len(margs)} matchArgs, Tetragon accepts at most {MAX_MATCH_ARGS} per selector")
            for ma in margs:
                if "args" in ma:
                    errs.append(f"{sw}: matchArgs.args is not supported, use index")
                    continue
                t = arg_types.get(_h(ma.get("index")))
                op = _h(ma.get("operator"))
                vals = ma.get("values")
                if t is None:
                    errs.append(f"{sw}: matchArgs index {ma.get('index')} is not a declared arg")
                elif op not in OPS_BY_TYPE.get(t, ()):
                    errs.append(f"{sw}: operator {ma.get('operator')!r} not allowed for arg type {t}")
                elif isinstance(vals, list):
                    problems = [p for p in (value_problem(op, t, v) for v in vals) if p]
                    errs += [f"{sw}: matchArgs {op}: {p}" for p in dict.fromkeys(problems)]
                    if t == "int" and len(vals) > MAX_INT_VALUES:
                        errs.append(f"{sw}: matchArgs {op} has {len(vals)} values, Tetragon accepts at most {MAX_INT_VALUES}")
                if not vals:
                    errs.append(f"{sw}: matchArgs needs values")
                elif not isinstance(vals, list):
                    errs.append(f"{sw}: matchArgs values must be a list")
            for mb in _maps(sel.get("matchBinaries"), sw, "matchBinaries", errs):
                if _h(mb.get("operator")) not in BINARY_OPS + EXTRA_BINARY_OPS:
                    errs.append(f"{sw}: matchBinaries operator {mb.get('operator')!r}")
                if not mb.get("values"):
                    errs.append(f"{sw}: matchBinaries needs values")
                elif isinstance(mb.get("values"), list):
                    _bin_values(mb, sw, errs)
                _unmodelled(mb, "matchBinaries", sw, errs)
            for mp in _maps(sel.get("matchPIDs"), sw, "matchPIDs", errs):
                _unmodelled(mp, "matchPIDs", sw, errs)
            acts = _maps(sel.get("matchActions"), sw, "matchActions", errs)
            if len(acts) > MAX_MATCH_ACTIONS:
                errs.append(f"{sw}: {len(acts)} matchActions, Tetragon accepts at most {MAX_MATCH_ACTIONS} per selector")
            for act in acts:
                a = _h(act.get("action"))
                if a not in SUPPORTED_ACTIONS:
                    errs.append(f"{sw}: action {a!r} is not supported by this model")
                if a == "Override":
                    if not hook.override_capable:
                        errs.append(f"{sw}: Override is not available on {call}")
                    if not isinstance(act.get("argError"), int) or isinstance(act.get("argError"), bool):
                        errs.append(f"{sw}: Override needs an integer argError")
                    elif not arg_error_ok(act):
                        errs.append(f"{sw}: Override argError {act['argError']} is not an error code: only "
                                    f"{ARG_ERROR_MIN} to {ARG_ERROR_MAX} deny the call, 0 or a positive value lets it through")
    return errs
