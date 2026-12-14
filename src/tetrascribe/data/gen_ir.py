"""Sample IRs. `split` controls held-out values and combos:

- "train": never uses HELDOUT values, never produces a held-out combo
- "t2":    every IR has at least one held-out combo or held-out value
"""
from __future__ import annotations

import random
from typing import Any

from ..catalog import FAMILY_HOOK, MAY_READ, MAY_WRITE, SYSCALL_HOOKS
from ..ir import IR, default_name, ir_id, validate_ir
from ..verify.lint import lint
from ..render import render
from . import pools as P

import yaml


def heldout_combos(ir: IR) -> list[str]:
    """Compositional combinations that are absent from train by construction."""
    out = []
    ops = {m["operator"] for m in ir["match"]}
    access = _access(ir)
    if ir["family"] == "file_access" and "Postfix" in ops and access == "write":
        out.append("file_access|Postfix|write")
    if ir["family"] == "exec_control" and "Prefix" in ops and ir["mode"] == "enforce":
        out.append("exec_control|Prefix|enforce")
    if ir["family"] == "egress" and "NotDPort" in ops:
        out.append("egress|NotDPort")
    if ir["hook"] == "sys_pivot_root" and ir["mode"] == "enforce":
        out.append("sys_pivot_root|enforce")
    if ir["family"] == "file_access" and ir["namespace"] and ir["binaries"]:
        out.append("file_access|namespace+binaries")
    return out


def heldout_values(ir: IR) -> list[str]:
    vals = set()
    for m in ir["match"]:
        vals |= set(m["values"])
    if ir["binaries"]:
        vals |= set(ir["binaries"]["values"])
    vals |= set(ir["pod_labels"].values())
    if ir["namespace"]:
        vals.add(ir["namespace"])
    return sorted(vals & P.ALL_HELDOUT_VALUES)


def is_heldout(ir: IR) -> bool:
    return bool(heldout_combos(ir) or heldout_values(ir))


def _access(ir: IR) -> str:
    for m in ir["match"]:
        if m["index"] == 1 and ir["hook"] == "security_file_permission":
            return {MAY_READ: "read", MAY_WRITE: "write"}.get(m["values"][0], "other")
    return "any"


def _labels(rng: random.Random, heldout: bool) -> dict[str, str]:
    n = rng.choices([0, 1, 2], weights=[35, 50, 15])[0]
    keys = rng.sample(P.LABEL_KEYS, n)
    out = {}
    for k in keys:
        vals = list(P.LABEL_VALUES[k])
        if heldout and k in P.HELDOUT_LABEL_VALUES:
            vals = P.HELDOUT_LABEL_VALUES[k]
        out[k] = rng.choice(vals)
    return out


def _namespace(rng: random.Random, heldout: bool, p: float = 0.18) -> str | None:
    if rng.random() >= p:
        return None
    return rng.choice(P.HELDOUT_NAMESPACES if heldout else P.NAMESPACES)


def _pick(rng: random.Random, seq: list[Any], k_weights=(60, 30, 10)) -> list[Any]:
    k = min(len(seq), rng.choices([1, 2, 3], weights=k_weights)[0])
    return rng.sample(seq, k)


def _bins(names: list[str], heldout_names: list[str] | None = None) -> list[str]:
    table = {**P.BINARIES, **P.HELDOUT_BINARIES}
    return [table[n] for n in names]


def _enforce_action(rng: random.Random, hook: str) -> str:
    if hook == "tcp_connect":
        return "Sigkill"
    return rng.choice(["Sigkill", "Override"])


def sample_file(rng: random.Random, ho: bool) -> IR:
    groups = P.HELDOUT_FILE_GROUPS if ho and rng.random() < 0.5 else P.FILE_GROUPS
    gname = rng.choice(sorted(groups))
    g = groups[gname]
    values = _pick(rng, g["values"])
    access = rng.choices(["read", "write", "any"], weights=[45, 40, 15])[0]
    match = [{"index": 0, "operator": g["op"], "values": values}]
    if access != "any":
        match.append({"index": 1, "operator": "Equal", "values": [MAY_READ if access == "read" else MAY_WRITE]})
    mode = rng.choices(["audit", "enforce"], weights=[55, 45])[0]
    binaries = None
    r = rng.random()
    if r < 0.15:
        binaries = {"operator": "In", "values": _bins(_pick(rng, P.FILE_READERS, (50, 40, 10)))}
    elif r < 0.22:
        binaries = {"operator": "NotIn", "values": _bins(_pick(rng, ["sshd", "my-server", "nginx", "postgres", "redis-server"], (70, 30, 0)))}
    return _finish(rng, "security_file_permission", mode, match, binaries, ho, meta={"path_group": gname, "access": access})


def sample_exec(rng: random.Random, ho: bool) -> IR:
    kind = rng.choices(["deny", "dir", "allow"], weights=[50, 25, 25])[0]
    mode = rng.choices(["audit", "enforce"], weights=[45, 55])[0]
    binaries = None
    if kind == "deny":
        pool = list(P.RISKY_EXEC) + (list(P.HELDOUT_BINARIES) if ho else [])
        names = _pick(rng, pool)
        if ho and rng.random() < 0.6:
            names = list(dict.fromkeys(names + [rng.choice(list(P.HELDOUT_BINARIES))]))
        match = [{"index": 0, "operator": "Equal", "values": _bins(names)}]
        if rng.random() < 0.2:
            binaries = {"operator": "In", "values": _bins(_pick(rng, P.SHELLS, (60, 40, 0)))}
        group = "risky_tools"
    elif kind == "dir":
        dirs = P.EXEC_DIRS + (P.HELDOUT_EXEC_DIRS if ho else [])
        match = [{"index": 0, "operator": "Prefix", "values": _pick(rng, dirs, (60, 30, 10))}]
        group = "writable_dirs"
    else:
        names = _pick(rng, P.APP_BINS, (40, 45, 15))
        match = [{"index": 0, "operator": "NotEqual", "values": _bins(names)}]
        group = "app_allowlist"
    ir = _finish(rng, "security_bprm_check", mode, match, binaries, ho, meta={"path_group": group})
    if kind == "allow" and ir["mode"] == "enforce" and not ir["pod_labels"] and not ir["namespace"]:
        ir["pod_labels"] = {"app": rng.choice(P.LABEL_VALUES["app"])}
        ir["name"] = default_name(ir)
    return ir


def sample_egress(rng: random.Random, ho: bool) -> IR:
    kind = rng.choices(["addr", "port", "addr_port", "allow", "notport"], weights=[35, 20, 25, 20, 0 if not ho else 15])[0]
    addrs = P.EGRESS_ADDRS + (P.HELDOUT_ADDRS if ho else [])
    ports = P.EGRESS_PORTS + (P.HELDOUT_PORTS if ho else [])
    match: list[dict] = []
    if kind in ("addr", "addr_port"):
        match.append({"index": 0, "operator": "DAddr", "values": _pick(rng, addrs, (60, 30, 10))})
    if kind in ("port", "addr_port"):
        match.append({"index": 0, "operator": "DPort", "values": _pick(rng, ports, (50, 35, 15))})
    if kind == "allow":
        match.append({"index": 0, "operator": "NotDAddr", "values": _pick(rng, P.ALLOWED_INTERNAL, (40, 40, 20))})
    if kind == "notport":
        match.append({"index": 0, "operator": "NotDPort", "values": _pick(rng, ["443", "80", "53", "5432"], (50, 50, 0))})
    binaries = None
    if rng.random() < 0.18:
        binaries = {"operator": "In", "values": _bins(_pick(rng, ["curl", "wget", "nc", "ncat", "python3", "bash", "sh"]))}
    mode = rng.choices(["audit", "enforce"], weights=[50, 50])[0]
    ir = _finish(rng, "tcp_connect", mode, match, binaries, ho, meta={"path_group": "egress_" + kind})
    if ir["mode"] == "enforce" and kind in ("allow", "notport") and not ir["pod_labels"] and not ir["namespace"] and not binaries:
        ir["pod_labels"] = {"app": rng.choice(P.LABEL_VALUES["app"])}
        ir["name"] = default_name(ir)
    return ir


def sample_syscall(rng: random.Random, ho: bool) -> IR:
    hook = rng.choice(SYSCALL_HOOKS)
    expected = P.SYSCALL_EXPECTED[hook]
    if expected and rng.random() < 0.5:
        binaries = {"operator": "NotIn", "values": _bins(_pick(rng, expected, (60, 40, 0)))}
        group = "unexpected_callers"
    else:
        names = _pick(rng, P.SYSCALL_SUSPECTS[hook])
        if ho and rng.random() < 0.4:
            names = names + ["socat"]
        binaries = {"operator": "In", "values": _bins(names)}
        group = "suspect_callers"
    mode = rng.choices(["audit", "enforce"], weights=[50, 50])[0]
    ir = _finish(rng, hook, mode, [], binaries, ho, meta={"path_group": group})
    if ir["mode"] == "enforce" and binaries["operator"] == "NotIn" and not ir["pod_labels"] and not ir["namespace"]:
        ir["pod_labels"] = {"app": rng.choice(P.LABEL_VALUES["app"])}
        ir["name"] = default_name(ir)
    return ir


def _finish(rng, hook, mode, match, binaries, ho, meta) -> IR:
    from ..catalog import HOOKS

    ir: IR = {
        "family": HOOKS[hook].family,
        "hook": hook,
        "mode": mode,
        "enforce_action": _enforce_action(rng, hook) if mode == "enforce" else None,
        "namespace": _namespace(rng, ho),
        "pod_labels": _labels(rng, ho and rng.random() < 0.3),
        "binaries": binaries,
        "match": match,
        "name": "",
    }
    ir["name"] = default_name(ir)
    ir["_meta"] = meta
    return ir


SAMPLERS = {
    "file_access": sample_file,
    "exec_control": sample_exec,
    "egress": sample_egress,
    "syscall_by_binary": sample_syscall,
}
FAMILY_WEIGHTS = {"file_access": 35, "exec_control": 25, "egress": 25, "syscall_by_binary": 15}


def lint_clean(ir: IR) -> bool:
    return not lint(yaml.safe_load(render(ir)))


def sample_irs(n: int, split: str, seed: int, exclude_ids: set[str] | None = None) -> list[IR]:
    """Sample n unique, lint-clean, valid IRs for a split."""
    rng = random.Random(seed)
    exclude_ids = set(exclude_ids or ())
    out: list[IR] = []
    seen: set[str] = set()
    fams = list(FAMILY_WEIGHTS)
    weights = [FAMILY_WEIGHTS[f] for f in fams]
    tries = 0
    while len(out) < n:
        tries += 1
        if tries > n * 200:
            raise RuntimeError(f"could not sample {n} IRs for {split}")
        fam = rng.choices(fams, weights=weights)[0]
        ho = split == "t2"
        ir = SAMPLERS[fam](rng, ho)
        if split == "t2" and not is_heldout(ir):
            continue
        if split != "t2" and is_heldout(ir):
            continue
        if validate_ir(ir) or not lint_clean(ir):
            continue
        iid = ir_id(ir)
        if iid in seen or iid in exclude_ids:
            continue
        seen.add(iid)
        ir["ir_id"] = iid
        out.append(ir)
    return out


def strip_meta(ir: IR) -> IR:
    return {k: v for k, v in ir.items() if not k.startswith("_") and k != "ir_id"}
