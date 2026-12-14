"""IR -> TracingPolicy YAML. Deterministic, mirrors upstream example formatting."""
from __future__ import annotations

import json

from .catalog import HOOKS
from .ir import IR


def q(s: str) -> str:
    """Double-quoted YAML scalar (JSON string syntax is valid YAML)."""
    return json.dumps(str(s), ensure_ascii=False)


def render(ir: IR) -> str:
    hook = HOOKS[ir["hook"]]
    namespaced = ir.get("namespace") is not None
    out: list[str] = [
        "apiVersion: cilium.io/v1alpha1",
        f"kind: {'TracingPolicyNamespaced' if namespaced else 'TracingPolicy'}",
        "metadata:",
        f"  name: {q(ir['name'])}",
    ]
    if namespaced:
        out.append(f"  namespace: {q(ir['namespace'])}")
    out.append("spec:")
    if ir.get("pod_labels"):
        out += ["  podSelector:", "    matchLabels:"]
        for k, v in ir["pod_labels"].items():
            out.append(f"      {k}: {q(v)}")
    out += ["  kprobes:", f"  - call: {q(hook.call)}", f"    syscall: {str(hook.syscall).lower()}"]
    if hook.ret:
        out.append("    return: true")
    out.append("    args:")
    for idx, typ in hook.args:
        out += [f"    - index: {idx}", f"      type: {q(typ)}"]
    if hook.return_arg:
        out += ["    returnArg:", f"      index: {hook.return_arg[0]}", f"      type: {q(hook.return_arg[1])}"]

    sel: list[str] = []
    if ir["match"]:
        sel.append("matchArgs:")
        for m in ir["match"]:
            sel += [f"- index: {m['index']}", f"  operator: {q(m['operator'])}", "  values:"]
            sel += [f"  - {q(v)}" for v in m["values"]]
    if ir.get("binaries"):
        b = ir["binaries"]
        sel += ["matchBinaries:", f"- operator: {q(b['operator'])}", "  values:"]
        sel += [f"  - {q(v)}" for v in b["values"]]
    if ir["mode"] == "enforce":
        sel += ["matchActions:", f"- action: {ir['enforce_action']}"]
        if ir["enforce_action"] == "Override":
            sel.append("  argError: -1")
    if sel:
        out.append("    selectors:")
        first = True
        for line in sel:
            if first:
                out.append(f"    - {line}")
                first = False
            else:
                out.append(f"      {line}")
    return "\n".join(out) + "\n"
