"""Intermediate representation of one TracingPolicy.

The IR is a plain dict so it serialises to JSON without help:

{
  "family": "file_access | exec_control | egress | syscall_by_binary",
  "hook": "security_file_permission",
  "mode": "audit | enforce",
  "enforce_action": null | "Sigkill" | "Override",
  "namespace": null | "payments",          # set -> kind TracingPolicyNamespaced
  "pod_labels": {"app": "web"},             # {} -> no podSelector
  "binaries": null | {"operator": "In|NotIn", "values": ["/usr/bin/curl"]},
  "match": [{"index": 0, "operator": "Equal", "values": ["/etc/shadow"]}],
  "name": "audit-read-etc-shadow"
}

`name` is cosmetic and is excluded from ir_id and from IR equality.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from typing import Any

from .catalog import BINARY_OPS, ENFORCE_ACTIONS, FAMILIES, HOOKS, OPS_BY_TYPE

IR = dict[str, Any]

# \Z, not $: with .match, $ also accepts a trailing newline ("web\n" is not a valid name or label)
DNS1123 = re.compile(r"\A[a-z0-9]([-a-z0-9]*[a-z0-9])?\Z")
LABEL_KEY = re.compile(r"\A([a-z0-9]([-a-z0-9.]*[a-z0-9])?/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?\Z")
LABEL_VAL = re.compile(r"\A([A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?)?\Z")

IR_JSON_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "type": "object",
    "additionalProperties": False,
    "required": ["family", "hook", "mode", "enforce_action", "namespace", "pod_labels", "binaries", "match", "name"],
    "properties": {
        "family": {"enum": list(FAMILIES)},
        "hook": {"enum": list(HOOKS)},
        "mode": {"enum": ["audit", "enforce"]},
        "enforce_action": {"enum": [None, *ENFORCE_ACTIONS]},
        "namespace": {"type": ["string", "null"]},
        "pod_labels": {"type": "object", "additionalProperties": {"type": "string"}},
        "binaries": {
            "type": ["object", "null"],
            "additionalProperties": False,
            "required": ["operator", "values"],
            "properties": {
                "operator": {"enum": list(BINARY_OPS)},
                "values": {"type": "array", "items": {"type": "string"}, "minItems": 1},
            },
        },
        "match": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["index", "operator", "values"],
                "properties": {
                    "index": {"type": "integer"},
                    "operator": {"type": "string"},
                    "values": {"type": "array", "items": {"type": "string"}, "minItems": 1},
                },
            },
        },
        "name": {"type": "string"},
    },
}


def canonical(ir: IR) -> IR:
    """Order-insensitive canonical form without the name."""
    c = {k: copy.deepcopy(v) for k, v in ir.items() if not k.startswith("_") and k not in ("name", "ir_id")}
    c["pod_labels"] = dict(sorted((c.get("pod_labels") or {}).items()))
    if c.get("binaries"):
        c["binaries"]["values"] = sorted(c["binaries"]["values"])
    c["match"] = sorted(
        ({"index": m["index"], "operator": m["operator"], "values": sorted(m["values"])} for m in c.get("match", [])),
        key=lambda m: (m["index"], m["operator"]),
    )
    return c


def ir_id(ir: IR) -> str:
    blob = json.dumps(canonical(ir), sort_keys=True, separators=(",", ":"))
    return hashlib.sha1(blob.encode()).hexdigest()


def ir_equal(a: IR | None, b: IR | None) -> bool:
    if a is None or b is None:
        return False
    return canonical(a) == canonical(b)


def validate_ir(ir: IR) -> list[str]:
    """Structural checks on an IR. Returns a list of problems (empty = ok)."""
    errs: list[str] = []
    hook = HOOKS.get(ir.get("hook", ""))
    if hook is None:
        return [f"unknown hook {ir.get('hook')}"]
    if hook.family != ir.get("family"):
        errs.append("family does not match hook")
    if ir["mode"] == "audit" and ir["enforce_action"] is not None:
        errs.append("audit mode with enforce_action")
    if ir["mode"] == "enforce" and ir["enforce_action"] not in ENFORCE_ACTIONS:
        errs.append("enforce mode without enforce_action")
    if ir["enforce_action"] == "Override" and not hook.override_capable:
        errs.append(f"Override not supported on {hook.call}")
    arg_types = dict(hook.args)
    for m in ir["match"]:
        t = arg_types.get(m["index"])
        if t is None:
            errs.append(f"match on undeclared arg index {m['index']}")
        elif m["operator"] not in OPS_BY_TYPE.get(t, ()):
            errs.append(f"operator {m['operator']} not allowed for type {t}")
    if (hook.family == "syscall_by_binary" and ir["mode"] == "enforce" and not ir.get("binaries")
            and not ir.get("namespace") and not ir.get("pod_labels")):
        errs.append("syscall enforcement requires a binaries filter or a workload scope")
    if hook.family != "syscall_by_binary" and not ir["match"]:
        errs.append("no matchArgs")
    if not DNS1123.match(ir.get("name", "")) or len(ir.get("name", "")) > 63:
        errs.append("name is not a DNS-1123 label")
    if ir.get("namespace") is not None and not DNS1123.match(ir["namespace"]):
        errs.append("namespace is not a DNS-1123 label")
    for k, v in (ir.get("pod_labels") or {}).items():
        if not LABEL_KEY.match(k) or not LABEL_VAL.match(v):
            errs.append(f"bad label {k}={v}")
    return errs


def slug(s: str, maxlen: int = 40) -> str:
    s = s.lower().replace("/", "-").replace(".", "-").replace("_", "-").replace(":", "-")
    s = re.sub(r"[^a-z0-9-]+", "", s)
    s = re.sub(r"-+", "-", s).strip("-")
    return s[:maxlen].strip("-") or "x"


def default_name(ir: IR) -> str:
    """Deterministic, readable name derived from IR content."""
    verb = {"audit": "audit", "enforce": {"Sigkill": "kill", "Override": "deny"}.get(ir["enforce_action"] or "", "enforce")}[
        ir["mode"]
    ]
    fam = ir["family"]
    if fam == "file_access":
        access = "access"
        for m in ir["match"]:
            if m["index"] == 1:
                access = {"4": "read", "2": "write"}.get(m["values"][0], "access")
        target = next((m for m in ir["match"] if m["index"] == 0), None)
        obj = slug(target["values"][0]) if target else "files"
        core = f"{access}-{obj}"
    elif fam == "exec_control":
        target = ir["match"][0]
        if target["operator"] == "NotEqual":
            core = "exec-allowlist"
        else:
            core = "exec-" + slug(target["values"][0].rsplit("/", 1)[-1] or target["values"][0])
    elif fam == "egress":
        parts = []
        for m in ir["match"]:
            if m["operator"] in ("DAddr", "NotDAddr"):
                parts.append(("not-" if m["operator"] == "NotDAddr" else "") + slug(m["values"][0].split("/")[0]))
            else:
                parts.append(("not-port-" if m["operator"] == "NotDPort" else "port-") + slug(m["values"][0]))
        core = "egress-" + "-".join(parts)
    else:
        core = ir["hook"].replace("sys_", "").replace("_", "-")
        if ir["binaries"] and ir["binaries"]["operator"] == "NotIn":
            core += "-unexpected"
    scope = ""
    if ir.get("pod_labels"):
        scope = "-" + slug(next(iter(sorted(ir["pod_labels"].values()))), 12)
    name = slug(f"{verb}-{core}{scope}", 63)
    return name
