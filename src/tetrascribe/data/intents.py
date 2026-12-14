"""Template English intents from an IR (seed text that Adaption later rephrases).

Verb convention the model learns (stated in the model card):
- no enforcement verb -> audit (Post)
- kill / terminate / SIGKILL -> Sigkill
- block / deny / prevent / reject / fail with EPERM -> Override (argError -1) on hooks that
  support it; tcp_connect cannot be overridden, so any enforcement verb there means Sigkill
- a bare binary name means its standard path (curl -> /usr/bin/curl, see pools.BINARIES)
"""
from __future__ import annotations

import random

from ..catalog import MAY_READ, MAY_WRITE
from ..ir import IR
from . import pools as P

_REV = {v: k for k, v in {**P.BINARIES, **P.HELDOUT_BINARIES}.items()}

AUDIT_IMP = ["Alert on", "Audit", "Log", "Report", "Monitor", "Flag", "Record", "Watch for", "Track"]
KILL_IMP = ["Kill", "Terminate", "SIGKILL"]
DENY_IMP = ["Block", "Deny", "Prevent", "Reject"]


def join(items: list[str], conj: str = "or") -> str:
    items = list(items)
    if len(items) == 1:
        return items[0]
    if len(items) == 2:
        return f"{items[0]} {conj} {items[1]}"
    return ", ".join(items[:-1]) + f" {conj} {items[-1]}"


def say_bin(rng: random.Random, path: str) -> str:
    name = _REV.get(path)
    if name and rng.random() < 0.45:
        return name
    return path


def say_bins(rng: random.Random, paths: list[str], conj: str = "or") -> str:
    same_style = rng.random() < 0.45
    out = []
    for p in paths:
        name = _REV.get(p)
        out.append(name if (same_style and name) else p)
    return join(out, conj)


def say_labels(rng: random.Random, labels: dict[str, str]) -> str:
    pairs = [f"{k}={v}" for k, v in labels.items()]
    style = rng.randrange(4)
    if style == 0:
        return f" in pods labeled {join(pairs, 'and')}"
    if style == 1:
        return f" for workloads with label{'s' if len(pairs) > 1 else ''} {join(pairs, 'and')}"
    if style == 2:
        return f" in {join(pairs, 'and')} pods"
    return f" on pods matching {', '.join(pairs)}"


def say_scope(rng: random.Random, ir: IR) -> str:
    s = ""
    if ir["pod_labels"]:
        s += say_labels(rng, ir["pod_labels"])
    if ir["namespace"]:
        s += rng.choice([f" in the {ir['namespace']} namespace", f" in namespace {ir['namespace']}", f" (namespace {ir['namespace']})"])
    if not s and rng.random() < 0.25:
        s = rng.choice([" across the cluster", " on every node", " cluster-wide", ""])
    return s


def subject(rng: random.Random, ir: IR) -> str:
    b = ir["binaries"]
    if not b:
        return rng.choice(["any process", "anything", "any workload process", "a process"])
    if b["operator"] == "In":
        return say_bins(rng, b["values"])
    return f"any process other than {say_bins(rng, b['values'], 'and')}"


def _access(ir: IR) -> str:
    for m in ir["match"]:
        if m["index"] == 1:
            return "read" if m["values"][0] == MAY_READ else "write"
    return "any"


ACCESS = {
    "read": {"v3": ["reads", "opens for reading"], "ger": ["reading"], "noun": ["reads of", "read access to"]},
    "write": {"v3": ["writes to", "modifies"], "ger": ["writing to", "modifying"], "noun": ["writes to", "modifications of"]},
    "any": {"v3": ["reads or writes", "accesses"], "ger": ["reading or writing", "accessing"], "noun": ["any access to", "reads or writes of"]},
}


def file_target(rng: random.Random, ir: IR) -> str:
    m = next(m for m in ir["match"] if m["index"] == 0)
    vals, op = m["values"], m["operator"]
    if op == "Equal":
        return rng.choice(["", "the file ", "exactly "]) + join(vals)
    if op == "Prefix":
        return rng.choice(["anything under ", "files under ", "any path starting with ", "files in "]) + join(vals)
    if op == "Postfix":
        return rng.choice(["any file whose path ends with ", "files ending in ", "paths with the suffix "]) + join(vals)
    raise ValueError(op)


def intent_file(rng: random.Random, ir: IR) -> str:
    acc = ACCESS[_access(ir)]
    tgt = file_target(rng, ir)
    sc = say_scope(rng, ir)
    subj = subject(rng, ir)
    if ir["mode"] == "audit":
        t = rng.randrange(5)
        if t == 0:
            by = f" by {subj}" if ir["binaries"] else ""
            return f"{rng.choice(AUDIT_IMP)} {rng.choice(acc['noun'])} {tgt}{by}{sc}."
        if t == 1:
            return f"Notify me when {subj} {rng.choice(acc['v3'])} {tgt}{sc}."
        if t == 2:
            return f"I need an audit-only policy that reports {subj} {rng.choice(acc['ger'])} {tgt}{sc}."
        if t == 3:
            return f"Generate an event whenever {subj} {rng.choice(acc['v3'])} {tgt}{sc}, just observe, no blocking."
        return f"We want visibility on {rng.choice(acc['ger'])} {tgt}{sc} by {subj}."
    if ir["enforce_action"] == "Sigkill":
        t = rng.randrange(3)
        if t == 0:
            return f"{rng.choice(KILL_IMP)} {subj} that {rng.choice(acc['v3'])} {tgt}{sc}."
        if t == 1:
            return f"If {subj} {rng.choice(acc['v3'])} {tgt}{sc}, kill the process."
        return f"Terminate the process when {subj} tries {rng.choice(acc['ger'])} {tgt}{sc}."
    t = rng.randrange(3)
    if t == 0:
        return f"{rng.choice(DENY_IMP)} {subj} from {rng.choice(acc['ger'])} {tgt}{sc}."
    if t == 1:
        return f"Block {rng.choice(acc['noun'])} {tgt} by {subj}{sc}; the call should fail with EPERM."
    return f"Make {rng.choice(acc['ger'])} {tgt}{sc} fail with permission denied for {subj}."


def intent_exec(rng: random.Random, ir: IR) -> str:
    m = ir["match"][0]
    sc = say_scope(rng, ir)
    parent = ""
    if ir["binaries"]:
        parent = rng.choice([" when it is launched by ", " if the parent process is ", " when spawned from "]) + say_bins(rng, ir["binaries"]["values"])
    if m["operator"] == "Equal":
        what = say_bins(rng, m["values"])
        if ir["mode"] == "audit":
            return rng.choice([
                f"{rng.choice(AUDIT_IMP)} every execution of {what}{parent}{sc}.",
                f"Let me know whenever someone runs {what}{parent}{sc}.",
                f"Audit-only: report exec of {what}{parent}{sc}.",
            ])
        if ir["enforce_action"] == "Sigkill":
            return rng.choice([
                f"Kill any attempt to run {what}{parent}{sc}.",
                f"Terminate processes that try to execute {what}{parent}{sc}.",
            ])
        return rng.choice([
            f"{rng.choice(DENY_IMP)} execution of {what}{parent}{sc}.",
            f"Nobody should be able to exec {what}{parent}{sc}, block it.",
        ])
    if m["operator"] == "Prefix":
        what = join(m["values"])
        if ir["mode"] == "audit":
            return rng.choice([
                f"{rng.choice(AUDIT_IMP)} any binary executed from {what}{sc}.",
                f"Report programs launched out of {what}{sc}.",
            ])
        if ir["enforce_action"] == "Sigkill":
            return f"Kill anything that executes a binary from {what}{sc}."
        return f"{rng.choice(DENY_IMP)} executing binaries located under {what}{sc}."
    # NotEqual allowlist
    allowed = say_bins(rng, m["values"], "and")
    if ir["mode"] == "audit":
        return rng.choice([
            f"{rng.choice(AUDIT_IMP)} any binary other than {allowed} that gets executed{sc}.",
            f"Only {allowed} should run{sc}; alert (do not block) on anything else.",
        ])
    if ir["enforce_action"] == "Sigkill":
        return f"Only allow {allowed} to run{sc} and kill anything else that gets executed."
    return rng.choice([
        f"Only allow {allowed} to run{sc}, deny every other exec.",
        f"Exec allowlist{sc}: {allowed}. Block everything else.",
    ])


def say_addrs(rng: random.Random, vals: list[str]) -> str:
    if vals == [P.METADATA_IP] and rng.random() < 0.3:
        return "the cloud metadata endpoint (169.254.169.254)"
    return join(vals)


def intent_egress(rng: random.Random, ir: IR) -> str:
    ops = {m["operator"]: m["values"] for m in ir["match"]}
    sc = say_scope(rng, ir)
    by = f" made by {say_bins(rng, ir['binaries']['values'])}" if ir["binaries"] else ""
    if "DAddr" in ops and "DPort" in ops:
        what = f"TCP connections to {say_addrs(rng, ops['DAddr'])} on port {join(ops['DPort'])}"
    elif "DAddr" in ops:
        what = f"{rng.choice(['outbound TCP connections', 'connections', 'egress'])} to {say_addrs(rng, ops['DAddr'])}"
    elif "DPort" in ops:
        what = f"{rng.choice(['outbound connections', 'TCP connects', 'egress'])} to port {join(ops['DPort'])}"
    elif "NotDAddr" in ops:
        what = f"any outbound TCP connection to a destination outside {join(ops['NotDAddr'], 'and')}"
    else:
        what = f"outbound TCP connections on any port other than {join(ops['NotDPort'], 'and')}"
    if ir["mode"] == "audit":
        return rng.choice([
            f"{rng.choice(AUDIT_IMP)} {what}{by}{sc}.",
            f"Can you write a policy that just logs {what}{by}{sc}?",
            f"Observe only: {what}{by}{sc}.",
        ])
    return rng.choice([
        f"{rng.choice(DENY_IMP + KILL_IMP[:2])} {what}{by}{sc}.",
        f"Stop {what}{by}{sc} by killing the process.",
        f"Enforce: no {what}{by}{sc}.",
    ])


SYSCALL_NOUN = {
    "sys_mount": ["mount calls", "mount syscalls", "filesystem mounts"],
    "sys_ptrace": ["ptrace calls", "ptrace attach attempts", "use of ptrace"],
    "sys_setuid": ["setuid calls", "attempts to change UID with setuid"],
    "sys_pivot_root": ["pivot_root calls", "pivot_root syscalls"],
}


def intent_syscall(rng: random.Random, ir: IR) -> str:
    noun = rng.choice(SYSCALL_NOUN[ir["hook"]])
    b = ir["binaries"]
    who = f"made by {say_bins(rng, b['values'])}" if b["operator"] == "In" else f"from any binary other than {say_bins(rng, b['values'], 'and')}"
    sc = say_scope(rng, ir)
    if ir["mode"] == "audit":
        return rng.choice([
            f"{rng.choice(AUDIT_IMP)} {noun} {who}{sc}.",
            f"I want an alert for {noun} {who}{sc}.",
        ])
    if ir["enforce_action"] == "Sigkill":
        return rng.choice([
            f"Kill any process making {noun} {who}{sc}.",
            f"Terminate processes on {noun} {who}{sc}.",
        ])
    sc_name = ir["hook"].replace("sys_", "")
    return rng.choice([
        f"{rng.choice(DENY_IMP)} {noun} {who}{sc}.",
        f"Make {sc_name} fail with EPERM when called {who.replace('made ', '')}{sc}.",
    ])


VERBALIZERS = {
    "file_access": intent_file,
    "exec_control": intent_exec,
    "egress": intent_egress,
    "syscall_by_binary": intent_syscall,
}


def intent_for(ir: IR, seed: int) -> str:
    rng = random.Random(seed)
    text = VERBALIZERS[ir["family"]](rng, ir)
    return text[0].upper() + text[1:]
