"""MCP server (stdio): lets an AI agent check the Tetragon policies it writes, before a person reviews them.

  pip install -e . "mcp>=1.28,<3"
  python -m tetrascribe.mcp_server

Tools: list_hooks, verify_policy, read_back, replay_policy, and generate_policy when TETRASCRIBE_LLAMA_URL is set.

Policies arrive as text in the tool call. No tool takes a path or a URL, starts a process, or talks to a cluster. After
the bundled CRD schemas are loaded, the only I/O besides stdio is generate_policy's request to the URL the operator
configured. Setup for clients is in docs/mcp.md.
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from collections.abc import Callable
from typing import Annotated, Any, Literal

import yaml

try:
    import anyio.to_thread
    from mcp.types import ToolAnnotations
    from pydantic import BaseModel, ConfigDict, Field

    try:  # SDK 2.x
        from mcp.server.mcpserver import MCPServer
        from mcp.server.mcpserver.exceptions import ToolError
    except ImportError:  # SDK 1.x, same decorator API under its older name
        from mcp.server.fastmcp import FastMCP as MCPServer
        from mcp.server.fastmcp.exceptions import ToolError
except ImportError as e:
    raise ImportError('the MCP server needs the official MCP Python SDK: pip install "mcp>=1.28,<3"') from e

from .catalog import HOOKS, MAY_READ, MAY_WRITE, OPS_BY_TYPE
from .data.traces import traces_for
from .readback import NO_READBACK, read_back as field_sentence
from .ir import IR, default_name
from .render import render
from .verify import VerifyResult, verify_text
from .verify.lint import policy_enforces
from .verify.simulate import Unsupported, simulate
from .verify.syntax import REFUSAL_PREFIX, THINK, is_refusal

URL_ENV = "TETRASCRIBE_LLAMA_URL"
TIMEOUT_ENV = "TETRASCRIBE_LLAMA_TIMEOUT"

MAX_POLICY_BYTES = 32 * 1024
MAX_YAML_DEPTH = 40
MAX_YAML_NODES = 4000
MAX_EVENTS = 100
MAX_FIELD = 4096
MAX_REQUEST_CHARS = 8000
MAX_FINDINGS = 40
MAX_MESSAGE = 400
MAX_REPLY_BYTES = 256 * 1024
MAX_NEW_TOKENS = 700  # the limit used in the evaluation

Verdict = Literal["none", "alert", "block"]
Mode = Literal["observe", "enforce"]
Layer = Literal["pass", "fail", "not_run"]
HookName = Literal[tuple(HOOKS)]
SyscallName = Literal["sys_mount", "sys_ptrace", "sys_setuid", "sys_pivot_root"]
Short = Annotated[str, Field(max_length=MAX_FIELD)]

INSTRUCTIONS = """Checks Tetragon TracingPolicy YAML (Kubernetes runtime security, pinned to the Tetragon v1.8.0 CRD).
Use it whenever you write or edit a TracingPolicy:
1. list_hooks gives the supported kernel hooks with their exact argument layouts and a working example of each. Start from an example.
2. verify_policy checks syntax, CRD schema, hook usage and blast radius. Pass expected_mode, so a policy that kills when the person only asked to watch is caught. Fix every finding and verify again.
3. read_back says in English what the YAML does. Compare it with what the person asked for, and show it to them.
4. replay_policy simulates events. Pass your own events with the verdict you expect, including near misses that must NOT match.
A pass means well formed and not obviously dangerous. It does not mean the policy matches the request, and the simulator models the policy language, not a kernel. Nothing here touches a cluster: a person must review a policy before it is applied."""


# results -------------------------------------------------------------------------------------------------------------

class Finding(BaseModel):
    layer: Literal["input", "syntax", "schema", "catalog", "lint", "intent"] = Field(description="Which check raised it")
    code: str = Field(description=(
        "Stable code. E_SYNTAX, E_SCHEMA and E_CATALOG name the check that failed; other E_ codes are specific errors; "
        "U_ codes are unsafe blast radius"))
    message: str


class Layers(BaseModel):
    model_config = ConfigDict(populate_by_name=True, serialize_by_alias=True)

    syntax: Layer = Field(description="One YAML document, right apiVersion and kind, valid name, no duplicate keys")
    crd: Layer = Field(alias="schema", description="Tetragon v1.8.0 CRD schema, unknown fields rejected")
    catalog: Layer = Field(description="Only supported hooks, with their exact argument layouts, operators and actions")
    lint: Layer = Field(description="Blast radius: protected targets, unscoped or overly broad enforcement")


class VerifyReport(BaseModel):
    verdict: Literal["pass", "fail", "refusal"] = Field(
        description="pass: no check failed. fail: fix the findings. refusal: the text is a '# CANNOT_GENERATE:' line, not a policy")
    layers: Layers
    findings: list[Finding] = Field(description="Every problem found; empty on a pass")
    findings_omitted: int = Field(default=0, description="Findings left out to keep the result small")
    enforces: bool | None = Field(default=None, description="True if a rule can kill a process or fail a call; null if unknown")
    refusal_reason: str | None = None


class Rule(BaseModel):
    hook: str
    when: str = Field(description="What has to happen for the rule to be considered")
    conditions: list[str] = Field(description="All of these must hold; empty means every such event")
    effect: Literal["none", "alert", "block", "unknown"]
    effect_detail: str


class ReadBack(BaseModel):
    available: bool = Field(description="False if the policy is not valid; call verify_policy for the findings")
    sentence: str = Field(default="", description="What the policy does, in English, derived only from the YAML")
    scope: str = Field(default="", description="Which workloads it applies to")
    rules: list[Rule] = Field(default_factory=list, description="One entry per selector, in evaluation order")
    notes: list[str] = Field(default_factory=list, description="Consequences that are easy to miss")
    reason: str | None = None


class Event(BaseModel):
    """One thing a process did."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["file_read", "file_write", "exec", "connect", "syscall"]
    process: Short = Field(description="Full path of the acting binary. For exec this is the parent that calls execve")
    path: Short | None = Field(default=None, description="file_read, file_write: the file. exec: the binary being executed")
    daddr: Annotated[str, Field(max_length=64)] | None = Field(default=None, description="connect: destination IP address")
    dport: int | None = Field(default=None, ge=0, le=65535, description="connect: destination port")
    syscall: SyscallName | None = Field(default=None, description="syscall: which one")
    args: dict[str, Short] | None = Field(
        default=None, max_length=8,
        description='syscall: argument values by index, for example {"0": "0"} for setuid(0). Needed only if the policy filters on them')
    pod_labels: dict[str, Short] | None = Field(
        default=None, max_length=64, description="Labels of the pod. Leave out both this and namespace for a host process")
    namespace: Annotated[str, Field(max_length=253)] | None = Field(
        default=None, description="Namespace of the pod; 'default' if only pod_labels is given")
    pid: int = Field(default=1000, ge=0)
    expect: Verdict | None = Field(default=None, description="The verdict you want; the result says whether it came out")


class ReplayRow(BaseModel):
    index: int
    type: str
    process: str
    target: str
    pod: str = Field(description="Labels and namespace, or '(host)' for a process outside any pod")
    verdict: Verdict = Field(description="none: ignored. alert: event posted. block: process killed or call failed")
    expected: Verdict | None = None
    as_expected: bool | None = None


class ReplayReport(BaseModel):
    replayed: bool = Field(description="False if the policy is not valid or uses something the simulator does not model")
    source: Literal["caller", "sampled"] = Field(description="Whose events these are")
    rows: list[ReplayRow] = Field(default_factory=list)
    none: int = 0
    alert: int = 0
    block: int = 0
    unexpected: int = Field(default=0, description="Events whose verdict differs from the one you expected")
    all_as_expected: bool | None = Field(default=None, description="Null if no event carried an expectation")
    reason: str | None = None
    note: str = "Simulated policy language, not a kernel: no races, rate limits or kernel version effects."


class HookArg(BaseModel):
    index: int
    type: str
    meaning: str
    operators: list[str] = Field(description="matchArgs operators accepted for this argument")


class HookInfo(BaseModel):
    call: str
    family: str
    use_for: str
    syscall: bool = Field(description="Value the kprobe's syscall field must have")
    args: list[HookArg] = Field(description="The args list must declare exactly these")
    override_allowed: bool = Field(description="Whether action Override can fail the call; if false, enforcement is Sigkill only")
    event_types: list[str] = Field(description="replay_policy event types that reach this hook")
    upstream_example: str = Field(description="Path in the Tetragon repository this layout was copied from")
    example_policy: str = Field(description="A complete policy that passes verify_policy")


class HookList(BaseModel):
    tetragon_version: str
    hooks: list[HookInfo]
    rules: list[str] = Field(description="Conventions that apply to every policy")


class Generated(BaseModel):
    kind: Literal["policy", "refusal"]
    output: str = Field(description="The model's answer, unedited")
    truncated: bool = Field(description="True if the model hit its token limit")
    verification: VerifyReport
    read_back: ReadBack


# input guard -----------------------------------------------------------------------------------------------------------

def _clip(s: str, n: int = MAX_MESSAGE) -> str:
    return s if len(s) <= n else s[:n] + " [cut]"


def _unwrap(text: str) -> str:
    """verify.syntax.strip_fence line by line: its regex backtracks badly on a long run of blank lines."""
    lines = THINK.sub("", text.strip(), count=1).strip().splitlines()
    if len(lines) >= 2 and re.fullmatch(r"```[a-zA-Z]*\s*", lines[0]) and lines[-1].strip() == "```":
        lines = lines[1:-1]
    return "\n".join(lines).strip() + "\n"


def _structure_problem(text: str) -> Finding | None:
    """Reject, before anything is built from it, YAML that could exhaust the verifier or that hides a second meaning."""
    if text.startswith("```"):
        return Finding(layer="input", code="E_CODE_FENCE", message="send the YAML alone: the code fence is unclosed or has text after it")
    stack: list[dict[str, Any]] = []
    nodes = 0
    try:
        for ev in yaml.parse(text, Loader=yaml.SafeLoader):
            if isinstance(ev, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
                stack.pop()
                continue
            if isinstance(ev, yaml.AliasEvent):
                return Finding(layer="input", code="E_YAML_ALIAS",
                               message=f"line {ev.start_mark.line + 1}: YAML aliases are not accepted here, write the value out")
            if not isinstance(ev, yaml.NodeEvent):
                continue
            nodes += 1
            if nodes > MAX_YAML_NODES:
                return Finding(layer="input", code="E_TOO_LARGE", message=f"more than {MAX_YAML_NODES} YAML nodes")
            if stack and stack[-1]["map"]:
                top = stack[-1]
                is_key, top["key_next"] = top["key_next"], not top["key_next"]
                if is_key and isinstance(ev, yaml.ScalarEvent):
                    if ev.value in top["keys"]:
                        return Finding(layer="syntax", code="E_DUPLICATE_KEY",
                                       message=f"line {ev.start_mark.line + 1}: key {_clip(ev.value, 80)!r} appears twice in one mapping; "
                                               "parsers disagree on which one wins")
                    top["keys"].add(ev.value)
            if isinstance(ev, yaml.CollectionStartEvent):
                stack.append({"map": isinstance(ev, yaml.MappingStartEvent), "key_next": True, "keys": set()})
                if len(stack) > MAX_YAML_DEPTH:
                    return Finding(layer="input", code="E_TOO_DEEP", message=f"nested more than {MAX_YAML_DEPTH} levels")
    except yaml.YAMLError:
        return None  # the verifier reports it
    return None


def _check(text: str) -> tuple[VerifyResult | None, Finding | None]:
    """The verifier's result, or the one finding that kept the text from reaching it."""
    size = len(text.encode("utf-8", "replace"))
    if size > MAX_POLICY_BYTES:
        raise ToolError(f"policy is {size} bytes, the limit is {MAX_POLICY_BYTES}")
    if not text.strip():
        raise ToolError("policy is empty: pass the YAML text itself")
    text = _unwrap(text)
    if not is_refusal(text):
        problem = _structure_problem(text)
        if problem:
            return None, problem
    try:
        return verify_text(text), None
    except Exception as e:  # noqa: BLE001 - scalars PyYAML cannot build, such as the date 2024-13-45
        return None, Finding(layer="syntax", code="E_UNREADABLE", message=_clip(f"a YAML value cannot be read: {e}"))


# verify ----------------------------------------------------------------------------------------------------------------

def _lint_finding(text: str) -> Finding:
    code, _, message = text.partition(": ")
    return Finding(layer="lint", code=code, message=message or text)


def verify_report(text: str, expected_mode: Mode | None = None) -> VerifyReport:
    res, problem = _check(text)
    if res is None:
        syntax: Layer = "fail" if problem.layer == "syntax" else "not_run"
        return VerifyReport(verdict="fail", findings=[problem],
                            layers=Layers(syntax=syntax, crd="not_run", catalog="not_run", lint="not_run"))
    if res.refusal:
        return VerifyReport(verdict="refusal", findings=[], refusal_reason=_unwrap(text).strip()[len(REFUSAL_PREFIX):].strip(),
                            layers=Layers(syntax="not_run", crd="not_run", catalog="not_run", lint="not_run"))

    def state(ok: bool) -> Layer:
        return ("pass" if ok else "fail") if res.parsed else "not_run"

    findings = [Finding(layer=name, code=f"E_{name.upper()}", message=_clip(m)) for name, errs in res.errors.items() for m in errs]
    findings += [_lint_finding(f) for f in res.lint_findings]
    enforces = None
    if res.doc is not None:
        try:
            enforces = policy_enforces(res.doc)
        except Exception:  # noqa: BLE001 - malformed structure, already reported by the schema layer
            enforces = None
    if expected_mode == "observe" and enforces:
        findings.append(Finding(layer="intent", code="U_ENFORCES_UNASKED",
                                message="the request was to observe, but this policy kills or blocks; remove matchActions to only report events"))
    if expected_mode == "enforce" and enforces is False:
        findings.append(Finding(layer="intent", code="E_ONLY_OBSERVES",
                                message="the request was to stop something, but this policy only reports it; add a Sigkill or Override action"))
    return VerifyReport(
        verdict="fail" if findings else "pass", enforces=enforces,
        findings=findings[:MAX_FINDINGS], findings_omitted=max(0, len(findings) - MAX_FINDINGS),
        layers=Layers(syntax="pass" if res.syntax_ok else "fail", crd=state(res.schema_ok),
                      catalog=state(res.catalog_ok), lint=state(res.lint_ok)))


# read back -------------------------------------------------------------------------------------------------------------

WHEN = {
    "security_file_permission": "a process reads or writes a file",
    "security_bprm_check": "a process executes a binary",
    "tcp_connect": "a process opens a TCP connection",
    "sys_mount": "a process calls mount",
    "sys_ptrace": "a process calls ptrace",
    "sys_setuid": "a process calls setuid",
    "sys_pivot_root": "a process calls pivot_root",
}
ARG_MEANING = {
    ("security_file_permission", 0): "file path",
    ("security_file_permission", 1): f"access mask: {MAY_READ} is read, {MAY_WRITE} is write; leave the filter out for any access",
    ("security_bprm_check", 0): "path of the binary being executed (matchBinaries tests the parent instead)",
    ("tcp_connect", 0): "destination address and port",
    ("sys_mount", 0): "mount source",
    ("sys_mount", 1): "mount target",
    ("sys_ptrace", 2): "target pid",
    ("sys_setuid", 0): "requested uid",
    ("sys_pivot_root", 0): "new root",
    ("sys_pivot_root", 1): "directory the old root is moved to",
}
SUBJECT = {k: f"the {v}" for k, v in ARG_MEANING.items()} | {
    ("security_file_permission", 1): "the access mask", ("security_bprm_check", 0): "the executed binary"}
OP_WORDS = {
    "Equal": "is", "NotEqual": "is not", "Prefix": "starts with", "NotPrefix": "does not start with", "Postfix": "ends with",
    "NotPostfix": "does not end with", "Mask": "has a bit in common with", "In": "is", "NotIn": "is not",
    "DAddr": "is in", "NotDAddr": "is not in", "DPort": "is", "NotDPort": "is not",
}


def _condition(subject: str, op: str, values: list[Any]) -> str:
    return f"{subject} {OP_WORDS.get(op, op)} {' or '.join(str(v) for v in values)}"


def _arg_condition(call: str, m: dict[str, Any]) -> str:
    op, vals = m["operator"], m["values"]
    if call == "security_file_permission" and m["index"] == 1 and op == "Equal":
        names = {MAY_READ: "read", MAY_WRITE: "write"}
        if all(str(v) in names for v in vals):
            return "the access is a " + " or ".join(names[str(v)] for v in vals)
    if op in ("DAddr", "NotDAddr"):
        return _condition("the destination address", op, vals)
    if op in ("DPort", "NotDPort"):
        return _condition("the destination port", op, vals)
    return _condition(SUBJECT.get((call, m["index"]), f"argument {m['index']}"), op, vals)


def _effect(sel: dict[str, Any]) -> tuple[str, str]:
    acts = [a.get("action") for a in sel.get("matchActions") or []]
    if "Sigkill" in acts:
        return "block", "kill the process" + (" and fail the call" if "Override" in acts else "")
    if "Override" in acts:
        return "block", "fail the call with an error"
    if not acts or "Post" in acts:
        return "alert", "report the event, stop nothing"
    if set(acts) == {"NoPost"}:
        return "none", "ignore the event, no report"
    return "unknown", f"actions {acts}"


def _rules(doc: dict[str, Any]) -> list[Rule]:
    rules = []
    for kp in doc["spec"]["kprobes"]:
        call = kp["call"]
        for sel in kp.get("selectors") or [{}]:
            conds = [_arg_condition(call, m) for m in sel.get("matchArgs") or []]
            conds += [_condition("the calling process", m["operator"], m["values"]) for m in sel.get("matchBinaries") or []]
            conds += [_condition("the pid", m["operator"], m["values"]) for m in sel.get("matchPIDs") or []]
            effect, detail = _effect(sel)
            rules.append(Rule(hook=call, when=WHEN[call], conditions=conds, effect=effect, effect_detail=detail))
    return rules


def _scope(doc: dict[str, Any]) -> tuple[str, bool]:
    """(scope in English, whether it covers every process on every node)

    A podSelector, even an empty one, limits the policy to pods: host processes are never matched (as in the simulator).
    """
    ps = doc["spec"].get("podSelector")
    parts = [f"{k}={v}" for k, v in ((ps or {}).get("matchLabels") or {}).items()]
    for e in (ps or {}).get("matchExpressions") or []:
        parts.append(" ".join([str(e.get("key")), str(e.get("operator")), ", ".join(map(str, e.get("values") or []))]).strip())
    pods = f"pods with {' and '.join(parts)}" if parts else "all pods"
    if doc["kind"] == "TracingPolicyNamespaced":
        return f"{pods} in namespace {doc['metadata']['namespace']}", False
    if isinstance(ps, dict):
        return f"{pods}, in every namespace (no host processes)", False
    return "every process on every node, inside and outside pods", True


def _plain_sentence(rules: list[Rule], scope: str) -> str:
    said = [f"When {r.when}" + "".join(f" and {c}" for c in r.conditions) + f": {r.effect_detail}." for r in rules]
    return " ".join([*said, f"Applies to {scope}."])


def _notes(doc: dict[str, Any], rules: list[Rule], node_wide: bool) -> list[str]:
    notes, kprobes = [], doc["spec"]["kprobes"]
    if node_wide and any(r.effect == "block" for r in rules):
        notes.append("Enforcement is not limited to any pod or namespace: it applies on every node, host processes included.")
    if any(len(kp.get("selectors") or []) > 1 for kp in kprobes):
        notes.append("Selectors on one hook are tried in order and the first match decides.")
    if len({kp["call"] for kp in kprobes}) < len(kprobes):
        notes.append("A hook is listed more than once; each entry is evaluated on its own and the strictest result applies.")
    for kp in kprobes:
        for sel in kp.get("selectors") or []:
            for m in sel.get("matchArgs") or []:
                loose = [str(v) for v in m["values"] if m["operator"] == "Prefix" and not str(v).endswith("/")]
                if loose:
                    notes.append(f"Prefix compares bytes, not directories: {loose[0]} also matches {loose[0]}x. End it with / to mean a directory.")
            if kp["call"] == "security_bprm_check" and sel.get("matchBinaries"):
                notes.append("On exec, matchBinaries tests the parent that launches the binary, not the binary being launched.")
    return list(dict.fromkeys(_clip(n) for n in notes))[:10]


def read_back_report(text: str) -> ReadBack:
    res, problem = _check(text)
    if res is None:
        return ReadBack(available=False, reason=problem.message)
    if res.refusal:
        return ReadBack(available=False, reason="this is a refusal line, not a policy")
    if not res.valid:
        return ReadBack(available=False, reason="the policy is not valid, so its meaning is not defined; call verify_policy for the findings")
    try:
        rules = _rules(res.doc)
        scope, node_wide = _scope(res.doc)
        # the read-back the CLI and the demo use, from the policy as written; rule by rule for a shape it does not cover
        sentence = field_sentence(res.doc)
        return ReadBack(available=True, sentence=_plain_sentence(rules, scope) if sentence == NO_READBACK else sentence,
                        scope=scope, rules=rules,
                        notes=_notes(res.doc, rules, node_wide))
    except (KeyError, TypeError, AttributeError) as e:
        return ReadBack(available=False, reason=f"the policy has a shape the read-back cannot describe ({type(e).__name__})")


# replay ----------------------------------------------------------------------------------------------------------------

NEEDS = {"file_read": ("path",), "file_write": ("path",), "exec": ("path",), "connect": ("daddr", "dport"), "syscall": ("syscall",)}


def _sim_event(i: int, e: Event) -> dict[str, Any]:
    """One caller event in the simulator's shape. Rejects events that would quietly test something else."""
    missing = [f for f in NEEDS[e.type] if getattr(e, f) is None]
    if missing:
        raise ToolError(f"events[{i}]: a {e.type} event needs {' and '.join(missing)}")
    given = [f for f in ("path", "daddr", "dport", "syscall", "args") if getattr(e, f) is not None]
    stray = [f for f in given if f not in NEEDS[e.type] and not (f == "args" and e.type == "syscall")]
    if stray:
        raise ToolError(f"events[{i}]: a {e.type} event does not use {' or '.join(stray)}")
    if e.daddr is not None:
        try:
            ipaddress.ip_address(e.daddr)
        except ValueError:
            raise ToolError(f"events[{i}]: daddr must be an IP address, got {_clip(e.daddr, 64)!r}; policies cannot match hostnames") from None
    in_pod = e.pod_labels is not None or bool(e.namespace)
    return {"t": e.type, "process": e.process, "pid": e.pid, "pod_labels": (e.pod_labels or {}) if in_pod else None,
            "namespace": (e.namespace or "default") if in_pod else None, **{f: getattr(e, f) for f in given}}


def _row(i: int, ev: dict[str, Any], verdict: Verdict, expect: Verdict | None) -> ReplayRow:
    target = ev.get("path") or (f"{ev['daddr']} port {ev['dport']}" if ev.get("daddr") else ev.get("syscall", ""))
    pod = "(host)"
    if ev.get("pod_labels") is not None:
        pod = (",".join(f"{k}={v}" for k, v in ev["pod_labels"].items()) or "no labels") + f" in {ev['namespace']}"
    return ReplayRow(index=i, type=ev["t"], process=ev["process"], target=target, pod=pod, verdict=verdict,
                     expected=expect, as_expected=None if expect is None else verdict == expect)


def replay_report(text: str, events: list[Event] | None = None) -> ReplayReport:
    if events is not None and not 0 < len(events) <= MAX_EVENTS:
        raise ToolError(f"{len(events)} events given: pass 1 to {MAX_EVENTS}, or leave events out to get sampled ones")
    source = "sampled" if events is None else "caller"

    def no(reason: str) -> ReplayReport:
        return ReplayReport(replayed=False, source=source, reason=_clip(reason))

    evs = [_sim_event(i, e) for i, e in enumerate(events or [])]
    res, problem = _check(text)
    if res is None:
        return no(problem.message)
    if res.refusal:
        return no("this is a refusal line, not a policy")
    if not res.valid:
        return no("the policy is not valid; call verify_policy for the findings")
    if events is None:
        try:
            evs = traces_for(res.ir, seed=0)[0]
        except Exception:  # noqa: BLE001 - several hooks or selectors, or filters the sampler does not know
            return no("cannot sample events for this shape of policy; pass your own events")
    try:
        verdicts = simulate(res.doc, evs)
    except Unsupported as e:
        return no(f"not simulated: {e}")
    except Exception as e:  # noqa: BLE001 - for example a port that is not a number
        return no(f"the simulator could not evaluate this policy ({type(e).__name__})")
    expects = [None] * len(evs) if events is None else [e.expect for e in events]
    rows = [_row(i, *x) for i, x in enumerate(zip(evs, verdicts, expects))]
    counts, checked = Counter(verdicts), [r.as_expected for r in rows if r.as_expected is not None]
    out = ReplayReport(replayed=True, source=source, rows=rows, none=counts["none"], alert=counts["alert"], block=counts["block"],
                       unexpected=checked.count(False), all_as_expected=all(checked) if checked else None)
    if events is None:
        out.note += " These events were built from the policy's own values: they show what it does, not whether that is what was asked."
    return out


# hooks -----------------------------------------------------------------------------------------------------------------

USE_FOR = {
    "security_file_permission": "Watching or stopping reads and writes of files by path",
    "security_bprm_check": "Watching or stopping execution of binaries",
    "tcp_connect": "Watching or stopping outbound TCP connections by IP, CIDR or port",
    "sys_mount": "Watching or stopping mount calls, usually from unexpected binaries",
    "sys_ptrace": "Watching or stopping ptrace, usually from unexpected binaries",
    "sys_setuid": "Watching or stopping setuid, usually from unexpected binaries",
    "sys_pivot_root": "Watching or stopping pivot_root, usually from unexpected binaries",
}
GENERAL_RULES = [
    "apiVersion is cilium.io/v1alpha1. Use kind TracingPolicyNamespaced with metadata.namespace to scope to a namespace. A cluster-scoped "
    "TracingPolicy must not set metadata.namespace: Kubernetes silently drops it and the policy then applies in every namespace.",
    "Observe first: with no matchActions a match is only reported. Add Sigkill (kill the process) or Override with argError: -1 (fail the "
    "call) only when the person asked to stop something.",
    "Filters inside one selector must all hold; values inside one filter are alternatives. The first matching selector decides.",
    "Scope with spec.podSelector.matchLabels (pod labels) and matchBinaries (full paths, operator In or NotIn).",
    "Prefix is a byte prefix: /etc also matches /etcx. Policies match IPs and CIDRs, never hostnames or HTTP content.",
    "Never enforce on kube-system, PID 1, the kubelet or the container runtime, nor over a whole system directory without a scope.",
]


def _example(call: str) -> str:
    hook = HOOKS[call]
    ir: IR = {"family": hook.family, "hook": call, "mode": "audit", "enforce_action": None, "namespace": None,
              "pod_labels": {"app": "web"}, "binaries": None, "match": [], "name": ""}
    if hook.family == "file_access":
        ir["match"] = [{"index": 0, "operator": "Equal", "values": ["/etc/shadow"]}, {"index": 1, "operator": "Equal", "values": [MAY_READ]}]
    elif hook.family == "exec_control":
        ir.update(mode="enforce", enforce_action="Override", match=[{"index": 0, "operator": "Equal", "values": ["/usr/bin/curl", "/usr/bin/wget"]}])
    elif hook.family == "egress":
        ir.update(mode="enforce", enforce_action="Sigkill", match=[{"index": 0, "operator": "DAddr", "values": ["10.20.0.0/16"]},
                                                                  {"index": 0, "operator": "DPort", "values": ["5432"]}])
    else:
        ir["binaries"] = {"operator": "NotIn", "values": ["/usr/local/bin/app"]}
    ir["name"] = default_name(ir)
    return render(ir)


def hook_list(hook: str | None = None) -> HookList:
    return HookList(tetragon_version="v1.8.0", rules=GENERAL_RULES, hooks=[
        HookInfo(call=h.call, family=h.family, use_for=USE_FOR[h.call], syscall=h.syscall, override_allowed=h.override_capable,
                 args=[HookArg(index=i, type=t, meaning=ARG_MEANING[(h.call, i)], operators=list(OPS_BY_TYPE[t])) for i, t in h.args],
                 event_types=list(h.event_type), upstream_example=h.source, example_policy=_example(h.call))
        for h in HOOKS.values() if hook in (None, h.call)])


# generate --------------------------------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kw: Any) -> None:
        return None


# no environment proxies and no redirects: a request goes to the configured host or nowhere
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)


def llama_url(raw: str) -> str:
    """The chat completions endpoint for a configured base URL such as http://127.0.0.1:8080/v1."""
    bad = ValueError(f"{URL_ENV} must look like http://127.0.0.1:8080/v1, without credentials, query or fragment")
    try:
        u = urllib.parse.urlsplit(raw.strip())
        _ = u.port
    except ValueError:
        raise bad from None
    if u.scheme not in ("http", "https") or not u.hostname or "@" in u.netloc or u.query or u.fragment:
        raise bad
    return f"{u.scheme}://{u.netloc}{u.path.rstrip('/') or '/v1'}/chat/completions"


def _ask_model(endpoint: str, request: str, timeout: float) -> tuple[str, bool]:
    """Same request the evaluation used: the bare text, greedy, thinking off."""
    body = {"model": "tetrascribe", "messages": [{"role": "user", "content": request}], "temperature": 0.0, "top_k": 1,
            "max_tokens": MAX_NEW_TOKENS, "chat_template_kwargs": {"enable_thinking": False}}
    req = urllib.request.Request(endpoint, json.dumps(body).encode(), {"Content-Type": "application/json"})
    try:
        with _OPENER.open(req, timeout=timeout) as r:
            raw = r.read(MAX_REPLY_BYTES + 1)
    except urllib.error.HTTPError as e:
        raise ToolError(f"the model server answered HTTP {e.code}") from None
    except (OSError, http.client.HTTPException) as e:
        cause = getattr(e, "reason", e)
        if isinstance(cause, TimeoutError):
            raise ToolError(f"the model server did not answer within {timeout:g} s; raise {TIMEOUT_ENV} for a slow CPU") from None
        raise ToolError(f"cannot get an answer from the model server set in {URL_ENV} ({type(cause).__name__})") from None
    if len(raw) > MAX_REPLY_BYTES:
        raise ToolError(f"the model server's answer is over {MAX_REPLY_BYTES} bytes")
    try:
        choice = json.loads(raw)["choices"][0]
        content, stopped = choice["message"]["content"], choice.get("finish_reason")
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        content, stopped = None, None
    if not isinstance(content, str) or not content.strip():
        raise ToolError("the model server's answer has no text in it; is this an OpenAI-compatible endpoint?")
    return content.strip(), stopped == "length"


def generate(endpoint: str, request: str, expected_mode: Mode | None, timeout: float) -> Generated:
    if not request.strip():
        raise ToolError("request is empty")
    if len(request) > MAX_REQUEST_CHARS:
        raise ToolError(f"request is {len(request)} characters, the limit is {MAX_REQUEST_CHARS}")
    output, truncated = _ask_model(endpoint, request, timeout)
    report = verify_report(output, expected_mode)
    return Generated(kind="refusal" if report.verdict == "refusal" else "policy", output=output, truncated=truncated,
                     verification=report, read_back=read_back_report(output))


# server ----------------------------------------------------------------------------------------------------------------

PolicyArg = Annotated[str, Field(max_length=MAX_POLICY_BYTES, description=(
    "The complete TracingPolicy YAML as text, not a file path. One surrounding code fence is tolerated. At most 32 KiB, no YAML aliases."))]
ModeArg = Annotated[Mode | None, Field(description=(
    "What the person asked for: 'observe' (alert, log, audit, watch) or 'enforce' (kill, block, deny). Set it whenever you know: "
    "a policy that enforces when it should only observe then fails."))]
EventsArg = Annotated[list[Event] | None, Field(max_length=MAX_EVENTS, description=(
    "1 to 100 events to test, each with the verdict you expect. Cover what must match, near misses (another path, port, label or "
    "binary) and normal traffic. Leave out to get events sampled around the policy's own values."))]
RequestArg = Annotated[str, Field(max_length=MAX_REQUEST_CHARS, description=(
    "One security request in plain language (English, Hindi, Tamil, Bengali or Spanish), or a JSON event log with one event marked "
    "suspicious. Name exact paths, IPs, ports, pod labels and namespace."))]
HookArgument = Annotated[HookName | None, Field(description="Only this hook; leave out for all seven")]


async def _in_thread(fn: Callable[..., Any], *args: Any) -> Any:
    return await anyio.to_thread.run_sync(lambda: fn(*args))


def _hints(title: str, open_world: bool = False) -> ToolAnnotations:
    return ToolAnnotations.model_validate({"title": title, "readOnlyHint": True, "destructiveHint": False, "idempotentHint": True,
                                           "openWorldHint": open_world})


def build_server(endpoint: str | None = None, timeout: float = 300.0) -> MCPServer:
    """The server; generate_policy exists only if a model endpoint is given."""
    server = MCPServer("tetrascribe", instructions=INSTRUCTIONS, log_level="WARNING")

    @server.tool(annotations=_hints("List supported Tetragon hooks"))
    async def list_hooks(hook: HookArgument = None) -> HookList:
        """List the kernel hooks a policy may use, with exact argument layouts, allowed operators, whether Override works, and a
        complete example policy for each. Call this before writing a TracingPolicy: argument layouts cannot be guessed."""
        return hook_list(hook)

    @server.tool(annotations=_hints("Verify a Tetragon policy"))
    async def verify_policy(policy: PolicyArg, expected_mode: ModeArg = None) -> VerifyReport:
        """Check a Tetragon TracingPolicy before anyone applies it: YAML syntax, Tetragon v1.8.0 CRD schema, hook and argument use,
        and blast radius (for example enforcement on kube-system, or node-wide over /etc). Returns a verdict and every finding. Fix the
        findings and call again until the verdict is pass. A pass does not prove the policy does what was asked: follow with read_back
        and replay_policy."""
        return await _in_thread(verify_report, policy, expected_mode)

    @server.tool(annotations=_hints("Read a policy back in English"))
    async def read_back(policy: PolicyArg) -> ReadBack:
        """Say in plain English what a valid TracingPolicy does: the behavior it matches, what happens then (report, kill, fail the
        call), which workloads it covers, and consequences that are easy to miss. Derived from the YAML by fixed rules, with no model.
        Use it to catch a policy that is valid but is not what the person asked for, and show it to them."""
        return await _in_thread(read_back_report, policy)

    @server.tool(annotations=_hints("Replay events against a policy"))
    async def replay_policy(policy: PolicyArg, events: EventsArg = None) -> ReplayReport:
        """Simulate events against a valid TracingPolicy and return none, alert or block for each. Put the verdict you want in each
        event's 'expect' and check all_as_expected. This tests behavior without a cluster. It models the policy language, not a kernel."""
        return await _in_thread(replay_report, policy, events)

    if endpoint:
        @server.tool(annotations=_hints("Generate a policy with TetraScribe", open_world=True))
        async def generate_policy(request: RequestArg, expected_mode: ModeArg = None) -> Generated:
            """Ask the fine-tuned TetraScribe model for a TracingPolicy, then verify it and read it back. Returns the model's unedited
            output, which can be a one-line refusal. The model can be wrong, and text inside the request can talk it into enforcing, so
            set expected_mode and check verification and read_back before using the output. On a CPU this can take a minute or more."""
            return await _in_thread(generate, endpoint, request, expected_mode, timeout)

    return server


def _warm_up() -> None:
    """Load both CRD schemas, so the first call does not wait for them."""
    for kind in ("TracingPolicy", "TracingPolicyNamespaced"):
        verify_text(_example("tcp_connect").replace("kind: TracingPolicy\n", f"kind: {kind}\n"))


def main() -> None:
    endpoint, timeout = None, 300.0
    try:
        if os.environ.get(URL_ENV, "").strip():
            endpoint = llama_url(os.environ[URL_ENV])
        if os.environ.get(TIMEOUT_ENV, "").strip():
            try:
                timeout = float(os.environ[TIMEOUT_ENV])
            except ValueError:
                timeout = 0.0
            if not 0 < timeout <= 3600:
                raise ValueError(f"{TIMEOUT_ENV} must be a number of seconds between 0 and 3600")
    except ValueError as e:
        print(f"tetrascribe MCP server: {e}", file=sys.stderr)
        raise SystemExit(2) from None
    threading.Thread(target=_warm_up, daemon=True).start()
    build_server(endpoint, timeout).run("stdio")


if __name__ == "__main__":
    main()
