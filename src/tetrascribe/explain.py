"""Everything TetraScribe can say about a TracingPolicy, in one report: what it does, every verifier layer, what it
risks, and (with --request) whether it matches the request it was written for.

  tetrascribe-explain policy.yaml
  tetrascribe-explain policy.yaml --request "alert on reads of /etc/shadow in app=web" --format markdown
  kubectl get tracingpolicy NAME -o yaml | tetrascribe-explain --live -

The report has five parts:
1. the plain-English read-back (tetrascribe.readback), built from the policy's own fields;
2. the five verifier layers: syntax, the pinned Tetragon v1.8.0 CRD schema, the hook catalog, a replay of events sampled
   around the policy's own values through the simulator (not the kernel), and the blast-radius lint;
3. a risk summary: does it kill or block, who it applies to (host processes included or not), whether Tetragon can load
   it as written (Override on a security_ hook needs spec.options disable-kprobe-multi under Tetragon's defaults, which
   the kernel loop in release/kernel_loop.json measured), and what the hook does not see (mmap, truncation, resolved paths);
4. the request guard (tetrascribe.guard), when a request is given;
5. a verdict: ok, review, do-not-apply, not-modeled or refusal.

spec.options is outside what the verifier models (its hook catalog rejects the field). The report sets it aside, checks
the rest, and lists the options it set aside; disable-kprobe-multi is recognized for the load check.

A file may hold several policies (YAML documents separated by ---, or a Kubernetes List such as kubectl get -o yaml
prints); each is explained. --live removes the fields the cluster adds (status, uid, resourceVersion, managedFields,
the last-applied annotation, and the finalizers and ownerReferences that controllers set), which the verifier would
otherwise reject.

Exit codes: 0 every policy is ok, a refusal, or not modeled (use --strict to fail on not modeled); 1 at least one policy
needs review or must not be applied; 2 the input could not be read.
"""
from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import unicodedata
from pathlib import Path
from typing import Any

import yaml

from . import readback
from .catalog import HOOKS
from .verify import VerifyResult, verify_text
from .verify.lint import policy_enforces
from .verify.syntax import KINDS, is_refusal, strip_fence

SCHEMA_VERSION = 1
VERDICTS = ("ok", "review", "do-not-apply", "not-modeled", "refusal")
VERDICT_TEXT = {
    "ok": "OK: every layer passes and nothing needs a decision. Check that the read-back is what you asked for.",
    "review": "REVIEW: the policy is valid, but something below needs a decision before you apply it.",
    "do-not-apply": "DO NOT APPLY: the policy is broken or Tetragon cannot load it as written.",
    "not-modeled": "NOT MODELED: the CRD schema accepts it, but it uses fields or hooks the verifier does not model. "
                   "Nothing is claimed about those parts: review them by hand.",
    "refusal": "REFUSAL: the text is a refusal to write a policy, not a policy.",
}
LAYERS = (("syntax", "1 syntax"), ("schema", "2 CRD schema (Tetragon v1.8.0)"), ("catalog", "3 hook catalog"),
          ("replay", "4 behavior replay (simulated)"), ("lint", "5 blast-radius lint"))
# Fields the API server, a controller (finalizers, ownerReferences) or the creating client (generateName) writes into a
# stored object. They are not part of the policy a person wrote, and the verifier's syntax layer rejects them.
SERVER_METADATA = ("uid", "resourceVersion", "generation", "creationTimestamp", "managedFields", "selfLink",
                   "deletionTimestamp", "deletionGracePeriodSeconds", "finalizers", "ownerReferences", "generateName")
LAST_APPLIED = "kubectl.kubernetes.io/last-applied-configuration"
KPROBE_MULTI_OPTION = "disable-kprobe-multi"
TRUE_VALUES = ("1", "t", "T", "true", "TRUE", "True")  # Go strconv.ParseBool, which Tetragon uses for policy options
MAX_INPUT_BYTES = 2_000_000  # a policy file
# kubectl get tracingpolicies,tracingpoliciesnamespaced -A -o yaml of a whole cluster, managedFields included, is often
# larger: --live, kube-export and kube-diff read up to this much
MAX_LIVE_INPUT_BYTES = 32_000_000
MAX_REPLAY_ROWS = 40
_DOC_MARKER = re.compile(r"^---(?=\s|$)", re.M)


class InputError(Exception):
    """The input could not be read as text."""


# ---------------------------------------------------------------- input

def read_text(arg: str, limit: int = MAX_INPUT_BYTES) -> str:
    """A file, or - for standard input, as text: UTF-8 with or without a byte order mark, or UTF-16 with one (what
    Windows PowerShell 5.1 writes for kubectl get -o yaml > file), as tetrascribe-ci and tetrascribe-watch read it."""
    try:
        raw = sys.stdin.buffer.read(limit + 1) if arg == "-" else Path(arg).read_bytes()
    except OSError as e:
        raise InputError(f"cannot read {arg}: {e.strerror or type(e).__name__}") from e
    if len(raw) > limit:
        raise InputError(f"{'standard input' if arg == '-' else arg} is larger than {limit} bytes")
    utf16 = raw.startswith((b"\xff\xfe", b"\xfe\xff"))
    try:
        return raw.decode("utf-16" if utf16 else "utf-8-sig").replace("\r\n", "\n")
    except UnicodeDecodeError as e:
        said = "UTF-16 text" if utf16 else "UTF-8 text"
        raise InputError(f"{'standard input' if arg == '-' else arg} is not {said} ({e.reason} at byte {e.start})") from e


def strip_server_fields(doc: Any) -> tuple[Any, list[str]]:
    """A copy of a stored object without what the API server added, and the names of the fields removed."""
    if not isinstance(doc, dict):
        return doc, []
    doc = copy.deepcopy(doc)
    removed = []
    if "status" in doc:
        doc.pop("status")
        removed.append("status")
    md = doc.get("metadata")
    if isinstance(md, dict):
        for k in SERVER_METADATA:
            if k in md:
                md.pop(k)
                removed.append(f"metadata.{k}")
        ann = md.get("annotations")
        if isinstance(ann, dict) and LAST_APPLIED in ann:
            ann.pop(LAST_APPLIED)
            removed.append(f"metadata.annotations[{LAST_APPLIED}]")
            if not ann:
                md.pop("annotations")
    return doc, removed


def _dump(doc: Any) -> str:
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, width=1000)


def _no_content(part: str) -> bool:
    return all(not x.strip() or x.lstrip().startswith("#") or (x.startswith("---") and not x[3:].strip())
               for x in part.split("\n"))


def _chunks(text: str) -> list[str]:
    """The text of each YAML document. Comments above a document stay with it."""
    cuts = [m.start() for m in _DOC_MARKER.finditer(text) if m.start() > 0]
    bounds = [0] + cuts + [len(text)]
    out, carry = [], ""
    for a, b in zip(bounds, bounds[1:]):
        part = text[a:b]
        if _no_content(part):
            carry += part
            continue
        out.append(carry + part)
        carry = ""
    return out


def policy_like(doc: Any) -> bool:
    """A TracingPolicy, or a document meant as one: a kind that names TracingPolicy in any spelling or case (a misspelled
    kind is a broken policy, which the verifier reports), or no kind and either a spec with a hook section or Tetragon's
    apiVersion. Other kinds (ConfigMap, Kustomization, Tetragon's own PodInfo, ...) are not policies."""
    if not isinstance(doc, dict):
        return False
    kind = doc.get("kind")
    if isinstance(kind, str) and kind:
        return kind in KINDS or "tracingpolic" in kind.lower()
    spec = doc.get("spec")
    return doc.get("apiVersion") == "cilium.io/v1alpha1" or (isinstance(spec, dict) and any(k in spec for k in HOOK_SECTIONS))


def _is_list(doc: Any) -> bool:
    """A Kubernetes list: kind List (what kubectl get -o yaml prints for several objects) or a typed list such as
    TracingPolicyList (what the API returns for kubectl get --raw), with its items."""
    kind = doc.get("kind") if isinstance(doc, dict) else None
    return isinstance(kind, str) and kind.endswith("List") and isinstance(doc.get("items"), list)


def _skip_note(where: str, item: Any) -> str:
    kind = item.get("kind") if isinstance(item, dict) else type(item).__name__
    return f"{where}: kind {kind!r} is not a TracingPolicy, skipped"


def split_policies(text: str, live: bool = False, label: str = "input") -> tuple[list[dict[str, Any]], list[str]]:
    """Each policy in the text as {"label", "text", "removed"}, and notes about documents that were skipped.

    One document is passed on unchanged, so the verifier sees the text exactly as written (it refuses duplicate keys,
    which a parsed copy would hide); text that is not a YAML mapping is passed on too, for the verifier to say why.
    Documents of other kinds are skipped. Items of a List are written back as YAML.
    """
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except Exception:  # noqa: BLE001 - not YAML: the verifier's syntax layer says why
        return [{"label": label, "text": text, "removed": []}], []
    if len(docs) == 1 and not _is_list(docs[0]) and not live:
        if isinstance(docs[0], dict) and not policy_like(docs[0]):
            return [], [_skip_note(label, docs[0])]
        return [{"label": label, "text": text, "removed": []}], []
    chunks = _chunks(text) if len(docs) > 1 else [text]
    out: list[dict[str, Any]] = []
    skipped: list[str] = []
    for i, chunk in enumerate(chunks):
        try:
            doc = yaml.safe_load(chunk)
        except Exception:  # noqa: BLE001 - one broken document: pass it on, the verifier says why
            out.append({"label": f"{label} (document {i + 1})", "text": chunk, "removed": []})
            continue
        is_list = _is_list(doc)
        items = doc["items"] if is_list else [doc]
        for j, item in enumerate(items):
            where = f"{label} (document {i + 1}" + (f", item {j + 1})" if is_list else ")")
            if not policy_like(item):
                skipped.append(_skip_note(where, item))
                continue
            removed: list[str] = []
            if live:
                item, removed = strip_server_fields(item)
            md = item.get("metadata")
            name = md.get("name") if isinstance(md, dict) else None
            # a document read from its own text keeps that text, so the verifier still sees duplicate keys
            text_out = chunk if not is_list and not removed else _dump(item)
            out.append({"label": f"{label}: {name}" if name else where, "text": text_out, "removed": removed})
    return out, skipped


# ---------------------------------------------------------------- analysis

def _options(doc: dict[str, Any]) -> list[dict[str, str]]:
    spec = doc.get("spec") if isinstance(doc, dict) else None
    opts = spec.get("options") if isinstance(spec, dict) else None
    return [{"name": str(o.get("name")), "value": str(o.get("value"))} for o in opts or [] if isinstance(o, dict)] if isinstance(opts, list) else []


def kprobe_multi_disabled(doc: dict[str, Any]) -> bool:
    return any(o["name"] == KPROBE_MULTI_OPTION and o["value"] in TRUE_VALUES for o in _options(doc))


def _kprobes(doc: dict[str, Any]) -> list[dict[str, Any]]:
    spec = doc.get("spec") if isinstance(doc, dict) else None
    kps = spec.get("kprobes") if isinstance(spec, dict) else None
    return [k for k in kps if isinstance(k, dict)] if isinstance(kps, list) else []


def _selectors(kp: dict[str, Any]) -> list[dict[str, Any]]:
    sels = kp.get("selectors")
    return [s for s in sels if isinstance(s, dict)] if isinstance(sels, list) else []


HOOK_SECTIONS = ("kprobes", "tracepoints", "lsmhooks", "uprobes", "usdts", "fentries")  # as tetrascribe.ci reads them


def _hook_entries(doc: dict[str, Any]) -> list[tuple[str, dict[str, Any]]]:
    spec = doc.get("spec") if isinstance(doc, dict) else None
    if not isinstance(spec, dict):
        return []
    return [(section, h) for section in HOOK_SECTIONS if isinstance(spec.get(section), list)
            for h in spec[section] if isinstance(h, dict)]


def _hook_name(section: str, h: dict[str, Any]) -> str:
    name = h.get("call") or h.get("hook") or h.get("event") or h.get("symbol") or h.get("name") or "?"
    return str(name) if section == "kprobes" else f"{section[:-1]} {name}"


def _actions(doc: dict[str, Any]) -> list[str]:
    """What each enforcing action does, in words, once each, over every hook section."""
    out = []
    for section, h in _hook_entries(doc):
        where = _hook_name(section, h)
        for sel in _selectors(h):
            for key in ("matchActions", "matchReturnActions"):
                for a in sel.get(key) or []:
                    if not isinstance(a, dict):
                        continue
                    act = a.get("action")
                    if act == "Sigkill":
                        out.append(f"kills the process (Sigkill) on {where}")
                    elif act == "Override":
                        err = a.get("argError")
                        name = readback.ERRNO.get(err) if isinstance(err, int) else None
                        out.append(f"makes {where} fail with {err}" + (f" ({name})" if name else ""))
                    elif act in ("Signal", "NotifyEnforcer"):
                        out.append(f"can stop the process with the {act} action on {where} (not modeled by the verifier)")
    return list(dict.fromkeys(out))


def monitor_mode(doc: dict[str, Any]) -> bool:
    """spec.options policy-mode=monitor: Tetragon skips the enforcing actions (Tetragon docs, Enforcement Mode)."""
    return any(o["name"] == "policy-mode" and o["value"] == "monitor" for o in _options(doc))


def _override_on_security_hooks(doc: dict[str, Any]) -> list[str]:
    return sorted({str(kp.get("call")) for kp in _kprobes(doc) if str(kp.get("call", "")).startswith("security_")
                   for sel in _selectors(kp) for a in sel.get("matchActions") or [] if isinstance(a, dict) and a.get("action") == "Override"})


def _path_values(doc: dict[str, Any]) -> list[tuple[str, str, str]]:
    """(hook, operator, value) for every path-like value: file and exec arguments, and binary filters."""
    out = []
    for kp in _kprobes(doc):
        call = str(kp.get("call"))
        for sel in _selectors(kp):
            for f in sel.get("matchArgs") or []:
                if isinstance(f, dict) and call in ("security_file_permission", "security_bprm_check") and f.get("index") == 0:
                    out += [(call, str(f.get("operator")), str(v)) for v in f.get("values") or []]
            for f in sel.get("matchBinaries") or []:
                if isinstance(f, dict):
                    out += [("matchBinaries", str(f.get("operator")), str(v)) for v in f.get("values") or []]
    return out


MERGED_USR = ("/bin/", "/sbin/", "/lib/", "/lib64/")


def blind_spots(doc: dict[str, Any]) -> list[str]:
    """What the policy's hooks do not see, from the read-back's notes and the kernel loop's realism checks."""
    try:
        out = readback.notes(doc)
    except Exception:  # noqa: BLE001 - a shape the read-back does not cover still gets the checks below
        out = []
    calls = {str(kp.get("call")) for kp in _kprobes(doc)}
    if "tcp_connect" in calls:
        out.append("tcp_connect sees outgoing TCP connections only: UDP (DNS, QUIC) and incoming connections are not seen.")
    values = _path_values(doc)
    have = {v for _, _, v in values}
    short = sorted({v for _, op, v in values if v.startswith(MERGED_USR) and "/usr" + v not in have})
    if short:
        top = short[0].split("/")[1]
        out.append(f"Tetragon reports resolved paths. On images where /{top} links to /usr/{top} (most current "
                   f"distributions), {short[0]} is seen as /usr{short[0]}, so the policy misses it. List both forms "
                   "(the kernel loop measured this).")
    token = sorted({v for call, op, v in values if call == "security_file_permission" and op == "Equal" and "/serviceaccount/" in v})
    if token:
        out.append(f"An exact match on {token[0]} misses the path the kernel sees: the token is a link into a "
                   "..<timestamp> directory. Match it with Prefix and Postfix instead (the kernel loop measured this).")
    return list(dict.fromkeys(out))


def _scope(doc: dict[str, Any]) -> dict[str, Any]:
    kind = doc.get("kind")
    spec = doc.get("spec") if isinstance(doc.get("spec"), dict) else {}
    md = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
    try:
        said = readback.scope(doc)
    except Exception:  # noqa: BLE001 - a podSelector shape the read-back does not cover
        said = "a podSelector the read-back does not cover"
    return {
        "text": said,
        "namespace": md.get("namespace") if kind == "TracingPolicyNamespaced" else None,
        "pod_selector": spec.get("podSelector"),
        "host_processes": kind == "TracingPolicy" and spec.get("podSelector") is None,
        "cluster_wide": kind == "TracingPolicy",
        "dropped_namespace": md.get("namespace") if kind == "TracingPolicy" and "namespace" in md else None,
    }


def _replay(r: VerifyResult) -> dict[str, Any]:
    if not r.valid:
        return {"ran": False, "why": "the policy is not valid"}
    if r.ir is None or r.doc is None:
        return {"ran": False, "why": "the policy has more than one hook or selector, or a filter the event sampler does not "
                                     "cover, so no events were sampled for it"}
    from .data.traces import traces_for
    from .verify.simulate import simulate

    try:
        events, _ = traces_for(r.ir)
        verdicts = simulate(r.doc, events)
    except Exception as e:  # noqa: BLE001 - untrusted policy: report, never raise
        return {"ran": False, "why": f"the simulator could not replay it ({type(e).__name__}: {e})"}
    rows = []
    for e, v in zip(events, verdicts):
        obj = e.get("path") or (f"{e.get('daddr')}:{e.get('dport')}" if e["t"] == "connect" else e.get("syscall", ""))
        pod = ",".join(f"{k}={x}" for k, x in (e.get("pod_labels") or {}).items()) or "host"
        rows.append({"event": e["t"], "process": e["process"], "object": obj, "pod": pod,
                     "namespace": e.get("namespace") or "", "verdict": v})
    counts = {k: verdicts.count(k) for k in ("block", "alert", "none")}
    return {"ran": True, "events": len(rows), "counts": counts, "rows": rows[:MAX_REPLAY_ROWS],
            "basis": "Events sampled around the policy's own values (matches, near misses, benign), replayed through the "
                     "simulator of the policy language, not the kernel."}


def _ci_view(text: str) -> dict[str, Any]:
    """The repository checker's view (tetrascribe.ci), which tells a field the verifier does not model from a broken one."""
    from . import ci

    try:
        policies, loose = ci.check_text(text, "policy")
    except Exception as e:  # noqa: BLE001
        return {"status": "unknown", "findings": [f"the repository check failed ({type(e).__name__})"], "rules": []}
    findings = [f for p in policies for f in p.findings] + loose
    status = policies[0].status if policies else ("broken" if loose else "unknown")
    return {"status": status, "rules": sorted({f.rule for f in findings}),
            "findings": [f"{f.level} [{f.rule}]: {f.message}" for f in findings]}


def verify_set_aside(text: str) -> tuple[VerifyResult, dict[str, Any] | None, list[dict[str, str]]]:
    """verify_text, with spec.options set aside when present (the hook catalog does not model it).

    Returns the result for the policy without options (syntax and schema judged on the text as written), the document
    as written, and the options that were set aside.
    """
    r = verify_text(text)
    written = r.doc
    if r.doc is None or not isinstance(r.doc.get("spec"), dict) or "options" not in r.doc["spec"]:
        return r, written, []
    bare = copy.deepcopy(r.doc)
    bare["spec"].pop("options")
    r2 = verify_text(_dump(bare))
    r2.syntax_ok, r2.schema_ok = r.syntax_ok, r.schema_ok
    r2.errors["syntax"], r2.errors["schema"] = r.errors.get("syntax", []), r.errors.get("schema", [])
    return r2, written, _options(r.doc)


# spec.options that change how Tetragon attaches the hooks, not which events match or what the actions do
MATCH_NEUTRAL_OPTIONS = (KPROBE_MULTI_OPTION,)


def without_match_neutral_options(text: str) -> tuple[str, list[dict[str, str]]]:
    """The policy without spec.options, and the options removed, when every option is in MATCH_NEUTRAL_OPTIONS.

    For a behavior diff: the verifier does not model spec.options, and disable-kprobe-multi only changes the attachment.
    Text that does not parse, or has no spec.options, comes back unchanged. Raises ValueError for any other option
    (policy-mode=monitor, for one, turns blocks into reports, which a replay without it would get wrong).
    """
    try:
        doc = yaml.safe_load(strip_fence(text))
    except yaml.YAMLError:
        return text, []
    if not isinstance(doc, dict) or not isinstance(doc.get("spec"), dict) or "options" not in doc["spec"]:
        return text, []
    opts = _options(doc)
    other = [o["name"] for o in opts if o["name"] not in MATCH_NEUTRAL_OPTIONS]
    if other or not isinstance(doc["spec"]["options"], list):
        raise ValueError(f"spec.options {', '.join(other) or '(not a list)'} can change what the policy does, and the "
                         f"replay does not model it; only {', '.join(MATCH_NEUTRAL_OPTIONS)} is set aside")
    doc["spec"].pop("options")
    return _dump(doc), opts


def analyze(text: str, request: str | None = None, label: str = "policy", removed: list[str] | None = None) -> dict[str, Any]:
    """The whole report for one policy text, as plain data. Never raises on odd input."""
    body = strip_fence(text)
    out: dict[str, Any] = {"label": label, "server_fields_removed": list(removed or [])}
    if is_refusal(body):
        out.update(verdict="refusal", refusal=True, reason=body.strip().split(":", 1)[-1].strip(), name=None, kind=None)
        if request is not None:
            from .guard import guard

            out["guard"] = guard(request, text).to_dict()
        return out
    r, options_doc, set_aside = verify_set_aside(text)
    out["refusal"] = False
    doc = r.doc if isinstance(r.doc, dict) else None
    md = doc.get("metadata") if doc and isinstance(doc.get("metadata"), dict) else {}
    out["name"] = md.get("name") if doc else None
    out["kind"] = doc.get("kind") if doc else None
    out["options_set_aside"] = set_aside
    replay = _replay(r)
    out["layers"] = {
        "syntax": {"ok": r.syntax_ok, "errors": r.errors.get("syntax", [])},
        "schema": {"ok": r.schema_ok if r.parsed else None, "errors": r.errors.get("schema", [])},
        "catalog": {"ok": r.catalog_ok if r.parsed else None, "errors": r.errors.get("catalog", [])},
        "replay": replay,
        # the lint reads what the hook catalog accepts: with the catalog failing, no finding is not a pass
        "lint": {"ok": (r.lint_ok if r.catalog_ok or r.lint_findings else None) if r.parsed else None,
                 "findings": list(r.lint_findings)},
    }
    out["readback"] = readback.read_back(doc) if r.valid and doc is not None else None
    risk: dict[str, Any] = {}
    if doc is not None:
        actions = _actions(options_doc if isinstance(options_doc, dict) else doc)
        try:
            has_enforcing = policy_enforces(doc) or bool(actions)  # every entry of actions can kill, block or signal
        except Exception:  # noqa: BLE001
            has_enforcing = bool(actions)
        monitor = isinstance(options_doc, dict) and monitor_mode(options_doc)
        enforces = has_enforcing and not monitor
        scope = _scope(doc)
        risk["enforces"] = enforces
        risk["enforcing_actions_written"] = has_enforcing
        risk["monitor_mode"] = monitor
        risk["actions"] = actions
        risk["scope"] = scope
        radius = []
        if monitor and has_enforcing:
            radius.append("spec.options sets policy-mode=monitor, so Tetragon skips the enforcing actions and only reports. "
                          "The mode can also be set when the policy is loaded or at runtime with tetra.")
        if enforces and scope["host_processes"]:
            radius.append("It enforces on every node, host processes included, so a wrong match can stop node services.")
        elif enforces and scope["cluster_wide"]:
            radius.append("It enforces in every namespace that has matching pods.")
        if scope["dropped_namespace"]:
            radius.append(f"metadata.namespace {scope['dropped_namespace']} is set on a cluster-wide TracingPolicy. "
                          "Kubernetes drops it, so it limits nothing; use TracingPolicyNamespaced.")
        radius += [f"lint: {f}" for f in r.lint_findings]
        risk["blast_radius"] = radius
        load = []
        hooks = _override_on_security_hooks(doc)
        if hooks and options_doc is not None and kprobe_multi_disabled(options_doc):
            load.append({"level": "ok", "text": f"Override on {', '.join(hooks)} with spec.options {KPROBE_MULTI_OPTION} set: "
                                                "this is the setting that let such policies load in the kernel loop."})
        elif hooks:
            load.append({"level": "blocker", "text": f"Override on {', '.join(hooks)} does not load under Tetragon's default "
                                                     f"kprobe_multi attachment (measured in the kernel loop). Add spec.options: "
                                                     f"[{{name: {KPROBE_MULTI_OPTION}, value: \"1\"}}] before applying."})
        if any("Override" in a or "fail with" in a for a in risk["actions"]):
            load.append({"level": "note", "text": "Override needs a kernel built with CONFIG_BPF_KPROBE_OVERRIDE; on "
                                                  "security_ hooks, kernel 5.7 or later."})
        if set_aside:
            load.append({"level": "note", "text": "spec.options is outside what the verifier models. It was set aside and "
                                                  "the rest was checked: " + ", ".join(f"{o['name']}={o['value']}" for o in set_aside)})
        risk["load"] = load
        risk["blind_spots"] = blind_spots(doc)
    out["risk"] = risk
    if request is not None:
        from .guard import guard

        out["guard"] = guard(request, text).to_dict()
    if not r.catalog_ok and r.syntax_ok and r.schema_ok:
        out["ci"] = _ci_view(text)
    out["verdict"] = _verdict(r, out)
    return out


def _verdict(r: VerifyResult, out: dict[str, Any]) -> str:
    if not (r.syntax_ok and r.schema_ok):
        return "do-not-apply"
    if not r.catalog_ok:
        rules = set(out.get("ci", {}).get("rules", []))
        broken = out.get("ci", {}).get("status") == "broken" or "verifier-reject" in rules or "load-error" in rules
        return "not-modeled" if "not-modeled" in rules and not broken else "do-not-apply"
    blocker = any(x["level"] == "blocker" for x in out["risk"].get("load", []))
    flagged = (out.get("guard") or {}).get("status") == "flag"
    if r.lint_findings or blocker or flagged or out["risk"]["scope"].get("dropped_namespace"):
        return "review"
    return "ok"


def explain_text(text: str, request: str | None = None, live: bool = False, label: str = "input") -> dict[str, Any]:
    """Every policy in a file's text, with the skipped documents and the exit code."""
    if is_refusal(strip_fence(text)):
        parts, skipped = [{"label": label, "text": text, "removed": []}], []
    else:
        parts, skipped = split_policies(text, live=live, label=label)
    policies = [analyze(p["text"], request, p["label"], p["removed"]) for p in parts]
    if not policies:
        skipped.append(f"{label}: no TracingPolicy or TracingPolicyNamespaced found")
    return {"schema_version": SCHEMA_VERSION, "source": label, "policies": policies, "skipped": skipped,
            "exit_code": exit_code(policies, strict=False) if policies else 1}


def exit_code(policies: list[dict[str, Any]], strict: bool = False) -> int:
    bad = {"review", "do-not-apply"} | ({"not-modeled"} if strict else set())
    return 1 if any(p["verdict"] in bad for p in policies) else 0


# ---------------------------------------------------------------- output

def clean(s: Any) -> str:
    """Policy text is untrusted: control characters and bidirectional overrides become visible escapes."""
    return "".join(c if c in "\n\t" or unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp")
                   else f"\\u{{{ord(c):x}}}" for c in str(s))


def _layer_word(layer: str, d: dict[str, Any]) -> str:
    if layer == "replay":
        if not d["ran"]:
            return "not run"
        c = d["counts"]
        return f"{d['events']} events: {c['block']} block, {c['alert']} alert, {c['none']} none"
    return {True: "pass", False: "fail", None: "not run"}[d["ok"]]


def _layer_detail(layer: str, d: dict[str, Any]) -> list[str]:
    if layer == "replay":
        return [] if d["ran"] else [d["why"]]
    return d.get("errors") or d.get("findings") or []


def _enforce_word(risk: dict[str, Any]) -> str:
    if risk["monitor_mode"] and risk["enforcing_actions_written"]:
        return "no: it has enforcing actions, but policy-mode=monitor makes Tetragon skip them"
    if risk["enforces"]:
        return "yes, it " + "; it ".join(risk["actions"]) if risk["actions"] else "yes"
    return "no, it only reports"


GUARD_WORD = {"flag": "REVIEW: the policy and the request disagree", "cannot_tell": "CANNOT TELL: confirm the points below",
              "clear": "CLEAR: no mismatch found (this does not prove the policy right)", "not_checked": "NOT CHECKED"}


def to_text(rep: dict[str, Any]) -> str:
    lines: list[str] = []
    for p in rep["policies"]:
        head = f"policy {p.get('name') or '(no name)'}"
        if p.get("kind"):
            ns = (p.get("risk", {}).get("scope") or {}).get("namespace")
            head += f" ({p['kind']}" + (f", namespace {ns})" if ns else ")")
        lines += [clean(f"{head}   [{p['label']}]"), f"Verdict: {VERDICT_TEXT[p['verdict']]}"]
        if p["verdict"] == "refusal":
            lines.append(clean(f"Reason given: {p['reason']}"))
        if p.get("server_fields_removed"):
            lines.append("Removed fields the cluster adds: " + ", ".join(p["server_fields_removed"]))
        if p.get("readback"):
            lines += ["", "What it does:", clean("  " + p["readback"])]
        if "layers" in p:
            lines += ["", "Verifier:"]
            for key, title in LAYERS:
                d = p["layers"][key]
                lines.append(f"  {title:<32} {_layer_word(key, d)}")
                lines += [clean(f"      {x}") for x in _layer_detail(key, d)[:6]]
        if p.get("ci"):
            lines += ["", f"Repository check (tetrascribe.ci): {p['ci']['status']}"]
            lines += [clean(f"  {x}") for x in p["ci"]["findings"][:6]]
        risk = p.get("risk") or {}
        if risk:
            lines += ["", "Risk:"]
            enf = risk["enforces"]
            lines.append("  Enforces: " + _enforce_word(risk))
            lines.append(clean(f"  Applies: {risk['scope']['text']}"))
            lines.append("  Host processes: " + ("included" if risk["scope"]["host_processes"] else "not included"))
            for x in risk["blast_radius"]:
                lines.append(clean(f"  Blast radius: {x}"))
            for x in risk["load"]:
                lines.append(clean(f"  Load ({x['level']}): {x['text']}"))
            for x in risk["blind_spots"]:
                lines.append(clean(f"  Not seen: {x}"))
        g = p.get("guard")
        if g:
            lines += ["", f"Request guard: {GUARD_WORD.get(g['status'], g['status'])}"]
            lines += [clean(f"  [{f['severity']}] {f['code']}: {f['message']}") for f in g["findings"]]
            lines += [clean(f"  [cannot tell] {u['check']}: {u['reason']}") for u in g["unknown"]]
        lines.append("")
    lines += [clean(f"skipped: {s}") for s in rep["skipped"]]
    return "\n".join(lines).rstrip() + "\n"


def md_cell(s: Any) -> str:
    """Text that stays text in a Markdown table or paragraph, and notifies nobody."""
    s = re.sub(r"([\\`*_\[\]<>|~#])", r"\\\1", clean(s).replace("&", "&amp;").replace("\n", " "))
    return s.replace("@", "&#64;")


def to_markdown(rep: dict[str, Any]) -> str:
    out: list[str] = []
    for p in rep["policies"]:
        out += [f"### {md_cell(p.get('name') or p['label'])}: {p['verdict']}", "", md_cell(VERDICT_TEXT[p["verdict"]]), ""]
        if p["verdict"] == "refusal":
            out += [f"Reason given: {md_cell(p['reason'])}", ""]
        if p.get("readback"):
            out += [f"**What it does:** {md_cell(p['readback'])}", ""]
        if "layers" in p:
            out += ["| layer | result | detail |", "|---|---|---|"]
            for key, title in LAYERS:
                d = p["layers"][key]
                out.append(f"| {title} | {md_cell(_layer_word(key, d))} | {md_cell('; '.join(_layer_detail(key, d)[:4]))} |")
            out.append("")
        risk = p.get("risk") or {}
        if risk:
            out.append("**Risk**")
            out.append("")
            out.append("- Enforces: " + md_cell(_enforce_word(risk)))
            out.append(f"- Applies: {md_cell(risk['scope']['text'])}")
            out.append("- Host processes: " + ("included" if risk["scope"]["host_processes"] else "not included"))
            out += [f"- Blast radius: {md_cell(x)}" for x in risk["blast_radius"]]
            out += [f"- Load ({x['level']}): {md_cell(x['text'])}" for x in risk["load"]]
            out += [f"- Not seen: {md_cell(x)}" for x in risk["blind_spots"]]
            out.append("")
        g = p.get("guard")
        if g:
            out += [f"**Request guard:** {md_cell(GUARD_WORD.get(g['status'], g['status']))}", ""]
            out += [f"- {f['severity']} {f['code']}: {md_cell(f['message'])}" for f in g["findings"]]
            out += [f"- cannot tell, {u['check']}: {md_cell(u['reason'])}" for u in g["unknown"]]
            out.append("")
    out += [f"- skipped: {md_cell(s)}" for s in rep["skipped"]]
    return "\n".join(out).rstrip() + "\n"


def _json_safe(rep: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(rep, default=str))


def render(rep: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(_json_safe(rep), indent=2, ensure_ascii=False) + "\n"
    return to_markdown(rep) if fmt == "markdown" else to_text(rep)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tetrascribe-explain", description="Explain a TracingPolicy: read-back, every verifier "
                                "layer, risk summary and, with --request, the request guard. No model, no network.",
                                epilog="Exit codes: 0 ok, refusal or not modeled; 1 needs review or must not be applied; "
                                       "2 the input could not be read.")
    p.add_argument("file", help="policy YAML file, or - for standard input")
    p.add_argument("--request", "-r", help="the request the policy was written for (or @file); runs the request guard")
    p.add_argument("--format", "-o", choices=("text", "markdown", "json"), default="text")
    p.add_argument("--live", action="store_true", help="the input is kubectl get -o yaml output: drop the fields the cluster adds")
    p.add_argument("--strict", action="store_true", help="exit 1 also for policies the verifier does not model")
    p.add_argument("--label", help="name to show for the input instead of the file name")
    a = p.parse_args(argv)
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="backslashreplace")
    try:
        text = read_text(a.file, MAX_LIVE_INPUT_BYTES if a.live else MAX_INPUT_BYTES)
        request = None
        if a.request is not None:
            request = read_text(a.request[1:]) if a.request.startswith("@") else a.request
    except InputError as e:
        print(f"tetrascribe-explain: {clean(e)}", file=sys.stderr)
        return 2
    rep = explain_text(text, request, live=a.live, label=a.label or ("standard input" if a.file == "-" else a.file))
    if rep["policies"]:
        rep["exit_code"] = exit_code(rep["policies"], strict=a.strict)
    sys.stdout.write(render(rep, a.format))
    return rep["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
