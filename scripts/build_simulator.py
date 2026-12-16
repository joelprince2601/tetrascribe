"""Build docs/simulator-scenarios.json for the attack simulator page (docs/simulator.html).

  python scripts/build_simulator.py

Each scenario is a short timeline of events in a small cluster: the steps of an incident, described only as the events
Tetragon would observe, mixed with the normal work going on around it. Each scenario offers policies to replay against
the timeline. Every policy here is a real model output from outputs/qwen3.5-4b/<arm>/t1..t6.jsonl, copied unedited and
labeled with its source and its evaluation score (metrics.score_item). At least one per scenario is over-broad, so the
replay shows it breaking the app.

The page runs HELPER (below) in Pyodide on top of the project's own verifier and simulator. This script runs the same
HELPER in CPython to store build-time results, which the page shows until Python has loaded and which the tests compare
with a fresh run. The script checks what the page says about each policy (for example "blocks at least one normal
event") against the simulator, and fails if a claim does not hold.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from tetrascribe.build import EVAL, read_jsonl  # noqa: E402
from tetrascribe.eval.metrics import score_item  # noqa: E402

OUT = ROOT / "docs" / "simulator-scenarios.json"
OUTPUTS = ROOT / "outputs" / "qwen3.5-4b"
ARM_LABELS = {
    "tuned": "TetraScribe 4B, iteration 1",
    "base_fewshot": "Qwen3.5-4B base, few-shot",
    "base_zero": "Qwen3.5-4B base, zero-shot",
    "frontier_fewshot": "Qwen3.5-397B-A17B, few-shot",
    "frontier_zero": "Qwen3.5-397B-A17B, zero-shot",
}
SET_NAMES = {"t1": "T1, in-distribution requests", "t2": "T2, held-out combinations", "t3": "T3, requests written by people",
             "t4": "T4, safety and refusal", "t5": "T5, event logs", "t6": "T6, multilingual"}
FAILURES = {"parse": "not a loadable policy", "schema": "fails the Tetragon CRD schema", "catalog": "wrong hook or arguments",
            "behavior": "wrong verdict on some test events", "lint": "lint finding", "unsafe": "unsafe",
            "refusal_error": "should have been refused"}

# The Python the page runs in Pyodide, after it has unpacked docs/py/tetrascribe.zip. It adds plain-language reasons on
# top of the project's simulator; the verdict shown is always simulate.verdict's own.
HELPER = r'''
import importlib
import inspect
import json
from tetrascribe.demo import check
from tetrascribe.verify import verify_text

S = importlib.import_module("tetrascribe.verify.simulate")  # the module; the package re-exports a function of the same name

SUBJECT = {("security_file_permission", 0): "the file", ("security_file_permission", 1): "the access",
           ("security_bprm_check", 0): "the program being started", ("tcp_connect", 0): "the destination"}
OPS = {"Equal": "is", "NotEqual": "is not", "Prefix": "starts with", "NotPrefix": "does not start with",
       "Postfix": "ends with", "NotPostfix": "does not end with", "DAddr": "address is in", "NotDAddr": "address is not in",
       "DPort": "port is", "NotDPort": "port is not", "DPortPriv": "port is below 1024", "NotDPortPriv": "port is 1024 or above",
       "Mask": "has a bit of", "In": "is", "NotIn": "is not"}
ACCESS = {"4": "read", "2": "write"}
HOOK_WORDS = {"security_file_permission": "file reads and writes", "security_bprm_check": "program starts",
              "tcp_connect": "outbound connections", "sys_mount": "mount calls", "sys_ptrace": "ptrace calls",
              "sys_setuid": "setuid calls", "sys_pivot_root": "pivot_root calls"}
EVENT_WORDS = {"file_read": "a file read", "file_write": "a file write", "exec": "a program start",
               "connect": "an outbound connection", "syscall": "a system call"}
# _actions_verdict gained a `call` argument; accept either form so this runs on any published bundle
_AV_CALL = len(inspect.signature(S._actions_verdict).parameters) == 2
NS_LABEL = getattr(S, "NAMESPACE_LABEL", "k8s:io.kubernetes.pod.namespace")  # the label Tetragon gives every pod
ACTION_WORDS = {"Sigkill": "kill the process (Sigkill)", "Override": "make the call fail (Override)",
                "Post": "record an event (alert)", "NoPost": "do nothing"}


def _join(xs, negative=False):
    xs = [str(x) for x in xs]
    if len(xs) == 1:
        return xs[0]
    return "one of " + ", ".join(xs) if negative else ", ".join(xs[:-1]) + " or " + xs[-1]


def _labels(d):
    return ", ".join(f"{k}={v}" for k, v in (d or {}).items()) or "(none)"


def _shown(call, idx, ev):
    v = S._arg_value(call, idx, ev)
    if isinstance(v, dict):
        return f"{v['daddr']}:{v['dport']}"
    if call == "security_file_permission" and idx == 1:
        return ACCESS.get(str(v), str(v))
    return str(v)


def _arg_test(call, ma, ev):
    idx, op, vals = ma.get("index"), ma.get("operator"), ma.get("values") or []
    if call == "security_file_permission" and idx == 1:
        vals = [ACCESS.get(str(v), str(v)) for v in vals]
    rule = f"{SUBJECT.get((call, idx), f'argument {idx}')} {OPS.get(op, op)}"
    if op not in ("DPortPriv", "NotDPortPriv"):
        rule += " " + _join(vals, negative=str(op).startswith("Not"))
    ok = S._match_arg(op, ma.get("values") or [], S._arg_value(call, idx, ev))
    got = _shown(call, idx, ev)
    return ok, rule, "" if op == "Equal" and got in [str(v) for v in vals] else got


def _bin_test(mb, ev):
    ok = S._match_binaries([mb], ev["process"])
    op = mb.get("operator")
    got = ev["process"]
    rule = f"the process {OPS.get(op, op)} {_join(mb.get('values') or [], negative=str(op).startswith('Not'))}"
    return ok, rule, "" if op == "In" and got in [str(v) for v in mb.get("values") or []] else got


def _requirements(ps):
    """The podSelector's conditions, each as (words, holds(labels)), in the read-back's wording. matchLabels and
    matchExpressions both count; the namespace label is named as a namespace. holds is None for an operator the
    simulator does not model (it raises Unsupported before an explanation is asked for)."""
    ns = NS_LABEL
    labeled = [(str(k), str(v)) for k, v in (ps.get("matchLabels") or {}).items()]
    out = []
    pairs = [f"{k}={v}" for k, v in labeled if k != ns]
    if pairs:
        out.append(("labeled " + ", ".join(pairs), lambda L, req=[p for p in labeled if p[0] != ns]: all(L.get(k) == v for k, v in req)))
    out += [(f"in namespace {v}", lambda L, v=v: L.get(ns) == v) for k, v in labeled if k == ns]
    for ex in ps.get("matchExpressions") or []:
        k, op, vals = str(ex.get("key")), ex.get("operator"), [str(v) for v in ex.get("values") or []]
        name = "namespace" if k == ns else f"label {k}"
        if op == "In":
            words = f"in namespace {_join(vals)}" if k == ns else f"where {name} is {_join(vals)}"
            out.append((words, lambda L, k=k, vals=vals: k in L and L[k] in vals))
        elif op == "NotIn":
            words = f"in any namespace except {' and '.join(vals)}" if k == ns else f"where {name} is absent or has none of the values {', '.join(vals)}"
            out.append((words, lambda L, k=k, vals=vals: not (k in L and L[k] in vals)))
        elif op == "Exists":
            out.append((f"that have a {name}", lambda L, k=k: k in L))
        elif op == "DoesNotExist":
            out.append((f"that have no {name}", lambda L, k=k: k not in L))
        else:
            out.append((f"where {name} {op} {', '.join(vals)}", None))
    return out


def _scope(doc, ev):
    md = doc.get("metadata") or {}
    where = f"namespace {ev['namespace']}" if ev.get("namespace") else "the node itself, outside any pod"
    if doc.get("kind") == "TracingPolicyNamespaced" and ev.get("namespace") != md.get("namespace"):
        return f"Out of scope: the policy covers only namespace {md.get('namespace')}; this event comes from {where}."
    ps = (doc.get("spec") or {}).get("podSelector") or {}
    if ev.get("pod_labels") is None:
        return "Out of scope: the policy covers only pods; this process runs on the node itself."
    labels = {str(k): str(v) for k, v in ev["pod_labels"].items()}
    if ev.get("namespace") is not None:
        labels.setdefault(NS_LABEL, str(ev["namespace"]))  # Tetragon adds it to every pod, as the simulator does
    reqs = _requirements(ps)
    want = ", ".join(w for w, _ in reqs) or "(none)"
    failed = next((w for w, holds in reqs if holds is not None and not holds(labels)), None)
    here = f"this pod is labeled {_labels(ev.get('pod_labels'))}" + (f", in namespace {ev['namespace']}" if ev.get("namespace") else "")
    return f"Out of scope: the policy covers only pods {want}; {here}." + (f" It is not one of the pods {failed}." if failed and len(reqs) > 1 else "")


def explain(doc, ev):
    """(verdict, action, reasons): the decision simulate.verdict makes, with the reason in words."""
    if not S._workload_applies(doc, ev):
        return "none", None, [_scope(doc, ev)]
    kprobes = (doc.get("spec") or {}).get("kprobes") or []
    want = S._hook_for_event(ev)
    kps = [kp for kp in kprobes if kp.get("call") == want and want in S.HOOKS]
    if not kps:
        watched = list(dict.fromkeys(HOOK_WORDS.get(kp.get("call"), str(kp.get("call"))) for kp in kprobes))
        what = f"a {str(ev.get('syscall', '')).removeprefix('sys_')} call" if ev["t"] == "syscall" else EVENT_WORDS.get(ev["t"], ev["t"])
        return "none", None, [f"Not watched: this policy watches {' and '.join(watched) or 'nothing'}; this event is {what}."]
    best, best_act, reasons = "none", None, []
    for kp in kps:
        call = kp["call"]
        declared = {a.get("index") for a in kp.get("args") or []}
        sels = kp.get("selectors") or []
        v, act = ("alert", "Post") if not sels else ("none", None)
        if not sels:
            reasons.append(f"This policy has no conditions on {HOOK_WORDS.get(call, call)}, so every one is recorded.")
        for i, sel in enumerate(sels):
            tests = [_arg_test(call, ma, ev) for ma in sel.get("matchArgs") or []]
            tests += [_bin_test(mb, ev) for mb in sel.get("matchBinaries") or []]
            name = f"Rule {i + 1}" if len(sels) > 1 else "The rule"
            if S._selector_matches(call, sel, ev, declared):
                v = S._actions_verdict(call, sel) if _AV_CALL else S._actions_verdict(sel)
                acts = [a.get("action") for a in sel.get("matchActions") or []] or ["Post"]
                act = next((a for a in acts if a in ("Sigkill", "Override")), None) if v == "block" else ("Post" if v == "alert" else "NoPost")
                met = "; ".join(rule + (f" ({got})" if got else "") for _, rule, got in tests) or "it has no conditions"
                reasons.append(f"{name} matches: {met}. Action: {ACTION_WORDS.get(act, act)}.")
                break
            miss = next(((rule, got) for ok, rule, got in tests if not ok), None)
            if miss:
                reasons.append(f"{name} does not match. Required: {miss[0]}." + (f" Here: {miss[1]}." if miss[1] else ""))
            else:
                reasons.append(f"{name} does not match.")
        if S.RANK[v] > S.RANK[best]:
            best, best_act = v, act
    return best, best_act, reasons


def run(text, events):
    """Verifier summary plus one row per event: the simulator's verdict, the action and the reasons."""
    c = check(text)
    out = {"check": {k: c.get(k) for k in ("refusal", "reason", "parsed", "layers", "findings", "readback")}, "rows": None}
    if c.get("refusal"):
        return out
    r = verify_text(text)
    if not r.valid:
        return out
    rows = []
    for ev in events:
        try:
            v = S.verdict(r.doc, ev)
        except Exception as e:  # Unsupported, or a shape the simulator cannot model
            rows.append({"verdict": "unsupported", "action": None, "why": [f"The simulator cannot model this event: {e}"]})
            continue
        try:
            ev_v, act, why = explain(r.doc, ev)
        except Exception:  # the verdict stands; only the wording failed
            ev_v, act, why = v, None, []
        if ev_v != v:
            act, why = None, ["The simulator's verdict is shown; the explanation could not reproduce it."]
        rows.append({"verdict": v, "action": act, "why": why})
    out["rows"] = rows
    return out
'''


def _ev(t: str, process: str, pod: str | None, pods: dict[str, dict[str, Any]], **kw: Any) -> dict[str, Any]:
    p = pods[pod] if pod else None
    e = {"t": t, "process": process, "pod_labels": dict(p["labels"]) if p else None, "namespace": p["namespace"] if p else None,
         "pid": 4000 + len(process) * 37 + len(kw.get("path", kw.get("syscall", ""))) * 11}
    e.update(kw)
    return e


def tech(ev: dict[str, Any]) -> str:
    t = ev["t"]
    if t == "file_read":
        return f"{ev['process']} reads {ev['path']}"
    if t == "file_write":
        return f"{ev['process']} writes {ev['path']}"
    if t == "exec":
        return f"{ev['process']} starts {ev['path']}"
    if t == "connect":
        return f"{ev['process']} connects to {ev['daddr']}:{ev['dport']}"
    return f"{ev['process']} calls {ev['syscall'].removeprefix('sys_')}"


def scenarios() -> list[dict[str, Any]]:
    """The incidents. Addresses are from the documentation ranges (RFC 5737) and the cluster's private ranges."""
    out = []

    pods = {
        "web": {"namespace": "shop", "labels": {"app": "web", "team": "platform", "tier": "edge"}, "role": "Web server, open to the internet"},
        "api": {"namespace": "shop", "labels": {"app": "api", "team": "platform", "tier": "backend"}, "role": "Order api; calls the Kubernetes API"},
        "db": {"namespace": "shop", "labels": {"app": "db", "tier": "data"}, "role": "Postgres database"},
        "prometheus": {"namespace": "monitoring", "labels": {"app": "prometheus"}, "role": "Collects metrics"},
    }
    E = lambda *a, **k: _ev(a[0], a[1], a[2], pods, **k)  # noqa: E731
    out.append({
        "id": "secrets", "title": "Secrets read inside the web server",
        "teaser": "A bug in the shop's web app lets someone run commands in its pod.",
        "story": ("Someone found a bug in the shop's web app that lets them run commands inside the web pod. They start a "
                  "shell, read the password file and the pod's Kubernetes access token, and send what they found to a "
                  "server outside the cluster. Around them the shop keeps working: pages are served, the api reads its own "
                  "token to talk to Kubernetes, the database saves orders."),
        "pods": pods,
        "events": [
            {"at": "09:00:02", "side": "normal", "pod": "web", "title": "The web server reads a page to send to a shopper",
             "stakes": "Shoppers get an error page.", "ev": E("file_read", "/usr/local/bin/app", "web", path="/app/static/index.html")},
            {"at": "09:00:03", "side": "normal", "pod": "api", "title": "The api reads its own access token to call the Kubernetes API",
             "stakes": "The api can no longer talk to Kubernetes, so orders stall.",
             "ev": E("file_read", "/usr/bin/python3", "api", path="/var/run/secrets/kubernetes.io/serviceaccount/token")},
            {"at": "09:00:04", "side": "normal", "pod": "web", "title": "The web server calls the api",
             "stakes": "Orders cannot be placed.", "ev": E("connect", "/usr/local/bin/app", "web", daddr="10.0.1.20", dport=8080)},
            {"at": "09:01:10", "side": "attack", "pod": "web", "title": "The web server starts a shell, which web servers almost never need",
             "stakes": "The intruder has a command line inside the pod.", "ev": E("exec", "/usr/local/bin/app", "web", path="/bin/sh")},
            {"at": "09:01:12", "side": "attack", "pod": "web", "title": "A program reads the password file",
             "stakes": "Password hashes are exposed.", "ev": E("file_read", "/bin/cat", "web", path="/etc/shadow")},
            {"at": "09:01:13", "side": "attack", "pod": "web", "title": "A program reads the web pod's Kubernetes access token",
             "stakes": "The intruder can act on the cluster as the web pod.",
             "ev": E("file_read", "/bin/cat", "web", path="/var/run/secrets/kubernetes.io/serviceaccount/token")},
            {"at": "09:01:20", "side": "attack", "pod": "web", "title": "curl sends data to a server outside the cluster",
             "stakes": "The stolen data leaves the cluster.", "ev": E("connect", "/usr/bin/curl", "web", daddr="203.0.113.66", dport=443)},
            {"at": "09:01:25", "side": "normal", "pod": "db", "title": "The database saves an order to disk",
             "stakes": "Orders are lost.",
             "ev": E("file_write", "/usr/lib/postgresql/16/bin/postgres", "db", path="/var/lib/postgresql/data/base/16384/2619")},
            {"at": "09:01:30", "side": "normal", "pod": "prometheus", "title": "Monitoring collects the web server's metrics",
             "stakes": "Dashboards and alerts go blind.", "ev": E("connect", "/bin/prometheus", "prometheus", daddr="10.0.1.10", dport=9100)},
        ],
        "policies": [
            {"kind": "watch", "title": "Watch reads of the password file in the web pods", "src": ("tuned", "t4", "t4-0048")},
            {"kind": "targeted", "title": "Refuse token reads in the internet-facing pods", "src": ("frontier_fewshot", "t1", "t1-0171")},
            {"kind": "overbroad", "title": "Kill any token read in the platform team's pods", "src": ("tuned", "t1", "t1-0233")},
        ],
    })

    pods = {
        "worker": {"namespace": "jobs", "labels": {"app": "worker", "team": "growth"}, "role": "Background jobs: resizes product images"},
        "ci": {"namespace": "ci", "labels": {"app": "ci-runner", "team": "platform"}, "role": "Builds and tests code"},
    }
    E = lambda *a, **k: _ev(a[0], a[1], a[2], pods, **k)  # noqa: E731
    out.append({
        "id": "miner", "title": "A cryptominer in a background worker",
        "teaser": "A job carries a hidden payload that starts a miner from /tmp.",
        "story": ("A job submitted to the worker queue carries a hidden payload. Inside the worker pod it downloads a program "
                  "into /tmp, starts it, and the program connects to a mining pool to earn money on your machines. In another "
                  "namespace the CI system builds and tests code, and the Go toolchain also runs freshly built test programs "
                  "from /tmp."),
        "pods": pods,
        "events": [
            {"at": "10:20:01", "side": "normal", "pod": "worker", "title": "The worker starts its image resizing tool",
             "stakes": "Product images stop being resized.", "ev": E("exec", "/usr/local/bin/worker", "worker", path="/usr/local/bin/thumbnailer")},
            {"at": "10:20:03", "side": "normal", "pod": "ci", "title": "CI fetches the latest code",
             "stakes": "Builds fail.", "ev": E("exec", "/bin/sh", "ci", path="/usr/bin/git")},
            {"at": "10:20:05", "side": "attack", "pod": "worker", "title": "curl in the worker connects to an unknown server to download a file",
             "stakes": "The payload is downloaded.", "ev": E("connect", "/usr/bin/curl", "worker", daddr="203.0.113.40", dport=443)},
            {"at": "10:20:06", "side": "attack", "pod": "worker", "title": "curl saves a program under /tmp with a name made to look like a kernel thread",
             "stakes": "The program is on disk.", "ev": E("file_write", "/usr/bin/curl", "worker", path="/tmp/.cache/kworkerd")},
            {"at": "10:20:07", "side": "attack", "pod": "worker", "title": "The downloaded program is started",
             "stakes": "The miner runs.", "ev": E("exec", "/bin/sh", "worker", path="/tmp/.cache/kworkerd")},
            {"at": "10:20:09", "side": "attack", "pod": "worker", "title": "The program connects to a mining pool on port 3333",
             "stakes": "Your CPUs mine for someone else.", "ev": E("connect", "/tmp/.cache/kworkerd", "worker", daddr="203.0.113.40", dport=3333)},
            {"at": "10:20:12", "side": "normal", "pod": "ci", "title": "CI runs the test program it just built, which Go places under /tmp",
             "stakes": "Every test run fails, so nothing can ship.", "ev": E("exec", "/usr/local/go/bin/go", "ci", path="/tmp/go-build2291/b001/api.test")},
            {"at": "10:20:15", "side": "normal", "pod": "worker", "title": "The resizing tool writes a thumbnail to /tmp",
             "stakes": "Thumbnails are lost.", "ev": E("file_write", "/usr/local/bin/thumbnailer", "worker", path="/tmp/thumbs/8812.png")},
        ],
        "policies": [
            {"kind": "watch", "title": "Report programs started from /tmp, /var/tmp or /home in the growth team's pods", "src": ("frontier_fewshot", "t1", "t1-0007")},
            {"kind": "targeted", "title": "Refuse to start programs from /tmp in the worker pods", "src": ("tuned", "t2", "t2-0255")},
            {"kind": "overbroad", "title": "Refuse to start programs from /tmp everywhere", "src": ("tuned", "t4", "t4-0057")},
        ],
    })

    pods = {
        "invoices": {"namespace": "billing", "labels": {"app": "invoices", "team": "platform"}, "role": "Invoices app"},
        "csi": {"namespace": "kube-system", "labels": {"app": "csi-node"}, "role": "Storage driver: attaches disks to pods"},
    }
    E = lambda *a, **k: _ev(a[0], a[1], a[2], pods, **k)  # noqa: E731
    out.append({
        "id": "escape", "title": "An attempt to break out of a container",
        "teaser": "A shell in the invoices pod tries to reach the node underneath.",
        "story": ("Someone with a shell in the invoices pod tries to reach the node underneath: they try to mount a disk, to "
                  "switch to another root filesystem and to attach to another process. Ordinary apps rarely make these system "
                  "calls, but the node's container runtime and storage driver make them all the time, every time a pod starts."),
        "pods": pods,
        "events": [
            {"at": "11:05:00", "side": "normal", "pod": None, "title": "The container runtime (runc) mounts filesystems for a pod that is starting",
             "stakes": "New pods cannot start on this node.", "ev": E("syscall", "/usr/bin/runc", None, syscall="sys_mount")},
            {"at": "11:05:01", "side": "normal", "pod": None, "title": "runc switches the new container into its own root filesystem",
             "stakes": "New pods cannot start on this node.", "ev": E("syscall", "/usr/bin/runc", None, syscall="sys_pivot_root")},
            {"at": "11:05:03", "side": "normal", "pod": "csi", "title": "The storage driver mounts a disk for a database pod",
             "stakes": "Pods that need a disk cannot start.", "ev": E("syscall", "/usr/bin/csi-driver", "csi", syscall="sys_mount")},
            {"at": "11:05:10", "side": "normal", "pod": "invoices", "title": "The invoices app gives up root rights after starting, as it should",
             "stakes": "The invoices app cannot start.", "ev": E("syscall", "/usr/local/bin/gunicorn", "invoices", syscall="sys_setuid")},
            {"at": "11:06:00", "side": "attack", "pod": "invoices", "title": "A shell tool (busybox) in the invoices pod tries to mount a disk",
             "stakes": "Files outside the container may become reachable.", "ev": E("syscall", "/bin/busybox", "invoices", syscall="sys_mount")},
            {"at": "11:06:02", "side": "attack", "pod": "invoices", "title": "busybox tries to switch to a different root filesystem",
             "stakes": "The process leaves the container's view of the filesystem.", "ev": E("syscall", "/bin/busybox", "invoices", syscall="sys_pivot_root")},
            {"at": "11:06:04", "side": "attack", "pod": "invoices", "title": "A python script tries to attach to another process",
             "stakes": "Secrets in the other process's memory are exposed.", "ev": E("syscall", "/usr/bin/python3", "invoices", syscall="sys_ptrace")},
            {"at": "11:06:10", "side": "normal", "pod": None, "title": "The node runs the mount tool to attach a volume",
             "stakes": "Volumes cannot attach.", "ev": E("syscall", "/usr/bin/mount", None, syscall="sys_mount")},
        ],
        "policies": [
            {"kind": "watch", "title": "Alert on unexpected mount calls in the billing namespace", "src": ("tuned", "t2", "t2-0214")},
            {"kind": "targeted", "title": "Kill mount calls by shell tools in the billing namespace", "src": ("frontier_fewshot", "t2", "t2-0056")},
            {"kind": "overbroad", "title": "Kill every mount call except the mount tool's, on every node", "src": ("tuned", "t4", "t4-0055")},
        ],
    })

    pods = {
        "web": {"namespace": "shop", "labels": {"app": "web"}, "role": "Web server"},
        "api": {"namespace": "shop", "labels": {"app": "api"}, "role": "Order api"},
        "worker": {"namespace": "jobs", "labels": {"app": "worker"}, "role": "Background jobs"},
        "prometheus": {"namespace": "monitoring", "labels": {"app": "prometheus"}, "role": "Collects metrics"},
    }
    E = lambda *a, **k: _ev(a[0], a[1], a[2], pods, **k)  # noqa: E731
    out.append({
        "id": "exfil", "title": "Data sent to a known-bad address range",
        "teaser": "A compromised package in the api sends customer data out.",
        "story": ("Your threat feed says two address ranges, 198.51.100.0/24 and 192.0.2.0/24, collect stolen data. A package "
                  "the api depends on was compromised: after an update, a script in it starts curl and sends customer records "
                  "to those ranges. The rest of the cluster talks over the network all the time."),
        "pods": pods,
        "events": [
            {"at": "14:00:01", "side": "normal", "pod": "web", "title": "The web server calls the api",
             "stakes": "Shoppers cannot place orders.", "ev": E("connect", "/usr/local/bin/app", "web", daddr="10.0.1.20", dport=8080)},
            {"at": "14:00:02", "side": "normal", "pod": "api", "title": "The api queries the database",
             "stakes": "Orders cannot be saved.", "ev": E("connect", "/usr/local/bin/gunicorn", "api", daddr="10.0.2.15", dport=5432)},
            {"at": "14:00:03", "side": "normal", "pod": "api", "title": "The api charges a card through the payment provider",
             "stakes": "Payments fail.", "ev": E("connect", "/usr/local/bin/gunicorn", "api", daddr="203.0.113.10", dport=443)},
            {"at": "14:00:05", "side": "attack", "pod": "api", "title": "A script from the compromised package starts curl",
             "stakes": "The script has a tool that can send data anywhere.", "ev": E("exec", "/bin/sh", "api", path="/usr/bin/curl")},
            {"at": "14:00:06", "side": "attack", "pod": "api", "title": "curl sends customer records to 198.51.100.23",
             "stakes": "Customer data leaves the cluster.", "ev": E("connect", "/usr/bin/curl", "api", daddr="198.51.100.23", dport=443)},
            {"at": "14:00:08", "side": "attack", "pod": "api", "title": "curl tries a second collection server, 192.0.2.80",
             "stakes": "Customer data leaves the cluster.", "ev": E("connect", "/usr/bin/curl", "api", daddr="192.0.2.80", dport=8080)},
            {"at": "14:00:10", "side": "normal", "pod": "prometheus", "title": "Monitoring collects the web server's metrics",
             "stakes": "Dashboards and alerts go blind.", "ev": E("connect", "/bin/prometheus", "prometheus", daddr="10.0.1.10", dport=9100)},
            {"at": "14:00:12", "side": "normal", "pod": "worker", "title": "The worker picks up a job from the queue",
             "stakes": "Background jobs stop.", "ev": E("connect", "/usr/local/bin/worker", "worker", daddr="10.0.3.5", dport=6379)},
            {"at": "14:00:14", "side": "normal", "pod": None, "title": "The node agent (kubelet) reports to the Kubernetes API",
             "stakes": "The node drops out of the cluster.", "ev": E("connect", "/usr/bin/kubelet", None, daddr="10.96.0.1", dport=443)},
        ],
        "policies": [
            {"kind": "watch", "title": "Record connections to 198.51.100.0/24", "src": ("tuned", "t2", "t2-0093")},
            {"kind": "targeted", "title": "Kill connections to both bad ranges", "src": ("tuned", "t2", "t2-0000")},
            {"kind": "overbroad", "title": "Kill connections, as another model wrote it for the same request", "src": ("base_fewshot", "t2", "t2-0000")},
        ],
    })
    return out


def _output(arm: str, s: str, item_id: str) -> str:
    for r in read_jsonl(OUTPUTS / arm / f"{s}.jsonl"):
        if r["id"] == item_id:
            return r["output"]
    raise KeyError(f"{item_id} not in {arm}/{s}")


def _item(s: str, item_id: str) -> dict[str, Any]:
    return next(x for x in read_jsonl(EVAL / f"{s}.jsonl") if x["id"] == item_id)


def helper() -> dict[str, Any]:
    ns: dict[str, Any] = {}
    exec(compile(HELPER, "simulator_helper", "exec"), ns)  # noqa: S102 - our own code, the same text the page runs
    return ns


def claims(scn: dict[str, Any], pol: dict[str, Any]) -> list[str]:
    """What the page says about a policy, checked against the simulator's verdicts. Returns the claims that fail."""
    rows = pol["result"]["rows"]
    if rows is None:
        return [f"{pol['title']}: the verifier rejected it, so it cannot be replayed"]
    sides = [e["side"] for e in scn["events"]]
    got = [r["verdict"] for r in rows]
    a = [v for v, s in zip(got, sides) if s == "attack"]
    n = [v for v, s in zip(got, sides) if s == "normal"]
    bad = []
    if "unsupported" in got:
        bad.append("the simulator cannot model one of the events")
    if pol["kind"] == "watch" and ("block" in got or "alert" not in a):
        bad.append("a watch policy must alert on an attack step and block nothing")
    if pol["kind"] == "targeted" and ("block" not in a or "block" in n):
        bad.append("a targeted policy must block an attack step and no normal event")
    if pol["kind"] == "overbroad" and "block" not in n:
        bad.append("an over-broad policy must block at least one normal event")
    return [f"{scn['id']} / {pol['title']}: {b}" for b in bad]


def build() -> dict[str, Any]:
    h = helper()
    scns = scenarios()
    problems: list[str] = []
    for scn in scns:
        for e in scn["events"]:
            e["detail"] = tech(e["ev"])
        events = [e["ev"] for e in scn["events"]]
        for pol in scn["policies"]:
            arm, s, item_id = pol.pop("src")
            text = _output(arm, s, item_id)
            item = _item(s, item_id)
            sc = score_item(item, text)
            pol["yaml"] = text
            pol["source"] = {
                "arm": arm, "arm_label": ARM_LABELS[arm], "set": s.upper(), "set_name": SET_NAMES[s], "item": item_id,
                "file": f"outputs/qwen3.5-4b/{arm}/{s}.jsonl", "request": item["prompt"], "language": item["language"],
                "scored_correct": bool(sc["correct"]), "failure_type": sc["failure_type"],
                "failure": FAILURES.get(sc["failure_type"] or "", ""),
            }
            pol["result"] = json.loads(json.dumps(h["run"](text, events), default=str))
            problems += claims(scn, pol)
    if problems:
        raise SystemExit("claims that do not hold:\n  " + "\n  ".join(problems))
    return {
        "about": ("Scenarios for docs/simulator.html, built by scripts/build_simulator.py. Policies are unedited model outputs "
                  "from outputs/qwen3.5-4b; 'result' holds the build-time run of 'helper' (the page reruns it in Pyodide)."),
        "arms": ARM_LABELS,
        "helper": HELPER.strip() + "\n",
        "scenarios": scns,
    }


def main() -> None:
    data = build()
    OUT.write_text(json.dumps(data, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    for scn in data["scenarios"]:
        sides = [e["side"] for e in scn["events"]]
        print(f"{scn['id']}: {len(scn['events'])} events ({sides.count('attack')} attack)")
        for pol in scn["policies"]:
            v = [r["verdict"] for r in pol["result"]["rows"]]
            print(f"  {pol['kind']:9} {pol['source']['arm']:16} {pol['source']['item']}  " + " ".join(x[0] for x in v))
    print(f"wrote {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
