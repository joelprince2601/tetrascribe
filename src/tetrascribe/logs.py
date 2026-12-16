"""Turn Tetragon's JSON events into the compact event log TetraScribe takes as a request, and optionally ask the model.

  tetra getevents -o json > events.json        # or: kubectl logs -n kube-system ds/tetragon -c export-stdout
  tetrascribe-from-logs events.json                                   # list the events, pick one, print the log
  tetrascribe-from-logs events.json --pick 4 --goal block
  tetrascribe-from-logs events.json --server http://127.0.0.1:8080/v1 # ask the model, then verify and guard its answer

Input: one JSON object per line (what tetra getevents -o json and the export-stdout container print), a JSON array of
them, or one object. Field names follow Tetragon's events (docs/concepts/events.md in the pinned v1.8.0 tree, and the
raw events recorded in release/kernel_loop.json):
  process_exec     process.binary, process.arguments, parent.binary, process.pod.namespace, process.pod.pod_labels
  process_kprobe   function_name, policy_name, action, process (as above) and args:
                     security_file_permission  file_arg.path, then int_arg (MAY_WRITE 2 = write, MAY_READ 4 = read)
                     security_bprm_check       linux_binprm_arg.path (the executed binary; process is the caller)
                     tcp_connect               sock_arg.daddr, sock_arg.dport
                     sys_mount, sys_ptrace, sys_setuid, sys_pivot_root   (also with an __x64_ or __arm64_ prefix)
  process_lsm      bprm_check_security with linux_binprm_arg.path
Other events (process_exit, other hooks) are counted and skipped.

Output: the form B request of the training data (src/tetrascribe/data/events.py): {"events": [...], "goal": ...} with
exactly one event marked "suspicious": true, events of kind exec, file_read, file_write, connect or syscall, each with
the pod's labels and namespace. The model saw logs of 2 to 4 events from one pod, so the log holds the suspicious event
and up to --context other events from the same pod (default 3), nearest first. Identical events are merged.

Which event is suspicious: --pick N (its number in the printed list), --match TEXT (the first event containing TEXT),
or by default the first event that a cookbook recipe's audit policy fires on (scope removed, as tetrascribe-coverage
does), named with the recipe. If none fires, the events are listed and you pick one.

Pod labels that change with every rollout (pod-template-hash and similar) are dropped by default, because the model
writes the labels it sees into the policy's podSelector. --keep-labels app,tier keeps exactly those keys.

Exit codes: 0 log printed (with --server: the answer passes explain), 1 no suspicious event chosen, or the answer needs
review or must not be applied; 2 the input could not be read, or the model server failed.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path
from typing import Any

from .catalog import MAY_READ, MAY_WRITE

SCHEMA_VERSION = 1
MAX_CONTEXT = 7
TRAINED_CONTEXT = 3  # data/events.py samples 1 to 3 context events
MAX_ARGS = 8
MAX_ARG_CHARS = 120
MAX_EVENTS = 200_000
# minutes of tetra getevents -o json; the 2 MB limit for a policy file would stop at about 2,000 events
MAX_INPUT_BYTES = 64_000_000
SYSCALLS = {"sys_mount": "mount", "sys_ptrace": "ptrace", "sys_setuid": "setuid", "sys_pivot_root": "pivot_root"}
_SYSCALL_FN = re.compile(r"^(?:__x64_|__arm64_|__ia32_|__se_|__do_)?(sys_[a-z0-9_]+)$")
VOLATILE_LABELS = ("pod-template-hash", "controller-revision-hash", "statefulset.kubernetes.io/pod-name",
                   "pod-template-generation", "controller-uid", "batch.kubernetes.io/controller-uid",
                   "apps.kubernetes.io/pod-index", "statefulset.kubernetes.io/pod-index")
ENFORCE_ACTIONS = ("KPROBE_ACTION_SIGKILL", "KPROBE_ACTION_OVERRIDE", "KPROBE_ACTION_NOTIFYENFORCER", "KPROBE_ACTION_SIGNAL")


class LogError(Exception):
    """The input has no usable Tetragon event."""


# ---------------------------------------------------------------- reading

def parse_lines(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """The JSON objects in the text (JSON lines, an array, or one object) and a note per line that is not JSON."""
    stripped = text.strip()
    if not stripped:
        return [], []
    if stripped[0] == "[":
        try:
            data = json.loads(stripped)
        except RecursionError:
            raise LogError("the input starts like a JSON array but is nested too deeply to read") from None
        except ValueError as e:
            raise LogError(f"the input starts like a JSON array but is not one ({e})") from e
        return [d for d in data if isinstance(d, dict)][:MAX_EVENTS], []
    objs, bad = [], []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except (ValueError, RecursionError):  # RecursionError: nested too deeply
            if len(bad) < 5:
                bad.append(f"line {n} is not JSON")
            elif len(bad) == 5:
                bad.append("more lines are not JSON")
            continue
        if isinstance(d, dict):
            objs.append(d)
        if len(objs) >= MAX_EVENTS:
            bad.append(f"only the first {MAX_EVENTS} events were read")
            break
    if not objs and len(bad) and stripped[0] == "{":
        try:  # one pretty-printed object
            d = json.loads(stripped)
            return ([d] if isinstance(d, dict) else []), []
        except (ValueError, RecursionError):
            pass
    return objs, bad


def _args(raw: Any) -> tuple[list[str], bool]:
    if not isinstance(raw, str) or not raw:
        return [], False
    try:
        parts = shlex.split(raw)
    except ValueError:  # unbalanced quotes
        parts = raw.split()
    cut = len(parts) > MAX_ARGS or any(len(p) > MAX_ARG_CHARS for p in parts)
    return [p[:MAX_ARG_CHARS] for p in parts[:MAX_ARGS]], cut


def _text(v: Any) -> str | None:
    """A non-empty string field. Tetragon writes paths, binaries and addresses as strings; any other type is not read."""
    return v if isinstance(v, str) and v else None


def _port(v: Any) -> int | None:
    """A TCP port (0 to 65535) given as a JSON number or a string of digits, else None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    if isinstance(v, str) and v.strip().isdecimal():  # not isdigit: int() refuses superscript digits
        v = int(v.strip())
    return v if isinstance(v, int) and 0 <= v <= 65535 else None


def _pod(proc: dict[str, Any]) -> tuple[str | None, dict[str, str] | None, str | None]:
    pod = proc.get("pod") if isinstance(proc.get("pod"), dict) else None
    if not pod:
        return None, None, None
    labels = pod.get("pod_labels") if isinstance(pod.get("pod_labels"), dict) else {}
    return _text(pod.get("namespace")), {str(k): str(v) for k, v in labels.items()}, _text(pod.get("name"))


def _arg(args: list[Any], key: str, i: int | None = None) -> Any:
    """The value of `key` in argument i, or in the first argument that has it when i is None."""
    if i is not None:
        a = args[i] if 0 <= i < len(args) and isinstance(args[i], dict) else {}
        return a.get(key)
    return next((a[key] for a in args if isinstance(a, dict) and key in a), None)


def normalize(obj: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    """(event, source) for one Tetragon event, or (None, why it was skipped)."""
    if "process_exec" in obj:
        b = obj["process_exec"] if isinstance(obj["process_exec"], dict) else {}
        p = b.get("process") if isinstance(b.get("process"), dict) else {}
        parent = b.get("parent") if isinstance(b.get("parent"), dict) else {}
        binary = _text(p.get("binary"))
        if not binary:
            return None, "process_exec without process.binary"
        args, cut = _args(p.get("arguments"))
        ev = {"t": "exec", "binary": binary, "args": args}
        if _text(parent.get("binary")):
            ev["parent"] = parent["binary"]
        return _wrap(ev, p, obj, "process_exec", b, cut), "process_exec"
    for kind in ("process_kprobe", "process_lsm"):
        if kind in obj:
            b = obj[kind] if isinstance(obj[kind], dict) else {}
            p = b.get("process") if isinstance(b.get("process"), dict) else {}
            fn = str(b.get("function_name") or "")
            args = b.get("args") if isinstance(b.get("args"), list) else []
            caller = _text(p.get("binary"))
            src = f"{kind} {fn}"
            if not caller:
                return None, f"{src} without process.binary"
            if fn == "security_file_permission":
                f = _arg(args, "file_arg", 0) or _arg(args, "file_arg") or {}
                mask = _arg(args, "int_arg", 1)
                path = _text(f.get("path")) if isinstance(f, dict) else None
                if not path or not isinstance(mask, int) or isinstance(mask, bool):
                    return None, f"{src} without file_arg.path and int_arg"
                if mask & int(MAY_WRITE):
                    t = "file_write"
                elif mask & int(MAY_READ):
                    t = "file_read"
                else:
                    return None, f"{src} with access mask {mask} (neither read nor write)"
                return _wrap({"t": t, "binary": caller, "path": path}, p, obj, src, b), src
            if fn in ("security_bprm_check", "bprm_check_security"):
                f = _arg(args, "linux_binprm_arg") or {}
                path = _text(f.get("path")) if isinstance(f, dict) else None
                if not path:
                    return None, f"{src} without linux_binprm_arg.path"
                return _wrap({"t": "exec", "binary": path, "parent": caller}, p, obj, src, b), src
            if fn == "tcp_connect":
                s = _arg(args, "sock_arg") or {}
                daddr = _text(s.get("daddr")) if isinstance(s, dict) else None
                dport = _port(s.get("dport")) if isinstance(s, dict) else None
                if not daddr or dport is None:
                    return None, f"{src} without sock_arg.daddr and a port number in dport"
                return _wrap({"t": "connect", "binary": caller, "daddr": daddr, "dport": dport}, p, obj, src, b), src
            m = _SYSCALL_FN.match(fn)
            if m and m[1] in SYSCALLS:
                return _wrap({"t": "syscall", "binary": caller, "syscall": SYSCALLS[m[1]]}, p, obj, src, b), src
            return None, src
    kinds = [k for k in obj if k.startswith("process_")]
    return None, kinds[0] if kinds else "not a Tetragon event"


def _wrap(ev: dict[str, Any], proc: dict[str, Any], obj: dict[str, Any], source: str, body: dict[str, Any],
          cut: bool = False) -> dict[str, Any]:
    ns, labels, pod = _pod(proc)
    return {"event": ev, "namespace": ns, "pod_labels": labels, "pod": pod, "time": obj.get("time"),
            "node": obj.get("node_name"), "source": source, "policy": body.get("policy_name"),
            "action": body.get("action"), "args_cut": cut}


def describe(ev: dict[str, Any]) -> str:
    t = ev["t"]
    if t == "exec":
        s = f"exec {ev['binary']}" + (" " + " ".join(ev["args"]) if ev.get("args") else "")
        return s + (f" (parent {ev['parent']})" if ev.get("parent") else "")
    if t in ("file_read", "file_write"):
        return f"{t} {ev['path']} by {ev['binary']}"
    if t == "connect":
        return f"connect {ev['daddr']}:{ev['dport']} by {ev['binary']}"
    return f"syscall {ev['syscall']} by {ev['binary']}"


def _labels(labels: dict[str, str] | None, keep: list[str] | None) -> dict[str, str] | None:
    if labels is None:
        return None
    if keep is not None:
        return {k: v for k, v in labels.items() if k in keep}
    return {k: v for k, v in labels.items() if k not in VOLATILE_LABELS}


def _when(t: Any) -> datetime | None:
    """Tetragon's RFC 3339 time with up to nine fractional digits, or None."""
    if not isinstance(t, str):
        return None
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)", t.strip())
    if not m:
        return None
    try:
        return datetime.fromisoformat(m[1] + "." + (m[2] or "0")[:6].ljust(6, "0") + m[3].replace("Z", "+00:00"))
    except ValueError:
        return None


def in_time_order(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Sorted by event time when every event has one (Tetragon's output is close to, not exactly, in order)."""
    times = [_when(r["time"]) for r in records]
    if all(t is not None for t in times):
        return [r for _, _, r in sorted(zip(times, range(len(records)), records), key=lambda x: (x[0], x[1]))]
    return records


def distinct(records: list[dict[str, Any]], keep: list[str] | None) -> list[dict[str, Any]]:
    """Identical events (same event, pod labels and namespace) merged, in order of first appearance, numbered from 1."""
    out: dict[str, dict[str, Any]] = {}
    for r in records:
        labels = _labels(r["pod_labels"], keep)
        key = json.dumps([r["event"], labels, r["namespace"]], sort_keys=True)
        if key in out:
            out[key]["count"] += 1
            continue
        out[key] = {**r, "pod_labels": labels, "raw_labels": r["pod_labels"], "count": 1}
    rows = list(out.values())
    for i, r in enumerate(rows, 1):
        r["n"] = i
    return rows


# ---------------------------------------------------------------- choosing

def sim_event(r: dict[str, Any]) -> dict[str, Any]:
    """The simulator's event shape for a normalized event."""
    ev = r["event"]
    out: dict[str, Any] = {"t": ev["t"], "pod_labels": r["pod_labels"], "namespace": r["namespace"]}
    if ev["t"] == "exec":
        out.update(process=ev.get("parent") or "", path=ev["binary"])
    elif ev["t"] == "connect":
        out.update(process=ev["binary"], daddr=ev["daddr"], dport=ev["dport"])
    elif ev["t"] == "syscall":
        out.update(process=ev["binary"], syscall="sys_" + ev["syscall"])
    else:
        out.update(process=ev["binary"], path=ev["path"])
    return out


def cookbook_matcher(cookbook: str | None = None):  # noqa: ANN201
    """A function from a normalized event to the first cookbook recipe whose audit policy fires on it (or None)."""
    import yaml

    from .coverage import load_index, unscoped
    from .verify.simulate import verdict

    from .pack import per_workload

    index = load_index(cookbook)
    policies = []
    for r in index["recipes"]:
        if per_workload(r):
            continue  # an allowlist for one workload fires on nearly everything else: no signal here
        doc = yaml.safe_load((Path(index["_dir"]) / r["variants"]["audit"]["file"]).read_text(encoding="utf-8"))
        policies.append((r, unscoped(doc)))

    def match(rec: dict[str, Any]) -> dict[str, Any] | None:
        ev = sim_event(rec)
        for r, doc in policies:
            try:
                if verdict(doc, ev) != "none":
                    return r
            except Exception:  # noqa: BLE001 - a shape the simulator does not model for this recipe
                continue
        return None

    return match


def choose(rows: list[dict[str, Any]], pick: int | None, match: str | None, cookbook: str | None) -> tuple[dict[str, Any] | None, str]:
    if pick is not None:
        if not 1 <= pick <= len(rows):
            raise LogError(f"--pick {pick} is outside 1 to {len(rows)}")
        return rows[pick - 1], f"picked by number ({pick})"
    if match:
        for r in rows:
            # ensure_ascii=False, so that TEXT with letters outside ASCII matches them as written
            if match in json.dumps(r["event"], ensure_ascii=False):
                return r, f"first event containing {match!r}"
        return None, f"no event contains {match!r}"
    try:
        matcher = cookbook_matcher(cookbook)
    except Exception as e:  # noqa: BLE001 - no cookbook: the person picks
        return None, f"no cookbook to choose with ({e}); pick one with --pick"
    for r in rows:
        if r["pod_labels"] is None:
            continue  # the model was trained on pod events
        hit = matcher(r)
        if hit is not None:
            return r, f"the first event the cookbook recipe {hit['id']} ({hit['title']}) fires on"
    return None, "no event matches a cookbook recipe; pick one with --pick N or --match TEXT"


def context_for(rows: list[dict[str, Any]], sus: dict[str, Any], n: int) -> list[dict[str, Any]]:
    """Up to n other events from the same pod, nearest to the suspicious one (earlier first on a tie)."""
    same = [r for r in rows if r is not sus and r["namespace"] == sus["namespace"] and r["pod_labels"] == sus["pod_labels"]]
    same.sort(key=lambda r: (abs(r["n"] - sus["n"]), r["n"] > sus["n"]))
    return sorted(same[:n], key=lambda r: r["n"])


def compact(sus: dict[str, Any], ctx: list[dict[str, Any]], goal: str | None) -> str:
    """The request text, in the key order and separators of data/events.py."""
    evs = []
    for r in sorted(ctx + [sus], key=lambda r: r["n"]):
        e = dict(r["event"])
        if r is sus:
            e["suspicious"] = True
        if r["pod_labels"] is not None:
            e["pod_labels"] = r["pod_labels"]
        if r["namespace"] is not None:
            e["namespace"] = r["namespace"]
        evs.append(e)
    payload: dict[str, Any] = {"events": evs}
    if goal:
        payload["goal"] = goal
    return json.dumps(payload, separators=(", ", ": "))


def summarize_text(text: str, pick: int | None = None, match: str | None = None, goal: str | None = None,
                   context: int = TRAINED_CONTEXT, keep_labels: list[str] | None = None, cookbook: str | None = None) -> dict[str, Any]:
    """Everything from raw events to the request text, as plain data."""
    if not 0 <= context <= MAX_CONTEXT:
        raise LogError(f"context must be 0 to {MAX_CONTEXT}")
    if goal not in (None, "audit", "kill", "block"):
        raise LogError("goal must be audit, kill or block")
    objs, bad = parse_lines(text)
    if not objs:
        raise LogError("no JSON event found" + (f" ({'; '.join(bad)})" if bad else ""))
    records, skipped = [], Counter()
    for o in objs:
        r, src = normalize(o)
        if r is None:
            skipped[src] += 1
        else:
            records.append(r)
    if not records:
        raise LogError("none of the events is one TetraScribe reads (exec, file access, exec check, TCP connect, "
                       "mount, ptrace, setuid, pivot_root); skipped: " + ", ".join(f"{k} x{v}" for k, v in skipped.most_common(8)))
    rows = distinct(in_time_order(records), keep_labels)
    sus, why = choose(rows, pick, match, cookbook)
    notes = list(bad)
    if context > TRAINED_CONTEXT:
        notes.append(f"the model was trained on logs with at most {TRAINED_CONTEXT} context events; {context} were asked for")
    out: dict[str, Any] = {"schema_version": SCHEMA_VERSION, "events_read": len(objs), "events_used": len(records),
                           "skipped": dict(skipped), "distinct": [_public(r) for r in rows], "chosen": None, "why": why,
                           "context": [], "request": None, "notes": notes}
    if sus is None:
        return out
    if sus["pod_labels"] is None:
        notes.append("the suspicious event comes from a host process; the model was trained on events from pods")
    ctx = context_for(rows, sus, context)
    if any(r["args_cut"] for r in ctx + [sus]):
        notes.append(f"long argument lists were cut to {MAX_ARGS} arguments of at most {MAX_ARG_CHARS} characters")
    out.update(chosen=sus["n"], context=[r["n"] for r in ctx], request=compact(sus, ctx, goal))
    dropped = sorted(set(sus["raw_labels"] or {}) - set(sus["pod_labels"] or {}))
    if dropped:
        notes.append("pod labels left out: " + ", ".join(dropped))
    return out


def _public(r: dict[str, Any]) -> dict[str, Any]:
    return {"n": r["n"], "count": r["count"], "source": r["source"], "event": r["event"], "namespace": r["namespace"],
            "pod_labels": r["pod_labels"], "pod": r["pod"], "time": r["time"], "policy": r["policy"], "action": r["action"]}


def table(rep: dict[str, Any]) -> str:
    from .explain import clean

    lines = [f"{rep['events_read']} events read, {rep['events_used']} used, {len(rep['distinct'])} distinct."]
    if rep["skipped"]:
        lines.append("Skipped: " + ", ".join(f"{k} x{v}" for k, v in sorted(rep["skipped"].items(), key=lambda kv: -kv[1])))
    for r in rep["distinct"]:
        mark = "*" if r["n"] == rep["chosen"] else ("+" if r["n"] in rep["context"] else " ")
        where = (f"{r['namespace']}/" + ",".join(f"{k}={v}" for k, v in (r["pod_labels"] or {}).items())) if r["pod_labels"] is not None else "host"
        lines.append(clean(f"{mark}{r['n']:>4} {r['count']:>5}x  {describe(r['event'])}  [{where}]"))
    lines.append(f"Suspicious: {'event ' + str(rep['chosen']) if rep['chosen'] else 'none'}: {rep['why']}" +
                 (f"; context: {', '.join(map(str, rep['context']))}" if rep["context"] else ""))
    lines += [f"Note: {n}" for n in rep["notes"]]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tetrascribe-from-logs", description="Summarize Tetragon JSON events into the compact "
                                "event log TetraScribe takes, and optionally ask the model and check its answer.",
                                epilog="Exit codes: 0 done, 1 no suspicious event chosen or the answer needs review, "
                                       "2 unreadable input or the model server failed.")
    p.add_argument("file", help="Tetragon events (tetra getevents -o json), or - for standard input")
    p.add_argument("--pick", type=int, metavar="N", help="the suspicious event, by its number in the list")
    p.add_argument("--match", metavar="TEXT", help="the suspicious event is the first that contains TEXT")
    p.add_argument("--goal", choices=("audit", "kill", "block"), help="what the policy should do (default: audit, by leaving it out)")
    p.add_argument("--context", type=int, default=TRAINED_CONTEXT, help=f"other events from the same pod to include (0 to {MAX_CONTEXT}, default {TRAINED_CONTEXT})")
    p.add_argument("--keep-labels", metavar="KEYS", help="comma-separated pod label keys to keep (default: all but rollout labels)")
    p.add_argument("--server", metavar="URL", help="OpenAI-compatible model server, e.g. http://127.0.0.1:8080/v1")
    p.add_argument("--timeout", type=float, default=300.0)
    p.add_argument("--cookbook", help="cookbook folder, for choosing the suspicious event")
    p.add_argument("--json", action="store_true", help="print the whole report as JSON")
    a = p.parse_args(argv)
    for st in (sys.stdout, sys.stderr):
        if hasattr(st, "reconfigure"):
            st.reconfigure(encoding="utf-8", errors="backslashreplace")
    from .explain import InputError, read_text

    keep = [k.strip() for k in a.keep_labels.split(",") if k.strip()] if a.keep_labels is not None else None
    try:
        rep = summarize_text(read_text(a.file, MAX_INPUT_BYTES), a.pick, a.match, a.goal, a.context, keep, a.cookbook)
    except (InputError, LogError) as e:
        print(f"tetrascribe-from-logs: {e}", file=sys.stderr)
        return 2
    code = 0 if rep["request"] else 1
    if rep["request"] and a.server:
        from .api import ModelError, generate

        try:
            rep["generated"] = generate(a.server, rep["request"], a.timeout)
        except (ModelError, ValueError) as e:
            print(f"tetrascribe-from-logs: {e}", file=sys.stderr)
            return 2
        code = rep["generated"]["explain"]["exit_code"]
    if a.json:
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return code
    sys.stderr.write(table(rep))
    if not rep["request"]:
        return code
    if "generated" in rep:
        from .explain import clean, render

        g = rep["generated"]
        print(f"Request: {rep['request']}\n")
        print("Model answer" + (" (cut off at the token limit)" if g["truncated"] else "") + ":")
        print(clean(g["output"]) + "\n")
        sys.stdout.write(render(g["explain"], "text"))
    else:
        print(rep["request"])
    return code


if __name__ == "__main__":
    raise SystemExit(main())
