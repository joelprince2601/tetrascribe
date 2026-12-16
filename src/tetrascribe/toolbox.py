"""One entry point for every TetraScribe command.

  tetrascribe-toolbox                     # list the commands with one line each
  tetrascribe-toolbox explain policy.yaml # run one: everything after the name goes to that command
  tetrascribe-toolbox help pack           # that command's --help
  tetrascribe-toolbox --json              # the list, for scripts

Each command is also installed as its own script (tetrascribe-explain, tetrascribe-pack, ...) and runs as
python -m tetrascribe.<module>. Two commands live here, for the kubectl plugin and for scripts: kube-export turns
kubectl get -o yaml output into one clean file per policy, and kube-diff compares such output with a local file.
"""
from __future__ import annotations

import argparse
import importlib
import importlib.util
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable

# name -> (module:function, installed script, one line). The order is the order of the listing.
COMMANDS: dict[str, tuple[str, str, str]] = {
    "verify": ("tetrascribe.cli:app", "tetrascribe", "Verify a policy (--file) or generate one from a request with the model, then verify it."),
    "explain": ("tetrascribe.explain:main", "tetrascribe-explain", "Read-back, every verifier layer, risk summary and request guard for a policy, as text, Markdown or JSON."),
    "guard": ("tetrascribe.guard:main", "tetrascribe-guard", "Check that a policy does what the request asked for: enforcement, values, scope."),
    "diff": ("tetrascribe.policy_diff:main", "tetrascribe-diff", "What changes in behavior between two policies, by replayed events."),
    "ci": ("tetrascribe.ci:main", "tetrascribe-ci", "Check every policy in a repository: annotations, step summary and SARIF."),
    "coverage": ("tetrascribe.coverage:main", "tetrascribe-coverage", "Map policies to MITRE ATT&CK through the cookbook's attack events: text, Markdown, JSON or an HTML heatmap."),
    "pack": ("tetrascribe.pack:main", "tetrascribe-pack", "Build a verified policy pack (folder plus kustomization.yaml) from cookbook recipes, with your scope."),
    "from-logs": ("tetrascribe.logs:main", "tetrascribe-from-logs", "Turn Tetragon JSON events into the compact event log the model takes; optionally ask it."),
    "watch": ("tetrascribe.watch:main", "tetrascribe-watch", "Watch a folder and re-check its policies on every change, in a live table."),
    "serve": ("tetrascribe.api:main", "tetrascribe-serve", "REST API (FastAPI) for all of the above, with OpenAPI docs at /docs."),
    "mcp": ("tetrascribe.mcp_server:main", "tetrascribe-mcp", "MCP server so an AI agent can check the policies it writes."),
    "fix": ("tetrascribe.fix_cli:main", "tetrascribe-fix", "Check a policy with the verifier and the request guard, and let the model repair it."),
    "kube-export": ("tetrascribe.toolbox:kube_export_main", "", "Split kubectl get -o yaml output into one clean policy file each (server fields removed)."),
    "kube-diff": ("tetrascribe.toolbox:kube_diff_main", "", "Diff a policy from kubectl get -o yaml (old) against a local file (new), with disable-kprobe-multi set aside."),
}


def available(name: str) -> bool:
    module = COMMANDS[name][0].split(":")[0]
    try:
        return importlib.util.find_spec(module) is not None
    except (ImportError, ValueError):
        return False


def _target(name: str) -> Callable[..., Any]:
    module, func = COMMANDS[name][0].split(":")
    return getattr(importlib.import_module(module), func)


def run(name: str, args: list[str]) -> int:
    """Run one command with its arguments and return its exit code."""
    try:
        fn = _target(name)
    except ImportError as e:  # an optional dependency, such as the MCP SDK for mcp
        print(f"tetrascribe-toolbox: {name} cannot start: {e}", file=sys.stderr)
        return 2
    if name == "verify":  # a Typer app
        try:
            fn(args=args, prog_name="tetrascribe", standalone_mode=True)
        except SystemExit as e:
            return e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
        return 0
    sys.argv = [COMMANDS[name][1] or f"tetrascribe-toolbox {name}", *args]
    try:
        code = fn(args) if name != "mcp" else fn()
    except SystemExit as e:  # argparse --help and usage errors
        return e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    return int(code or 0)


def listing() -> str:
    width = max(map(len, COMMANDS)) + 2
    lines = ["TetraScribe toolbox. No model is needed except by verify given a request instead of --file, and by from-logs, "
             "fix and serve when started with --server.",
             "Run: tetrascribe-toolbox COMMAND [ARGS] (or the script in brackets). Help: tetrascribe-toolbox help COMMAND.", ""]
    for name, (_, script, line) in COMMANDS.items():
        note = "" if available(name) else "  (not installed in this build)"
        lines.append(f"  {name:<{width}}{line}" + (f" [{script}]" if script else "") + note)
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- kube-export

def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._") or "policy"


def kube_export(text: str) -> list[tuple[str, str, list[str]]]:
    """(file name, YAML, removed fields) for each TracingPolicy in kubectl get -o yaml output (an object or a List)."""
    from .explain import split_policies

    parts, _ = split_policies(text, live=True, label="kubectl")
    out, seen = [], set()
    import yaml

    for p in parts:
        try:
            doc = yaml.safe_load(p["text"])
        except yaml.YAMLError:
            doc = None
        md = doc.get("metadata") if isinstance(doc, dict) and isinstance(doc.get("metadata"), dict) else {}
        base = _safe_name(f"{md['namespace']}__{md.get('name', '')}" if doc and doc.get("kind") == "TracingPolicyNamespaced"
                          and md.get("namespace") else str(md.get("name") or "policy"))
        name, i = f"{base}.yaml", 2
        while name in seen:
            name, i = f"{base}-{i}.yaml", i + 1
        seen.add(name)
        out.append((name, p["text"], p["removed"]))
    return out


def kube_export_main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tetrascribe-toolbox kube-export",
                                description="Write each TracingPolicy from kubectl get -o yaml output to its own file, without "
                                            "the fields the cluster adds (status, uid, resourceVersion, managedFields, the "
                                            "last-applied annotation, finalizers, ownerReferences). Namespaced policies are "
                                            "named NAMESPACE__NAME.yaml.",
                                epilog="Exit codes: 0 at least one policy written, 1 no TracingPolicy in the input, 2 bad arguments.")
    p.add_argument("input", nargs="?", default="-", help="kubectl output file, or - for standard input (default)")
    p.add_argument("--out", type=Path, required=True, help="folder to write into (created if missing)")
    a = p.parse_args(argv)
    from .explain import MAX_LIVE_INPUT_BYTES, InputError, read_text

    try:
        text = read_text(a.input, MAX_LIVE_INPUT_BYTES)
    except InputError as e:
        print(f"kube-export: {e}", file=sys.stderr)
        return 2
    files = kube_export(text)
    if not files:
        print("kube-export: no TracingPolicy or TracingPolicyNamespaced in the input", file=sys.stderr)
        return 1
    try:
        a.out.mkdir(parents=True, exist_ok=True)
        for name, body, _ in files:
            (a.out / name).write_text(body, encoding="utf-8", newline="\n")
            print(name)
    except OSError as e:
        print(f"kube-export: cannot write to {a.out.as_posix()}: {e.strerror or type(e).__name__}", file=sys.stderr)
        return 2
    return 0


def kube_diff_main(argv: list[str] | None = None) -> int:
    from . import policy_diff as pd
    from .explain import MAX_LIVE_INPUT_BYTES, InputError, read_text, without_match_neutral_options

    p = argparse.ArgumentParser(prog="tetrascribe-toolbox kube-diff",
                                description="What changes in behavior if a local file replaces a policy in the cluster: "
                                            "tetrascribe-diff with the cluster's kubectl get -o yaml output as the old side. "
                                            "The fields the API server adds are dropped, and spec.options "
                                            "disable-kprobe-multi is set aside on both sides (it changes how Tetragon "
                                            "attaches the hook, not which events match). " + pd.BASIS,
                                epilog="Exit codes: 0 no gated change, 1 a gated change, 2 the policies cannot be compared.")
    p.add_argument("live", help="kubectl get -o yaml output with one TracingPolicy, or - for standard input")
    p.add_argument("new", help="the local policy file")
    fmt = p.add_mutually_exclusive_group()
    fmt.add_argument("--json", action="store_true")
    fmt.add_argument("--markdown", action="store_true")
    p.add_argument("--fail-on", default="any", metavar="LIST", help=f"comma-separated changes that exit 1: {', '.join(pd.GATES)}")
    p.add_argument("--examples", type=int, default=12, metavar="N", help="changed events to list, 0 for all (default 12)")
    a = p.parse_args(argv)
    fail_on = [g.strip() for g in a.fail_on.split(",") if g.strip()]
    if not fail_on or set(fail_on) - set(pd.GATES) or ("none" in fail_on and len(fail_on) > 1) or a.examples < 0:
        p.error(f"--fail-on takes {', '.join(pd.GATES)} (none alone); --examples takes 0 or more")
    try:
        live, new = read_text(a.live, MAX_LIVE_INPUT_BYTES), read_text(a.new)
    except InputError as e:
        print(f"kube-diff: {e}", file=sys.stderr)
        return 2
    files = kube_export(live)
    if len(files) != 1:
        print(f"kube-diff: the cluster output holds {len(files)} TracingPolicies; expected one", file=sys.stderr)
        return 2
    name, old, _ = files[0]
    try:
        old, old_opts = without_match_neutral_options(old)
        new, new_opts = without_match_neutral_options(new)
    except ValueError as e:
        print(f"kube-diff: cannot compare: {e}", file=sys.stderr)
        return 2
    said = lambda opts: ", ".join(f"{o['name']}={o['value']}" for o in opts) or "none"  # noqa: E731
    if old_opts or new_opts:
        print(f"kube-diff: spec.options set aside before the replay (cluster: {said(old_opts)}; {a.new}: {said(new_opts)})"
              + ("" if said(old_opts) == said(new_opts) else ". They differ: that changes how Tetragon attaches the hook."),
              file=sys.stderr)
    try:
        d = pd.diff_policies(old, new, f"cluster: {name.removesuffix('.yaml')}", a.new, pd.MAX_EVENTS, a.examples)
    except pd.DiffError as e:
        print(f"kube-diff: cannot compare: {e}", file=sys.stderr)
        return 2
    tripped = pd.gate(d, fail_on)
    code = 1 if tripped else 0
    d["gate"] = {"fail_on": fail_on, "tripped": tripped, "exit_code": code}
    d["options_set_aside"] = {"old": old_opts, "new": new_opts}
    if a.json:
        print(json.dumps(d, indent=2))
    elif a.markdown:
        print(pd.to_markdown(d))
    else:
        from rich.console import Console

        con = Console()
        pd.print_rich(d, con)
        con.print(f"[red]Exit 1, gate tripped: {', '.join(tripped)}[/]" if tripped else
                  f"[green]Exit 0, gate clear: {', '.join(fail_on)}[/]")
    return code


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    for st in (sys.stdout, sys.stderr):
        if hasattr(st, "reconfigure"):
            st.reconfigure(encoding="utf-8", errors="backslashreplace")
    if not argv or argv[0] in ("-h", "--help", "list"):
        sys.stdout.write(listing())
        return 0
    if argv[0] == "--json":
        print(json.dumps([{"command": n, "script": s or None, "target": t, "summary": line, "available": available(n)}
                          for n, (t, s, line) in COMMANDS.items()], indent=2))
        return 0
    if argv[0] == "help":
        if len(argv) < 2 or argv[1] not in COMMANDS:
            sys.stdout.write(listing())
            return 0 if len(argv) < 2 else 2
        argv = [argv[1], "--help"]
    name, rest = argv[0], argv[1:]
    if name not in COMMANDS:
        print(f"tetrascribe-toolbox: unknown command {name!r}. Commands: {', '.join(COMMANDS)}", file=sys.stderr)
        return 2
    if not available(name):
        print(f"tetrascribe-toolbox: {name} is not installed in this build ({COMMANDS[name][0].split(':')[0]} is missing)", file=sys.stderr)
        return 2
    return run(name, rest)


if __name__ == "__main__":
    raise SystemExit(main())
