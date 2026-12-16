"""Watch a folder of TracingPolicies and re-check each file when it changes, in a live terminal table.

  tetrascribe-watch policies/
  tetrascribe-watch policies/ --interval 0.5
  tetrascribe-watch policies/ --once            # one table, then exit 1 if anything is at or above --fail-on

Each .yaml and .yml file is read with the same checker as the pre-commit hook and the GitHub Action (tetrascribe.ci):
every TracingPolicy in it (several documents or a Kubernetes List are fine) gets a status (ok, partly checked, risky,
broken), whether it can enforce, its findings and the first line of its read-back. Files without a TracingPolicy are
not shown. The folder is polled (file size and modification time), so it works the same on every platform and needs
no extra package. Press Ctrl+C to stop.
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from . import ci

SKIP_DIRS = {".git", "node_modules", ".venv", "__pycache__"}
SUFFIXES = (".yaml", ".yml")
STATUS_STYLE = {"ok": "green", "partly checked": "cyan", "risky": "yellow", "broken": "bold red", "unreadable": "bold red"}
MAX_LOG = 6


@dataclass
class FileState:
    stamp: tuple[int, int]
    policies: list[ci.Policy] = field(default_factory=list)
    problems: list[ci.Finding] = field(default_factory=list)
    checked: str = ""


def read_file(root: Path, rel: str) -> tuple[str, str | None]:
    """(text, None), or ("", why the file was not read): a link out of the folder, too large, or not UTF-8/UTF-16 text."""
    path = root / rel
    try:
        if not path.resolve().is_relative_to(root.resolve()):
            return "", "This is a link to a file outside the watched folder, so it was not read."
        raw = path.read_bytes()
    except OSError as e:
        return "", f"The file could not be read ({type(e).__name__})."
    if len(raw) > ci.MAX_BYTES:
        return "", f"The file is larger than {ci.MAX_BYTES} bytes, so it was not read."
    try:
        text = raw.decode("utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
    except UnicodeDecodeError:
        return "", "The file is neither UTF-8 nor UTF-16 with a byte order mark."
    return text.replace("\r\n", "\n").replace("\r", "\n"), None


class Watcher:
    """The folder's files, their last check, and a short log of what changed."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.files: dict[str, FileState] = {}
        self.log: list[str] = []
        self.scans = 0

    def _walk(self) -> dict[str, tuple[int, int]]:
        found = {}
        for folder, dirs, names in os.walk(self.root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for n in names:
                if n.endswith(SUFFIXES):
                    p = Path(folder) / n
                    try:
                        st = p.stat()
                    except OSError:
                        continue
                    found[p.relative_to(self.root).as_posix()] = (st.st_mtime_ns, st.st_size)
        return found

    def _check(self, rel: str, stamp: tuple[int, int]) -> FileState:
        state = FileState(stamp, checked=datetime.now().strftime("%H:%M:%S"))
        text, problem = read_file(self.root, rel)
        if problem:
            state.problems.append(ci.Finding("file-skipped", problem, rel))
            return state
        try:
            state.policies, state.problems = ci.check_text(text, rel)
        except Exception as e:  # noqa: BLE001 - a bug in the checker must show, not stop the watch
            state.problems.append(ci.Finding("yaml-parse", f"the checker failed on this file ({type(e).__name__})", rel))
        return state

    @staticmethod
    def summary(state: FileState | None) -> str:
        if state is None:
            return "absent"
        if not state.policies:
            return "unreadable" if any(f.level == "error" for f in state.problems) else "no policy"
        return ", ".join(f"{p.name} {p.status}" for p in state.policies)

    def scan(self) -> list[str]:
        """Re-check every file that is new or changed; forget deleted ones. Returns the changed paths."""
        self.scans += 1
        now = self._walk()
        changed = []
        for rel, stamp in sorted(now.items()):
            old = self.files.get(rel)
            if old is not None and old.stamp == stamp:
                continue
            state = self._check(rel, stamp)
            before, after = self.summary(old), self.summary(state)
            self.files[rel] = state
            changed.append(rel)
            if self.scans > 1 and (after != "no policy" or before not in ("absent", "no policy")):
                self.log.append(f"{state.checked} {rel}: {'new' if old is None else 'changed'}, {after}")
        for rel in sorted(set(self.files) - set(now)):
            gone = self.files.pop(rel)
            changed.append(rel)
            if gone.policies or gone.problems:
                self.log.append(f"{datetime.now().strftime('%H:%M:%S')} {rel}: deleted")
        self.log = self.log[-MAX_LOG:]
        return changed

    def rows(self) -> list[dict[str, Any]]:
        out = []
        for rel, st in sorted(self.files.items()):
            for p in st.policies:
                live = [f for f in p.findings if not f.allowed]
                worst = sorted(live, key=lambda f: -ci.LEVELS.index(f.level))
                first = worst[0] if worst else None
                out.append({"file": rel, "line": p.line, "policy": p.name, "kind": p.kind, "status": p.status,
                            "enforces": p.enforces, "findings": len(live),
                            "first": f"{first.rule}: {ci.RULES[first.rule][1]}" if first else (p.readback[0] if p.readback else ""),
                            "message": first.message if first else "", "checked": st.checked})
            for f in st.problems:
                if f.level in ("error", "warning"):
                    out.append({"file": rel, "line": f.line, "policy": "", "kind": "", "status": "unreadable",
                                "enforces": None, "findings": 1, "first": f"{f.rule}: {f.message}", "message": f.message,
                                "checked": st.checked})
        return out

    def levels(self) -> list[str]:
        return [f.level for st in self.files.values() for f in st.problems] + \
               [f.level for st in self.files.values() for p in st.policies for f in p.findings if not f.allowed]

    def failed(self, fail_on: str) -> bool:
        return fail_on != "never" and any(ci.LEVELS.index(lv) >= ci.LEVELS.index(fail_on) for lv in self.levels())


def render(w: Watcher, fail_on: str, interval: float | None = None):  # noqa: ANN201 - a rich renderable
    from rich.console import Group
    from rich.table import Table
    from rich.text import Text

    rows = w.rows()
    counts = {s: sum(r["status"] == s for r in rows) for s in STATUS_STYLE}
    head = Text.assemble(("tetrascribe-watch ", "bold"), ci.clean(str(w.root), 200),
                         f"  {sum(1 for r in rows if r['policy'])} policies in {sum(1 for s in w.files.values() if s.policies)} files: ",
                         *[(f"{counts[s]} {s}  ", STATUS_STYLE[s]) for s in STATUS_STYLE if counts[s]],
                         (f"(checks every {interval:g} s, Ctrl+C to stop)" if interval else "", "dim"))
    t = Table(show_lines=False, expand=True, box=None, header_style="bold", pad_edge=False)
    one_line = {"no_wrap": True, "overflow": "ellipsis"}
    for col, kw in (("file", {**one_line, "ratio": 3, "min_width": 12}), ("policy", {**one_line, "ratio": 3, "min_width": 10}),
                    ("status", {"no_wrap": True}), ("enforces", {"no_wrap": True}), ("findings", {"justify": "right", "no_wrap": True}),
                    ("worst finding, or what it does", {**one_line, "ratio": 6, "min_width": 16}), ("checked", {"no_wrap": True})):
        t.add_column(col, **kw)
    for r in rows:
        t.add_row(Text(ci.clean(f"{r['file']}:{r['line']}", 300)), Text(ci.clean(r["policy"], 200)),
                  Text(r["status"], style=STATUS_STYLE.get(r["status"], "")),
                  Text({True: "yes", False: "no", None: ""}[r["enforces"]], style="red" if r["enforces"] else ""),
                  str(r["findings"]), Text(ci.clean(r["first"], 400)), r["checked"])
    if not rows:
        t.add_row("", Text("no TracingPolicy found yet", style="dim"), "", "", "", "", "")
    parts: list[Any] = [head, t]
    if w.log:
        parts.append(Text("Recent changes:\n" + "\n".join(ci.clean(x, 300) for x in w.log), style="dim"))
    gate = Text(f"fails on {fail_on}: " + ("FAIL" if w.failed(fail_on) else "pass"),
                style="bold red" if w.failed(fail_on) else "bold green")
    parts.append(gate)
    return Group(*parts)


def run(root: Path, interval: float = 1.0, once: bool = False, fail_on: str = "warning", console: Any = None,
        max_scans: int | None = None) -> int:
    from rich.console import Console
    from rich.live import Live

    con = console or Console()
    w = Watcher(root)
    w.scan()
    if once:
        con.print(render(w, fail_on))
        return 1 if w.failed(fail_on) else 0
    try:
        with Live(render(w, fail_on, interval), console=con, refresh_per_second=4, screen=False, transient=False) as live:
            while max_scans is None or w.scans < max_scans:
                time.sleep(interval)
                if w.scan():
                    live.update(render(w, fail_on, interval))
    except KeyboardInterrupt:
        pass
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tetrascribe-watch", description="Watch a folder and re-check its TracingPolicies "
                                "whenever a file changes (the same checks as tetrascribe-ci).",
                                epilog="Exit codes: 0 stopped (or --once and nothing at or above --fail-on), "
                                       "1 --once found something at or above --fail-on, 2 bad arguments.")
    p.add_argument("folder", type=Path)
    p.add_argument("--interval", type=float, default=1.0, help="seconds between checks (default 1)")
    p.add_argument("--once", action="store_true", help="check once, print the table and exit")
    p.add_argument("--fail-on", choices=ci.FAIL_ON, default="warning", help="level shown as FAIL (and the exit code with --once)")
    a = p.parse_args(argv)
    if not a.folder.is_dir():
        print(f"tetrascribe-watch: {a.folder} is not a folder", file=sys.stderr)
        return 2
    if not 0.1 <= a.interval <= 3600:
        print("tetrascribe-watch: --interval must be between 0.1 and 3600 seconds", file=sys.stderr)
        return 2
    return run(a.folder, a.interval, a.once, a.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
