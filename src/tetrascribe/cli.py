"""Propose, verify, then apply.

  tetrascribe "block anything in pods labeled app=db from writing under /etc" --adapter checkpoints/best
  tetrascribe --file policy.yaml            # verify an existing policy, no model needed
"""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.syntax import Syntax
from rich.table import Table

from .data.traces import traces_for
from .parse_back import parse_back
from .verify import verify_text
from .verify.simulate import Unsupported, simulate

app = typer.Typer(add_completion=False)
con = Console()


def _layer(ok: bool | None) -> str:
    return "[green]pass[/]" if ok else "[red]fail[/]"


def show(text: str) -> int:
    r = verify_text(text)
    if r.refusal:
        con.print(f"[yellow]{text.strip()}[/]")
        return 0
    con.print(Syntax(text.strip(), "yaml", theme="ansi_dark"))
    t = Table(title="Verifier", show_header=True)
    t.add_column("layer")
    t.add_column("result")
    t.add_column("detail", overflow="fold")
    t.add_row("1 syntax", _layer(r.syntax_ok), "; ".join(r.errors.get("syntax", [])))
    t.add_row("2 CRD schema (Tetragon v1.8.0)", _layer(r.schema_ok), "; ".join(r.errors.get("schema", [])[:3]))
    t.add_row("3 hook catalog", _layer(r.catalog_ok), "; ".join(r.errors.get("catalog", [])[:3]))
    t.add_row("5 blast-radius lint", _layer(r.lint_ok), "; ".join(r.lint_findings))
    con.print(t)
    if r.doc is not None and r.valid:
        ir = parse_back(r.doc)
        if ir is not None:
            events, _ = traces_for(ir)
            try:
                verdicts = simulate(r.doc, events)
            except Unsupported as e:
                con.print(f"[yellow]simulator: {e}[/]")
                return 1
            tt = Table(title="4 behavior replay (simulated, not the kernel)")
            for c in ("event", "process", "object", "pod", "verdict"):
                tt.add_column(c, overflow="fold")
            for e, v in zip(events, verdicts):
                obj = e.get("path") or (f"{e.get('daddr')}:{e.get('dport')}" if e["t"] == "connect" else e.get("syscall", ""))
                pod = ",".join(f"{k}={v2}" for k, v2 in (e.get("pod_labels") or {}).items()) or "host"
                color = {"block": "red", "alert": "yellow", "none": "dim"}[v]
                tt.add_row(e["t"], e["process"], str(obj), f"{pod} ns={e.get('namespace')}", f"[{color}]{v}[/]")
            con.print(tt)
    ok = r.valid and r.lint_ok
    con.print("[bold green]Safe to review and apply.[/]" if ok else "[bold red]Do not apply.[/]")
    return 0 if ok else 1


@app.command()
def main(
    intent: Optional[str] = typer.Argument(None, help="plain-English intent or a JSON event log"),
    file: Optional[Path] = typer.Option(None, "--file", "-f", help="verify an existing policy YAML"),
    model: str = typer.Option("google/gemma-3-4b-it", help="base model id"),
    adapter: Optional[str] = typer.Option(None, help="LoRA adapter dir (the TetraScribe checkpoint)"),
) -> None:
    if file is not None:
        raise typer.Exit(show(file.read_text(encoding="utf-8")))
    if not intent:
        intent = sys.stdin.read()
    from .eval.run_eval import HFGenerator

    gen = HFGenerator(model, adapter)
    out = gen.generate([intent], 700)[0]
    raise typer.Exit(show(out))


if __name__ == "__main__":
    app()
