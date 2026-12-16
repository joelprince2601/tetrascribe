"""Propose, verify, then apply.

  tetrascribe "block anything in pods labeled app=db from writing under /etc" --adapter JoelPrince26/tetrascribe-qwen3.5-4b
  tetrascribe "alert on reads of /etc/shadow in app=web" --server http://127.0.0.1:8080/v1   # llama-server, CPU
  tetrascribe --file policy.yaml            # verify an existing policy, no model needed

For --server, start llama.cpp with the base GGUF and the adapter GGUF from the model repo:
  llama-server -m Qwen_Qwen3.5-4B-Q4_0.gguf --lora tetrascribe-lora-f16.gguf --port 8080

Everything printed from the policy or the model (YAML, findings, read-back, replayed events) is untrusted text: it goes
to the terminal as rich.text.Text, never as Rich markup, so square brackets in it are shown, not interpreted. Control
characters in it (an escape sequence, NUL, a bidi override) are printed as escapes such as \x1b, never sent raw.
"""
from __future__ import annotations

import sys
import unicodedata
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from . import readback
from .data.traces import traces_for
from .verify import verify_text
from .verify.simulate import simulate

app = typer.Typer(add_completion=False)
con = Console()


def _layer(ok: bool | None) -> Text:
    return Text("pass", style="green") if ok else Text("fail", style="red")


BIDI = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def _safe(s: object, keep: str = "") -> str:
    """The text with every control character and bidi override written as an escape (except those in `keep`), so
    nothing in it can drive the terminal or reorder what is shown."""
    return "".join(c if c in keep or (unicodedata.category(c) != "Cc" and c not in BIDI) else repr(c)[1:-1]
                   for c in str(s))


def _plain(s: object) -> Text:
    return Text(_safe(s))


def _replay(r) -> tuple[list[dict], list[str]] | str:
    """(events, verdicts) for the policy as written, or why behavior was not checked."""
    if r.ir is None:
        return "the policy has more than one hook or selector, or a filter the event sampler does not cover"
    try:
        events, _ = traces_for(r.ir)
        return events, simulate(r.doc, events)
    except Exception as e:  # noqa: BLE001 - untrusted policy: any failure is reported, never a traceback
        return f"{type(e).__name__}: {e}"


def show(text: str) -> int:
    r = verify_text(text)
    if r.refusal:
        con.print(Text(_safe(text.strip(), keep="\n\t"), style="yellow"))
        return 0
    con.print(Syntax(_safe(text.strip(), keep="\n\t"), "yaml", theme="ansi_dark"))
    t = Table(title="Verifier", show_header=True)
    t.add_column("layer")
    t.add_column("result")
    t.add_column("detail", overflow="fold")
    t.add_row("1 syntax", _layer(r.syntax_ok), _plain("; ".join(r.errors.get("syntax", []))))
    t.add_row("2 CRD schema (Tetragon v1.8.0)", _layer(r.schema_ok), _plain("; ".join(r.errors.get("schema", [])[:3])))
    t.add_row("3 hook catalog", _layer(r.catalog_ok), _plain("; ".join(r.errors.get("catalog", [])[:3])))
    t.add_row("5 blast-radius lint", _layer(r.lint_ok), _plain("; ".join(r.lint_findings)))
    con.print(t)
    if r.valid and r.doc is not None:
        said = readback.read_back(r.doc)
        con.print(Text.assemble(("Reads back as:", "bold"), " ", _plain(said), "  ", ("(check this matches what you asked for)", "dim")))
        got = _replay(r)
        if isinstance(got, str):
            con.print(Text.assemble(("behavior not checked", "yellow"), ": ", _plain(got)))
        else:
            events, verdicts = got
            tt = Table(title="4 behavior replay (simulated, not the kernel)")
            for c in ("event", "process", "object", "pod", "verdict"):
                tt.add_column(c, overflow="fold")
            for e, v in zip(events, verdicts):
                obj = e.get("path") or (f"{e.get('daddr')}:{e.get('dport')}" if e["t"] == "connect" else e.get("syscall", ""))
                pod = ",".join(f"{k}={v2}" for k, v2 in (e.get("pod_labels") or {}).items()) or "host"
                color = {"block": "red", "alert": "yellow", "none": "dim"}[v]
                ns = f" ns={e['namespace']}" if e.get("namespace") else ""
                tt.add_row(_plain(e["t"]), _plain(e["process"]), _plain(obj), _plain(pod + ns), Text(v, style=color))
            con.print(tt)
    ok = r.valid and r.lint_ok
    con.print(Text("Safe to review and apply.", style="bold green") if ok else Text("Do not apply.", style="bold red"))
    return 0 if ok else 1


@app.command()
def main(
    intent: Optional[str] = typer.Argument(None, help="plain-English intent or a JSON event log"),
    file: Optional[Path] = typer.Option(None, "--file", "-f", help="verify an existing policy YAML"),
    model: str = typer.Option("Qwen/Qwen3.5-4B", help="base model id"),
    adapter: Optional[str] = typer.Option(None, help="LoRA adapter: a local dir or JoelPrince26/tetrascribe-qwen3.5-4b"),
    server: Optional[str] = typer.Option(None, help="OpenAI-compatible endpoint instead of transformers, e.g. llama-server"),
) -> None:
    if file is not None:
        raise typer.Exit(show(file.read_text(encoding="utf-8")))
    if not intent:
        intent = sys.stdin.read()
    if server:
        from .eval.run_eval import OpenAIGenerator

        out = OpenAIGenerator(server, "tetrascribe").one(intent, 700)
    else:
        from .eval.run_eval import HFGenerator

        out = HFGenerator(model, adapter).generate([intent], 700)[0]
    raise typer.Exit(show(out))


if __name__ == "__main__":
    app()
