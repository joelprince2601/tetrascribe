"""tetrascribe-fix: check a policy against the verifier and the request guard, and let the model repair it.

  tetrascribe-fix "alert on reads of /etc/shadow in app=web" --file draft.yaml                  # check only, no model
  tetrascribe-fix "alert on reads of /etc/shadow in app=web" --file draft.yaml --server http://127.0.0.1:8080/v1
  tetrascribe-fix "kill curl in pods labeled app=web" --server http://127.0.0.1:8080/v1          # the model writes the draft

Each round prints the findings (tetrascribe.repair.findings_for). While there are findings and rounds are left, the
model gets repair_prompt(request, policy, findings) and its answer becomes the next policy. At the end it prints the
final policy and the plain-English read-back (tetrascribe.readback). Exit status 0 when the final policy passes every
check (syntax, CRD schema, hook catalog, lint, request guard), 1 otherwise, including when the final answer is a
refusal, since there is then nothing to apply, and when the model server does not answer. 2 for a usage error,
including a --file or @request file that cannot be read.

Policy and model text is untrusted: control characters and bidi overrides in it are printed as escapes such as \\x1b,
in the text report and in --json output (as \\u001b).
"""
from __future__ import annotations

import argparse
import json
import sys
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Protocol

from . import readback
from .guard import guard
from .repair import findings_for, repair_prompt
from .verify import verify_text
from .verify.syntax import is_refusal, strip_fence

BIDI = frozenset("؜‎‏‪‫‬‭‮⁦⁧⁨⁩")


class Generator(Protocol):
    def one(self, prompt: str, max_new_tokens: int) -> str: ...


@dataclass
class Round:
    number: int
    source: str  # "file", "model draft" or "model repair"
    policy: str
    findings: list[str]


@dataclass
class FixResult:
    rounds: list[Round] = field(default_factory=list)
    final: str = ""
    passes: bool = False
    refusal: bool = False
    readback: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"rounds": [r.__dict__ for r in self.rounds], "final": self.final, "passes": self.passes,
                "refusal": self.refusal, "readback": self.readback}


def safe(s: object, keep: str = "\n\t") -> str:
    """Text with every control character and bidi override written as an escape, except those in `keep`."""
    return "".join(c if c in keep or (unicodedata.category(c) != "Cc" and c not in BIDI) else repr(c)[1:-1] for c in str(s))


def safe_json(obj: object) -> str:
    """JSON for a terminal: json.dumps escapes only U+0000 to U+001F, so DEL, the C1 controls (U+0080 to U+009F, which
    include a one-character escape sequence introducer) and bidi overrides are written as \\uXXXX escapes too. Outside
    strings the text holds only structural spaces and newlines, so the result is the same JSON value."""
    text = json.dumps(obj, ensure_ascii=False, indent=2)
    return "".join(f"\\u{ord(c):04x}" if c != "\n" and (unicodedata.category(c) == "Cc" or c in BIDI) else c for c in text)


class ModelError(Exception):
    """The model server did not answer."""


class CheckedGenerator:
    """A generator whose failures (after its own retries) become one ModelError naming the server."""

    def __init__(self, gen: Generator, server: str):
        self.gen, self.server = gen, server

    def one(self, prompt: str, max_new_tokens: int) -> str:
        try:
            return self.gen.one(prompt, max_new_tokens)
        except Exception as e:  # noqa: BLE001 - any transport or server error ends the run with one clear message
            raise ModelError(f"the model server at {self.server} did not answer ({type(e).__name__}: {e})") from e


def passes(request: str, policy: str) -> bool:
    """A policy, not a refusal, that every verifier layer we can run without gold accepts and the guard does not flag."""
    r = verify_text(policy)
    if r.refusal or not (r.valid and r.lint_ok):
        return False
    return not guard(request, strip_fence(policy)).flagged


def fix(request: str, draft: str, gen: Generator | None, rounds: int = 2, max_new_tokens: int = 700,
        first_source: str = "file", say: Callable[[str], None] = print) -> FixResult:
    """Verify and guard the draft, then repair it with the model up to `rounds` times, stopping when nothing is found."""
    res = FixResult()
    policy, source = draft, first_source
    for n in range(rounds + 1):
        found = findings_for(request, policy)
        res.rounds.append(Round(n, source, policy, found))
        head = {"file": "the draft from --file", "model draft": "the model's first draft", "model repair": f"repair {n}"}[source]
        if is_refusal(strip_fence(policy)):
            say(f"Round {n}, {head}: a refusal, nothing to check")
        else:
            say(f"Round {n}, {head}: " + (f"{len(found)} finding{'s' * (len(found) != 1)}" if found else "no findings"))
        for f in found:
            say("  - " + safe(f, keep=""))
        if not found:
            break
        if gen is None:
            say("No --server given, so no repair was attempted.")
            break
        if n == rounds:
            break
        policy, source = gen.one(repair_prompt(request, policy, found), max_new_tokens), "model repair"
    res.final = strip_fence(policy)
    res.refusal = is_refusal(res.final)
    res.passes = passes(request, res.final)
    r = verify_text(res.final)
    if r.valid and r.doc is not None:
        try:
            res.readback = readback.read_back(r.doc)
        except Exception as e:  # noqa: BLE001 - untrusted policy: report, never a traceback
            res.readback = f"{readback.NO_READBACK} ({type(e).__name__})"
    return res


def report(res: FixResult, rounds: int, say: Callable[[str], None] = print) -> None:
    say("")
    if res.refusal:
        from_file = bool(res.rounds) and res.rounds[-1].source == "file"
        say("Final answer: the draft from --file is a refusal line." if from_file else "Final answer: the model declined.")
        say(safe(res.final.strip()))
        say("Result: no policy to apply.")
        return
    say("Final policy:")
    say(safe(res.final.rstrip("\n")))
    say("")
    if res.readback is not None:
        say("Reads back as: " + safe(res.readback, keep="") + "  (check that this is what you asked for)")
    if res.passes:
        say("Result: passes the verifier (syntax, CRD schema, hook catalog, lint) and the request guard. "
            "Review it and run it in audit mode before enforcing.")
    else:
        left = len(res.rounds[-1].findings)
        repaired = sum(1 for r in res.rounds if r.source == "model repair")
        say(f"Result: {left} finding{'s' * (left != 1)} left after {repaired} repair round{'s' * (repaired != 1)}"
            f" (at most {rounds}). Do not apply.")


def make_generator(server: str, api_model: str, api_key_env: str | None) -> Generator:
    from .eval.run_eval import OpenAIGenerator

    return OpenAIGenerator(server, api_model, api_key_env)


def _read(p: argparse.ArgumentParser, path: str, what: str) -> str:
    """A UTF-8 text file, or a usage error (exit status 2) that names it."""
    try:
        return Path(path).read_text(encoding="utf-8")
    except UnicodeDecodeError:
        p.error(f"{what} {path} is not UTF-8 text")
    except OSError as e:
        p.error(f"cannot read {what} {path}: {e.strerror or type(e).__name__}")
    raise AssertionError("unreachable")  # p.error exits


def _text_arg(p: argparse.ArgumentParser, value: str) -> str:
    if value == "-":
        return sys.stdin.read()
    if value.startswith("@"):
        return _read(p, value[1:], "the request file")
    return value


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="tetrascribe-fix", description="Check a policy and let the model repair it, round by round.")
    p.add_argument("request", help="the request in plain language, @file to read it from a file, or - for standard input")
    p.add_argument("--file", "-f", default=None, help="the draft policy YAML; without it the model writes the first draft")
    p.add_argument("--server", default=None, help="OpenAI-compatible endpoint, e.g. http://127.0.0.1:8080/v1 (llama-server)")
    p.add_argument("--api-model", default="tetrascribe", help="model name sent to the server")
    p.add_argument("--api-key-env", default=None, help="env var holding a bearer token, if the server needs one")
    p.add_argument("--rounds", type=int, default=2, help="repair rounds at most (default 2)")
    p.add_argument("--max-new-tokens", type=int, default=700)
    p.add_argument("--out", "-o", default=None, help="write the final policy (or refusal line) to this file")
    p.add_argument("--json", action="store_true", help="print one JSON object instead of the text report")
    a = p.parse_args(argv)
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8")
    if a.rounds < 0:
        p.error("--rounds must be 0 or more")
    if a.file is None and a.server is None:
        p.error("give --file with a draft policy, or --server so the model can write one")
    request = _text_arg(p, a.request)
    if not request.strip():
        p.error("the request is empty")
    draft_text = _read(p, a.file, "the draft") if a.file is not None else None
    gen = CheckedGenerator(make_generator(a.server, a.api_model, a.api_key_env), a.server) if a.server else None
    lines: list[str] = []
    say: Callable[[str], None] = lines.append if a.json else print
    try:
        if draft_text is not None:
            draft, first = draft_text, "file"
        else:
            draft, first = gen.one(request, a.max_new_tokens), "model draft"  # type: ignore[union-attr]
        if not a.json:
            print("Request: " + safe(request.strip(), keep=""))
            print("")
        res = fix(request, draft, gen, a.rounds, a.max_new_tokens, first, say)
    except ModelError as e:
        print(f"tetrascribe-fix: stopped, {safe(e, keep='')}.", file=sys.stderr)
        return 1
    if a.json:
        print(safe_json(res.to_dict()))
    else:
        report(res, a.rounds)
    if a.out:
        try:
            Path(a.out).write_text(res.final, encoding="utf-8")
        except OSError as e:
            print(f"tetrascribe-fix: cannot write {safe(a.out, keep='')}: {e.strerror or type(e).__name__}", file=sys.stderr)
            return 1
    return 0 if res.passes else 1


if __name__ == "__main__":
    raise SystemExit(main())
