"""tetrascribe-fix: check a policy against the verifier and the request guard, and let the model repair it.

  tetrascribe-fix "alert on reads of /etc/shadow in app=web" --file draft.yaml                  # check only, no model
  tetrascribe-fix "alert on reads of /etc/shadow in app=web" --file draft.yaml --server http://127.0.0.1:8080/v1
  tetrascribe-fix "kill curl in pods labeled app=web" --server http://127.0.0.1:8080/v1          # the model writes the draft

Each round prints the findings (tetrascribe.repair.findings_for). While there are findings and rounds are left, the
model gets repair_prompt(request, policy, findings) and its answer becomes the next policy. At the end it prints the
final policy and the plain-English read-back (tetrascribe.readback). Exit status 0 when the final policy passes every
check (syntax, CRD schema, hook catalog, lint, request guard), 1 otherwise, including when the final answer is a
refusal, since there is then nothing to apply. 2 for a usage error.

Policy and model text is untrusted: control characters and bidi overrides in it are printed as escapes such as \\x1b.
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
        say("Final answer: the model declined.")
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


def _text_arg(value: str) -> str:
    if value == "-":
        return sys.stdin.read()
    if value.startswith("@"):
        return Path(value[1:]).read_text(encoding="utf-8")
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
    request = _text_arg(a.request)
    if not request.strip():
        p.error("the request is empty")
    gen = make_generator(a.server, a.api_model, a.api_key_env) if a.server else None
    if a.file is not None:
        draft, first = Path(a.file).read_text(encoding="utf-8"), "file"
    else:
        draft, first = gen.one(request, a.max_new_tokens), "model draft"  # type: ignore[union-attr]
    lines: list[str] = []
    say: Callable[[str], None] = lines.append if a.json else print
    if not a.json:
        print("Request: " + safe(request.strip(), keep=""))
        print("")
    res = fix(request, draft, gen, a.rounds, a.max_new_tokens, first, say)
    if a.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=2))
    else:
        report(res, a.rounds)
    if a.out:
        Path(a.out).write_text(res.final, encoding="utf-8")
    return 0 if res.passes else 1


if __name__ == "__main__":
    raise SystemExit(main())
