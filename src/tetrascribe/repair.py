"""Verifier-guided self-repair: show the model its own draft next to what the checkers found, and ask for a fix.

A verifier that only rejects leaves the person stuck with a policy they cannot use. A repair turn gives the model the
request, its draft and the findings of the verifier (`tetrascribe.verify`) and the request guard (`tetrascribe.guard`),
and asks for the corrected policy, or for a refusal line when the request cannot be expressed or must be refused.

    from tetrascribe.repair import findings_for, needs_repair, repair_prompt
    found = findings_for(request, draft)          # [] when neither checker objects
    if found:
        prompt = repair_prompt(request, draft, found)   # the user turn for the model

Everything here is deterministic: the same request and draft give the same findings and the same prompt.

What the findings cover. The verifier's syntax, CRD schema and hook catalog errors, every lint finding, and every guard
flag (guard notes and "cannot tell" items are left out). The behavior replay layer needs gold verdicts, which a repair
turn never has, so it does not contribute. A refusal draft has no findings: neither checker reads a refusal.
"""
from __future__ import annotations

import math

from .guard import guard
from .verify import verify_text
from .verify.syntax import REFUSAL_PREFIX, strip_fence

LAYERS = ("syntax", "schema", "catalog")
PER_LAYER = 4  # at most this many errors from one verifier layer
MAX_FINDINGS = 12  # at most this many lines in a prompt
MAX_FINDING_CHARS = 240
# Prompt budgets in estimated tokens (see estimate_tokens). The eval runs at 4096 context with 700 new tokens, so a
# prompt must stay below 3,396 tokens. Request, draft and findings budgets plus the fixed text (about 200) come to at
# most about 3,200 estimated tokens, and the estimate is above the real count for every training prompt.
REQUEST_TOKENS = 900
DRAFT_TOKENS = 1100
FINDINGS_TOKENS = 1000
REQUEST_CUT = "[request truncated: {what} not shown]"
DRAFT_CUT = "# [draft truncated: {what} not shown]"
FINDINGS_CUT = "- [{n} more finding{s} not shown]"
# Unicode blocks counted as one token per character: Latin-1 and Latin Extended (Spanish), Greek and Cyrillic,
# Devanagari to Tamil (Hindi, Bengali, Tamil), and General Punctuation (curly quotes, zero-width joiners). Hindi, Bengali
# and Tamil requests average 1.6 to 1.9 characters per Qwen3.5 token; random code points from these blocks take 0.9 to
# 1.7 tokens each. Any other character is counted as its UTF-8 bytes, which a byte-level BPE tokenizer never exceeds:
# random emoji take 2.8 tokens each and random CJK 1.7, so one per character undercounted them.
ONE_TOKEN_BLOCKS = ((0x80, 0x24F), (0x370, 0x4FF), (0x900, 0xBFF), (0x2000, 0x206F))

INSTRUCTION = (
    "Answer with only the corrected TracingPolicy YAML, no prose and no code fence. Change only what the findings "
    "and the request require; if there are no findings, return the draft unchanged. If the request cannot be "
    f'expressed with the supported hooks or must be refused, answer with one line: "{REFUSAL_PREFIX} <reason>".'
)


def _wide(c: str) -> int:
    """Estimated tokens for one non-ASCII character (see ONE_TOKEN_BLOCKS)."""
    o = ord(c)
    if any(a <= o <= b for a, b in ONE_TOKEN_BLOCKS):
        return 1
    return len(c.encode("utf-8", "surrogatepass"))


def estimate_tokens(text: str) -> int:
    """A conservative token count for the Qwen3.5 tokenizer without loading it: ASCII text averages 2.9 (YAML) to 3.9
    (English) characters per token, Indic scripts 1.6 to 1.9, and no training row is denser than 1.14 characters per
    token for any script or 2.25 for YAML. Counting 2.2 ASCII characters or 1 character of the scripts in
    ONE_TOKEN_BLOCKS as a token overestimates every one of them; any other character counts as its UTF-8 bytes."""
    ascii_chars = sum(1 for c in text if ord(c) < 128)
    return math.ceil(ascii_chars / 2.2 + sum(_wide(c) for c in text if ord(c) >= 128))


def _lines(n: int) -> str:
    return f"{n} more line{'s' * (n != 1)}"


def clip(text: str, budget: int, note: str) -> str:
    """The text cut after the last whole line that fits, with a note saying what was dropped, all within `budget`
    estimated tokens. Deterministic. A first line longer than the budget is cut by characters."""
    text = text.rstrip("\n")
    if estimate_tokens(text) <= budget:
        return text
    widest = note.format(what=f"the last {len(text)} characters of the first line and {_lines(text.count(chr(10)) + 1)}")
    budget = max(1, budget - estimate_tokens(widest) - 1)  # room for the note on its own line
    lines = text.split("\n")
    kept: list[str] = []
    used = 0
    for line in lines:
        cost = estimate_tokens(line + "\n")
        if used + cost > budget:
            break
        kept.append(line)
        used += cost
    if kept:
        return "\n".join(kept + [note.format(what=_lines(len(lines) - len(kept)))])
    head: list[str] = []  # one enormous first line: keep as many characters as fit
    cost = 0.0
    for c in lines[0]:
        cost += _wide(c) if ord(c) >= 128 else 1 / 2.2
        if cost > budget:
            break
        head.append(c)
    rest = len(lines[0]) - len(head)
    what = f"the last {rest} characters of the first line" + (f" and {_lines(len(lines) - 1)}" if len(lines) > 1 else "")
    return "\n".join(["".join(head), note.format(what=what)])


def _short(s: str) -> str:
    s = " ".join(str(s).split())
    return s if len(s) <= MAX_FINDING_CHARS else s[: MAX_FINDING_CHARS - 3].rstrip() + "..."


def findings_for(request: str, draft: str) -> list[str]:
    """Short, specific, deterministic finding lines for a draft answer to a request. Empty means nothing to fix.

    Lines look like "catalog: kprobes[0]: hook 'sys_openat' is not in the catalog", "lint: U_BROAD_PREFIX: ..." or
    "guard: VALUE_MISSING: ...", in layer order: syntax, schema, catalog, lint, guard.
    """
    text = str(draft or "")
    r = verify_text(text)
    if r.refusal:
        return []
    out: list[str] = []
    for layer in LAYERS:
        out += [f"{layer}: {_short(e)}" for e in (r.errors.get(layer) or [])[:PER_LAYER]]
    out += [f"lint: {_short(f)}" for f in r.lint_findings]
    if r.parsed:
        rep = guard(str(request or ""), strip_fence(text))
        out += [f"guard: {f.code}: {_short(f.message)}" for f in rep.findings if f.severity == "flag"]
    return list(dict.fromkeys(out))[:MAX_FINDINGS]


def needs_repair(request: str, draft: str) -> bool:
    """True when the verifier or the request guard objects to the draft."""
    return bool(findings_for(request, draft))


def finding_lines(findings: list[str]) -> list[str]:
    """The findings as prompt lines: at most MAX_FINDINGS lines of at most MAX_FINDING_CHARS characters, and at most
    FINDINGS_TOKENS estimated tokens in all, with a last line counting the findings not shown. Deterministic."""
    found = list(findings)
    lines = [f"- {_short(f)}" for f in found[:MAX_FINDINGS]]
    if not lines:
        return ["- none"]
    if estimate_tokens("\n".join(lines)) <= FINDINGS_TOKENS and len(found) == len(lines):
        return lines
    widest = FINDINGS_CUT.format(n=len(found), s="s")
    budget = FINDINGS_TOKENS - estimate_tokens(widest) - 1
    kept: list[str] = []
    used = 0
    for line in lines:
        cost = estimate_tokens(line + "\n")
        if used + cost > budget:
            break
        kept.append(line)
        used += cost
    rest = len(found) - len(kept)
    return kept + [FINDINGS_CUT.format(n=rest, s="s" * (rest != 1))]


def repair_prompt(request: str, draft: str, findings: list[str]) -> str:
    """The user turn of a repair round. The model must answer with only the corrected YAML, or with a single
    "# CANNOT_GENERATE: <reason>" line. Long requests, drafts and findings are cut deterministically (see clip and
    finding_lines)."""
    req = clip(str(request or "").strip(), REQUEST_TOKENS, REQUEST_CUT)
    body = strip_fence(str(draft or "")).rstrip("\n") if str(draft or "").strip() else "(empty)"
    body = clip(body, DRAFT_TOKENS, DRAFT_CUT)
    lines = finding_lines(findings)
    return "\n".join([
        "Repair this Tetragon TracingPolicy.",
        "",
        "Request:",
        req,
        "",
        "Draft:",
        body,
        "",
        "Findings from the verifier and the request guard:",
        *lines,
        "",
        INSTRUCTION,
    ])
