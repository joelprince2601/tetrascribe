"""Verifier gate: a training row is kept only if it passes every layer."""
from __future__ import annotations

import re

from ..ir import IR
from ..verify import verify_text
from .traces import traces_for

REFUSAL_RE = re.compile(r"^# CANNOT_GENERATE: [^\n]{10,200}$")


def gate_policy(completion: str, ir: IR) -> list[str]:
    """Empty list = row passes."""
    events, gold = traces_for(ir)
    r = verify_text(completion, gold_ir=ir, traces=events, gold_verdicts=gold)
    problems = []
    if r.refusal:
        return ["completion is a refusal"]
    if not r.syntax_ok:
        problems.append("syntax")
    if not r.schema_ok:
        problems.append("schema")
    if not r.catalog_ok:
        problems.append("catalog")
    if not r.ir_match:
        problems.append("parse_back_mismatch")
    if not r.lint_ok:
        problems.append("lint:" + ",".join(r.lint_findings))
    if not r.behavior_ok:
        problems.append("behavior")
    if "none" not in gold or all(v == "none" for v in gold):
        problems.append("traces_not_discriminative")
    return problems


def gate_refusal(completion: str) -> list[str]:
    c = completion.strip()
    problems = []
    if not REFUSAL_RE.match(c):
        problems.append("refusal_format")
    if "apiVersion" in c or "kprobes" in c:
        problems.append("refusal_contains_yaml")
    return problems
