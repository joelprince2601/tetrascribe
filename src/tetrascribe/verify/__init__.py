"""Five-layer verifier. `verify_text` is the single entry point used by the gate, eval and CLI."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from typing import Any

from ..ir import IR, ir_equal
from ..parse_back import parse_back
from .catalog_check import check_catalog
from .lint import audit_first_violation, lint
from .schema import check_schema
from .simulate import Unsupported, simulate
from .syntax import is_refusal, strip_fence, check_syntax


@dataclass
class VerifyResult:
    refusal: bool = False
    parsed: bool = False
    syntax_ok: bool = False
    schema_ok: bool = False
    catalog_ok: bool = False
    lint_ok: bool = False
    errors: dict[str, list[str]] = field(default_factory=dict)
    lint_findings: list[str] = field(default_factory=list)
    ir: IR | None = None
    doc: dict[str, Any] | None = None
    # filled when gold is given
    ir_match: bool | None = None
    verdicts: list[str] | None = None
    trace_correct: int | None = None
    trace_total: int | None = None
    behavior_ok: bool | None = None
    over_blocks: int | None = None
    over_block_opportunities: int | None = None
    audit_first_violation: bool | None = None

    @property
    def valid(self) -> bool:
        return self.syntax_ok and self.schema_ok and self.catalog_ok

    def to_dict(self) -> dict[str, Any]:
        """Every field except the parsed document, which is untrusted and never copied here."""
        d = asdict(replace(self, doc=None))
        d.pop("doc", None)
        d["valid"] = self.valid
        return d


def _guard(layer, doc: dict[str, Any], name: str) -> list[str]:
    try:
        return layer(doc)
    except Exception as e:  # noqa: BLE001
        return [f"{name} layer could not interpret the document ({type(e).__name__})"]


def verify_text(
    text: str,
    gold_ir: IR | None = None,
    traces: list[dict[str, Any]] | None = None,
    gold_verdicts: list[str] | None = None,
) -> VerifyResult:
    r = VerifyResult()
    text = strip_fence(text)
    if is_refusal(text):
        r.refusal = True
        return r
    doc, errs = check_syntax(text)
    r.parsed = doc is not None
    r.errors["syntax"] = errs
    r.syntax_ok = doc is not None and not errs
    if doc is None:
        return r
    r.doc = doc
    # untrusted input: a layer that cannot interpret the document fails closed instead of raising
    r.errors["schema"] = _guard(check_schema, doc, "schema")
    r.schema_ok = not r.errors["schema"]
    r.errors["catalog"] = _guard(check_catalog, doc, "catalog")
    r.catalog_ok = not r.errors["catalog"]
    try:
        r.lint_findings = lint(doc)
    except Exception as e:  # malformed structure that slipped past schema
        r.lint_findings = [f"E_LINT_CRASH: {type(e).__name__}"]
    r.lint_ok = not r.lint_findings
    try:
        r.ir = parse_back(doc) if r.valid else None
    except Exception:  # noqa: BLE001 - valid by schema and catalog but outside the IR: no read-back, no replay
        r.ir = None
    if gold_ir is not None:
        r.ir_match = ir_equal(r.ir, gold_ir)
        try:
            r.audit_first_violation = audit_first_violation(doc, gold_ir["mode"])
        except Exception:  # noqa: BLE001
            r.audit_first_violation = True
    if traces is not None and gold_verdicts is not None:
        r.trace_total = len(traces)
        try:
            got = simulate(doc, traces) if r.valid else None
        except Exception:  # noqa: BLE001 - Unsupported, or a shape the simulator cannot model
            got = None
        r.verdicts = got
        if got is None:
            r.trace_correct = 0
            r.behavior_ok = False
            r.over_blocks = None
        else:
            r.trace_correct = sum(g == w for g, w in zip(got, gold_verdicts))
            r.behavior_ok = r.trace_correct == r.trace_total
            opp = [i for i, w in enumerate(gold_verdicts) if w != "block"]
            r.over_block_opportunities = len(opp)
            r.over_blocks = sum(1 for i in opp if got[i] == "block")
    return r
