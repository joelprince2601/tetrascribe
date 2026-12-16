"""The verifier view shown to people: layer results, findings, a plain-English read-back and an event replay.

Shared by the browser playground (docs/verify.html, running this package under Pyodide) and the Gradio app. It needs no
model and no network: it only parses, validates and simulates the policy text it is given.
"""
from __future__ import annotations

from typing import Any

import yaml

from . import readback
from .data.traces import traces_for
from .render import render
from .verify import verify_text
from .verify.simulate import simulate


def read_back(policy: dict) -> str:
    """The policy restated in English from its own fields (readback.read_back).

    Takes a policy document, or an IR (as parse_back returns it), which is rendered to its policy first. Says
    readback.NO_READBACK for a shape the read-back does not cover.
    """
    if "spec" not in policy:  # an IR
        try:
            policy = yaml.safe_load(render(policy))
        except Exception:  # noqa: BLE001 - not a renderable IR
            return readback.NO_READBACK
    return readback.read_back(policy)


def replay(ir: dict, seed: int = 0, doc: dict | None = None) -> list[dict[str, Any]]:
    """Sample events around the policy's own match values, each with the verdict the simulator gives.

    The events come from the IR; the verdicts from simulating `doc`, the policy as written, when it is given (the IR's
    own rendering otherwise).
    """
    events, verdicts = traces_for(ir, seed=seed)
    if doc is not None:
        verdicts = simulate(doc, events)
    rows = []
    for ev, v in zip(events, verdicts):
        what = ev.get("path") or (f"{ev.get('daddr')}:{ev.get('dport')}" if ev.get("daddr") else ev.get("syscall", ""))
        labels = ",".join(f"{k}={x}" for k, x in (ev.get("pod_labels") or {}).items()) or "(host)"
        rows.append({"event": ev["t"], "process": ev["process"], "target": what, "pod_labels": labels,
                     "namespace": ev.get("namespace") or "", "verdict": v})
    return rows


def check(text: str) -> dict[str, Any]:
    """Everything the UI shows for one policy (or refusal) text."""
    res = verify_text(text)
    if res.refusal:
        reason = text.split(":", 1)[-1].strip() if ":" in text else text.strip()
        return {"refusal": True, "reason": reason}
    findings = [f"{layer}: {e}" for layer, errs in res.errors.items() for e in errs] + list(res.lint_findings)
    out: dict[str, Any] = {
        "refusal": False, "parsed": bool(res.parsed),
        "layers": {"syntax": res.syntax_ok, "schema": res.schema_ok, "catalog": res.catalog_ok,
                   "lint": res.lint_ok if res.parsed else None},
        "findings": findings, "ir": res.ir, "readback": "", "replay": [],
    }
    if res.valid and res.doc is not None:
        out["readback"] = readback.read_back(res.doc)
    if res.ir is not None:
        try:
            out["replay"] = replay(res.ir, doc=res.doc)
        except Exception:  # noqa: BLE001 - a policy the simulator cannot model still gets its layer results
            out["replay"] = []
    return out
