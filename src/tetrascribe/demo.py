"""The verifier view shown to people: layer results, findings, a plain-English read-back and an event replay.

Shared by the browser playground (docs/verify.html, running this package under Pyodide) and the Gradio app. It needs no
model and no network: it only parses, validates and simulates the policy text it is given.
"""
from __future__ import annotations

from typing import Any

from .data.intents import intent_for
from .data.traces import traces_for
from .verify import verify_text

VERBS = ("Alert", "Audit", "Log", "Report", "Monitor", "Flag", "Record", "Watch", "Track", "Kill", "Terminate", "SIGKILL",
         "Block", "Deny", "Prevent", "Reject")


def read_back(ir: dict) -> str:
    """The parsed policy restated in English by the same deterministic grammar that wrote the training intents."""
    first = ""
    for seed in range(40):
        try:
            text = intent_for(ir, seed=seed)
        except Exception:  # noqa: BLE001 - shapes outside the template grammar get no read-back
            return ""
        first = first or text
        if text.startswith(VERBS):
            return text
    return first


def replay(ir: dict, seed: int = 0) -> list[dict[str, Any]]:
    """Sample events around the policy's own match values, each with the verdict the simulator gives."""
    events, verdicts = traces_for(ir, seed=seed)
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
    if res.ir is not None:
        out["readback"] = read_back(res.ir)
        try:
            out["replay"] = replay(res.ir)
        except Exception:  # noqa: BLE001 - a policy the simulator cannot model still gets its layer results
            out["replay"] = []
    return out
