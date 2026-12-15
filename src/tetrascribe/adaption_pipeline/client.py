"""Single entry point for every credit-consuming Adaption call.

Rules (PROJECT.md section 0.2):
- estimate first where the API supports it
- refuse to run if the estimate exceeds the remaining budget in ledger.json
- log dataset_id, run_id, estimated and actual credits (balance diff) to ledger.json and runs.jsonl
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Callable

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[3]
LEDGER = ROOT / "ledger.json"
RUNS = ROOT / "runs.jsonl"
TOTAL_CREDITS = 1250.0


class BudgetError(RuntimeError):
    pass


def get_client():
    load_dotenv(ROOT / ".env")
    if not os.environ.get("ADAPTION_API_KEY"):
        raise SystemExit("ADAPTION_API_KEY is not set. Put it in tetrascribe/.env (see .env.example).")
    from adaption import Adaption

    return Adaption()


def _load_ledger() -> dict[str, Any]:
    if LEDGER.exists():
        return json.loads(LEDGER.read_text())
    return {"total_credits": TOTAL_CREDITS, "entries": []}


def _save_ledger(led: dict[str, Any]) -> None:
    LEDGER.write_text(json.dumps(led, indent=2))


def spent(led: dict[str, Any] | None = None) -> float:
    led = led or _load_ledger()
    total = 0.0
    for e in led["entries"]:
        if e.get("kind") != "run":
            continue
        a = e.get("actual_credits")
        total += float(a if a is not None else e.get("estimated_credits") or 0)
    return total


def remaining() -> float:
    led = _load_ledger()
    return float(led["total_credits"]) - spent(led)


def log_run(record: dict[str, Any]) -> None:
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), **record}
    with RUNS.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, default=str) + "\n")


def balance(client) -> float | None:
    """Available credits, read from a free invent estimate (no balance endpoint exists)."""
    try:
        doms = client.datasets.invent_domains().domains
        code = doms[0].code
        est = client.datasets.invent(domains=[code], rows=1, estimate=True)
        return float(est.available_credits) if est.available_credits is not None else None
    except Exception as e:  # never block a stage on the balance probe
        print(f"[balance] unavailable: {type(e).__name__}: {e}")
        return None


def _est_value(resp: Any) -> float:
    for f in ("estimated_credits_consumed", "estimated_credits"):
        v = getattr(resp, f, None)
        if v is not None:
            return float(v)
    raise RuntimeError(f"no estimate field on {type(resp).__name__}")


def guarded(
    stage: str,
    estimate_fn: Callable[[], Any] | None,
    run_fn: Callable[[], Any],
    meta: dict[str, Any],
    client=None,
    estimate_only: bool = False,
    max_credits: float | None = None,
    confirm_unestimated: bool = False,
) -> Any:
    """Estimate, check the budget, run, and log. Returns run_fn's result (or None if estimate_only)."""
    led = _load_ledger()
    left = float(led["total_credits"]) - spent(led)
    est = None
    if estimate_fn is not None:
        est = _est_value(estimate_fn())
        print(f"[{stage}] estimate: {est:.1f} credits (ledger remaining {left:.1f})")
        led["entries"].append({"kind": "estimate", "stage": stage, "estimated_credits": est, **meta,
                               "ts": time.strftime("%Y-%m-%dT%H:%M:%S")})
        _save_ledger(led)
        if est > left:
            raise BudgetError(f"{stage}: estimate {est} exceeds remaining budget {left}")
        if max_credits is not None and est > max_credits:
            raise BudgetError(f"{stage}: estimate {est} exceeds the cap {max_credits} for this stage")
    elif not confirm_unestimated and not estimate_only:
        raise BudgetError(f"{stage}: no estimate available; pass --confirm to run it anyway")
    if estimate_only:
        return None
    before = balance(client) if client is not None else None
    result = run_fn()
    entry = {
        "kind": "run", "stage": stage, "estimated_credits": est, "actual_credits": None,
        "balance_before": before, "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), **meta,
    }
    for attr in ("dataset_id", "run_id", "id"):
        v = getattr(result, attr, None)
        if v is not None:
            entry[attr] = v
    led = _load_ledger()
    led["entries"].append(entry)
    _save_ledger(led)
    log_run({"stage": stage, **{k: v for k, v in entry.items() if k != "kind"}})
    return result


def settle(stage: str, client) -> None:
    """After a stage finishes, record the actual spend from the balance diff."""
    led = _load_ledger()
    for e in reversed(led["entries"]):
        if e.get("kind") == "run" and e.get("stage") == stage and e.get("actual_credits") is None:
            after = balance(client)
            e["balance_after"] = after
            if after is not None and e.get("balance_before") is not None:
                e["actual_credits"] = round(e["balance_before"] - after, 2)
            _save_ledger(led)
            print(f"[{stage}] actual credits: {e.get('actual_credits')}")
            return
