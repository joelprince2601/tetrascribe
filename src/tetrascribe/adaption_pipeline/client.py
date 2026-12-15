"""Single entry point for every credit-consuming Adaption call.

Rules (PROJECT.md section 0.2):
- estimate first where the API supports it
- refuse to run if the estimate exceeds the remaining budget in ledger.json
- log dataset_id, run_id, estimated and actual credits (balance diff) to ledger.json and runs.jsonl
"""
from __future__ import annotations

import contextlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[3]
LEDGER = ROOT / "ledger.json"
RUNS = ROOT / "runs.jsonl"
LOCK = ROOT / ".adaption.lock"
TOTAL_CREDITS = 1250.0


@contextlib.contextmanager
def locked(timeout: float = 600):
    """Cross-process lock so parallel stages never race on ledger.json, the state file or a launch's balance diff."""
    t0 = time.time()
    while True:
        try:
            fd = os.open(LOCK, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            break
        except FileExistsError:
            if time.time() - LOCK.stat().st_mtime > timeout:  # stale lock from a killed process
                LOCK.unlink(missing_ok=True)
                continue
            if time.time() - t0 > timeout:
                raise TimeoutError(f"could not take {LOCK.name}")
            time.sleep(0.5)
    try:
        yield
    finally:
        LOCK.unlink(missing_ok=True)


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
    """Available credits, read from a free invent estimate (no balance endpoint exists).

    The estimate is a POST to a launch endpoint and appears to count toward Adaption's launch rate limit, so data
    stages skip it (probe=False) and only training, which has no estimate, reads the balance before and after.
    """
    try:
        doms = client.datasets.invent_domains().domains
        code = doms[0].code
        est = client.with_options(max_retries=0).datasets.invent(domains=[code], rows=1, estimate=True)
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
    probe: bool = True,
) -> Any:
    """Estimate, check the budget, run, and log. Returns run_fn's result (or None if estimate_only).

    The whole sequence runs under a cross-process lock, so launches are serialized and the launch charge
    (balance just before minus balance just after) belongs to this stage alone.

    Adaption caps launches per time window (HTTP 429 "Rate limit exceeded for launch requests. Retry after N
    seconds"; estimates are not capped). On a 429 we sleep outside the lock, so other stages can still settle,
    and retry up to RATE_LIMIT_RETRIES times. run_fn must pass an idempotency key so a retry cannot double-launch.
    """
    if estimate_fn is not None:  # a retry after a 429 reuses the estimate: estimates count toward the launch quota
        first, memo = estimate_fn, []

        def estimate_fn():  # noqa: F811
            if not memo:
                memo.append(first())
            return memo[0]
    for attempt in range(RATE_LIMIT_RETRIES + 1):
        try:
            with locked():
                return _guarded(stage, estimate_fn, run_fn, meta, client if probe else None, estimate_only, max_credits,
                                confirm_unestimated)
        except Exception as e:  # noqa: BLE001
            wait = retry_after_seconds(e)
            if wait is None or attempt == RATE_LIMIT_RETRIES or os.environ.get("TETRASCRIBE_NO_RATE_WAIT"):
                raise
            until = time.strftime("%H:%M:%S", time.localtime(time.time() + wait + RATE_LIMIT_PAD))
            print(f"[{stage}] launch rate-limited; sleeping {wait + RATE_LIMIT_PAD:.0f}s until {until}, then retrying", flush=True)
            log_run({"stage": stage, "event": "rate_limited", "retry_after_s": wait})
            time.sleep(wait + RATE_LIMIT_PAD)
    raise AssertionError("unreachable")


RATE_LIMIT_RETRIES = 4
RATE_LIMIT_PAD = 20.0


def retry_after_seconds(e: Exception) -> float | None:
    """Seconds to wait if e is a launch rate-limit error, else None."""
    if getattr(e, "status_code", None) != 429 and type(e).__name__ != "RateLimitError":
        return None
    resp = getattr(e, "response", None)
    hdr = getattr(resp, "headers", None) or {}
    for k in ("retry-after", "Retry-After"):
        if hdr.get(k):
            try:
                return float(hdr[k])
            except ValueError:
                pass
    m = re.search(r"[Rr]etry after (\d+)", str(e))
    return float(m.group(1)) if m else 600.0


def _guarded(stage, estimate_fn, run_fn, meta, client, estimate_only, max_credits, confirm_unestimated) -> Any:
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
    after_launch = balance(client) if client is not None else None
    entry = {
        "kind": "run", "stage": stage, "estimated_credits": est, "actual_credits": None,
        "balance_before": before, "balance_after_launch": after_launch,
        "launch_charge": round(before - after_launch, 2) if before is not None and after_launch is not None else None,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"), "t": time.time(), **meta,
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


def unsettled(stage: str) -> dict[str, Any] | None:
    """The latest launched-but-not-settled run entry for a stage (used to resume waiting after a restart)."""
    for e in reversed(_load_ledger()["entries"]):
        if e.get("kind") == "run" and e.get("stage") == stage:
            return e if e.get("actual_credits") is None else None
    return None


def last_run(stage: str) -> dict[str, Any] | None:
    for e in reversed(_load_ledger()["entries"]):
        if e.get("kind") == "run" and e.get("stage") == stage:
            return e
    return None


def _charge(e: dict[str, Any]) -> float:
    for k in ("launch_charge", "actual_credits", "estimated_credits"):
        if e.get(k) is not None:
            return float(e[k])
    return 0.0


def settle(stage: str, client, probe: bool = True) -> None:
    """After a stage finishes, record its actual spend.

    actual = (balance before launch - balance now) - what other runs were charged while this one was in flight:
    runs launched after it (their settled actual, else their launch charge), plus any completion-time charge
    (actual - launch charge) of earlier runs that settled during its flight. Adaption data jobs appear to be
    charged at launch, so the launch charge is the usual case. If the balance cannot be read, the launch charge
    (or the estimate) is used.
    """
    with locked():
        led = _load_ledger()
        runs = [e for e in led["entries"] if e.get("kind") == "run"]
        for e in reversed(runs):
            if e.get("stage") != stage or e.get("actual_credits") is not None:
                continue
            if not probe:
                e["actual_credits"] = e["launch_charge"] if e.get("launch_charge") is not None else (e.get("estimated_credits") or 0.0)
                e["actual_basis"] = ("launch_charge" if e.get("launch_charge") is not None else
                                     "estimate (balance probes off to save launch-rate quota; every pilot's charge equalled its estimate)")
                e["settled_at"], e["settled_t"] = time.strftime("%Y-%m-%dT%H:%M:%S"), time.time()
                _save_ledger(led)
                print(f"[{stage}] actual credits: {e['actual_credits']} ({e['actual_basis']})")
                return
            after = balance(client)
            e["balance_after"] = after
            i = runs.index(e)
            between = runs[i + 1:]  # launched after e (the ledger is appended in launch order under the lock)
            late = [o for o in runs[:i] if o.get("settled_t", 0) >= e.get("t", 0) and o.get("launch_charge") is not None
                    and o.get("actual_credits") is not None]
            if after is not None and e.get("balance_before") is not None:
                others = sum(o["actual_credits"] if o.get("actual_credits") is not None else _charge(o) for o in between)
                others += sum(o["actual_credits"] - o["launch_charge"] for o in late)
                others = round(others, 2)
                between = between + late
                e["actual_credits"] = round(e["balance_before"] - after - others, 2)
                e["actual_basis"] = f"balance_diff minus {others} launched by {len(between)} overlapping runs" if between else "balance_diff"
            elif e.get("launch_charge") is not None:
                e["actual_credits"], e["actual_basis"] = e["launch_charge"], "launch_charge"
            else:
                e["actual_credits"], e["actual_basis"] = e.get("estimated_credits") or 0.0, "estimate (balance unavailable)"
            e["settled_at"], e["settled_t"] = time.strftime("%Y-%m-%dT%H:%M:%S"), time.time()
            _save_ledger(led)
            print(f"[{stage}] actual credits: {e['actual_credits']} ({e['actual_basis']})")
            return
