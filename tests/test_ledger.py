"""Credit ledger: parallel launches and settles must attribute every credit to the right stage."""
import json
import threading
import time

import pytest

import tetrascribe.adaption_pipeline.client as C


@pytest.fixture
def ledger(tmp_path, monkeypatch):
    monkeypatch.setattr(C, "LEDGER", tmp_path / "ledger.json")
    monkeypatch.setattr(C, "RUNS", tmp_path / "runs.jsonl")
    monkeypatch.setattr(C, "LOCK", tmp_path / ".lock")
    bal = {"v": 1250.0}
    monkeypatch.setattr(C, "balance", lambda client: bal["v"])
    return bal


def _launch(bal, stage, cost):
    class Res:
        dataset_id = stage

    def run():
        bal["v"] -= cost
        return Res()

    C.guarded(stage, lambda: type("E", (), {"estimated_credits": cost})(), run, {}, client=object(), max_credits=30)


@pytest.mark.parametrize("order", ["abc", "cba", "bac", "acb"])
def test_overlapping_stages_settle_exactly(ledger, order):
    threads = [threading.Thread(target=_launch, args=(ledger, n, c)) for n, c in (("a", 1.0), ("b", 4.0), ("c", 2.5))]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    extra = {"a": 0.7, "b": 0.0, "c": 0.3}  # charges billed at completion
    for n in order:
        ledger["v"] -= extra[n]
        time.sleep(0.01)
        C.settle(n, object())
    got = {e["stage"]: e["actual_credits"] for e in json.loads(C.LEDGER.read_text())["entries"] if e["kind"] == "run"}
    assert got == {"a": 1.7, "b": 4.0, "c": 2.8}
    assert C.spent() == pytest.approx(8.5)
    assert not C.LOCK.exists()


def test_over_cap_is_refused_before_launch(ledger):
    with pytest.raises(C.BudgetError):
        _launch(ledger, "big", 31.0)
    assert ledger["v"] == 1250.0
    assert C.unsettled("big") is None


class _RateLimited(Exception):
    status_code = 429


def test_rate_limited_launch_retries_once_and_charges_once(ledger, monkeypatch):
    monkeypatch.setattr(C, "RATE_LIMIT_PAD", 0.0)
    calls = {"n": 0}

    class Res:
        dataset_id = "ds"

    def run():
        calls["n"] += 1
        if calls["n"] == 1:
            raise _RateLimited("Rate limit exceeded for launch requests. Retry after 0 seconds.")
        ledger["v"] -= 2.0
        return Res()

    C.guarded("rl", lambda: type("E", (), {"estimated_credits": 2.0})(), run, {}, client=object(), max_credits=30)
    C.settle("rl", object())
    runs = [e for e in json.loads(C.LEDGER.read_text())["entries"] if e["kind"] == "run"]
    assert calls["n"] == 2 and len(runs) == 1 and runs[0]["actual_credits"] == 2.0
    assert not C.LOCK.exists()


def test_other_errors_are_not_retried(ledger):
    def run():
        raise ValueError("bad request")

    with pytest.raises(ValueError):
        C.guarded("bad", lambda: type("E", (), {"estimated_credits": 1.0})(), run, {}, client=object(), max_credits=30)
    assert C.retry_after_seconds(ValueError("x")) is None
    assert C.retry_after_seconds(_RateLimited("Retry after 2230 seconds.")) == 2230.0


def test_retry_reuses_the_estimate(ledger, monkeypatch):
    monkeypatch.setattr(C, "RATE_LIMIT_PAD", 0.0)
    n = {"est": 0, "run": 0}

    def est():
        n["est"] += 1
        return type("E", (), {"estimated_credits": 1.0})()

    def run():
        n["run"] += 1
        if n["run"] < 3:
            raise _RateLimited("Retry after 0 seconds.")
        return type("R", (), {"dataset_id": "d"})()

    C.guarded("memo", est, run, {}, client=object(), max_credits=30, probe=False)
    assert n == {"est": 1, "run": 3}
