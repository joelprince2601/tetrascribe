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
