"""Evaluation and release plumbing: subset sampling, resumable generation, common-id scoring, checkpoint extraction."""
from __future__ import annotations

import io
import json
import tarfile

import pytest

from tetrascribe.adaption_pipeline.run import _extract_checkpoint
from tetrascribe.data.handwritten import mk
from tetrascribe.eval import report
from tetrascribe.eval.run_eval import run_set
from tetrascribe.eval.subset import stratified
from tetrascribe.ir import validate_ir


def _items(n: int) -> list[dict]:
    fams = ["file_access", "exec_control", "egress", "syscall_by_binary"]
    return [{"id": f"x-{i:03d}", "prompt": f"p{i}", "gold_kind": "policy", "language": "en", "gold_yaml": f"y{i}",
             "meta": {"family": fams[i % 4]}} for i in range(n)]


def test_stratified_is_deterministic_proportional_and_ordered():
    items = _items(200)
    a = stratified(items, 40, seed=1)
    b = stratified(items, 40, seed=1)
    assert [x["id"] for x in a] == [x["id"] for x in b]
    assert len(a) == 40
    assert {x["meta"]["family"] for x in a} == {"file_access", "exec_control", "egress", "syscall_by_binary"}
    assert [x["id"] for x in a] == sorted(x["id"] for x in a)  # original order kept
    assert stratified(items, 500, seed=1) == items


class FakeGen:
    def __init__(self, fail_after: int | None = None):
        self.calls = 0
        self.fail_after = fail_after

    def one(self, prompt: str, max_new_tokens: int) -> str:
        self.calls += 1
        if self.fail_after is not None and self.calls > self.fail_after:
            raise RuntimeError("server went away")
        return "OUT:" + prompt


def test_run_set_resumes_from_partial_and_from_finished(tmp_path):
    items = _items(10)
    out = tmp_path / "t1.jsonl"
    with pytest.raises(RuntimeError):
        run_set(FakeGen(fail_after=4), "tuned", items, out, batch_size=1, concurrency=1, max_new_tokens=10)
    part = tmp_path / "t1.partial.jsonl"
    assert part.exists() and len(part.read_text().splitlines()) == 4
    g = FakeGen()
    rows = run_set(g, "tuned", items, out, batch_size=1, concurrency=2, max_new_tokens=10)
    assert g.calls == 6 and not part.exists()
    assert [r["id"] for r in rows] == [x["id"] for x in items]
    g2 = FakeGen()
    run_set(g2, "tuned", items, out, batch_size=1, concurrency=2, max_new_tokens=10)
    assert g2.calls == 0  # a finished set is never regenerated
    g3 = FakeGen()
    run_set(g3, "tuned", _items(12), out, batch_size=1, concurrency=2, max_new_tokens=10)
    assert g3.calls == 2  # only the new ids


def test_common_ids_intersects_per_set_and_ignores_gold():
    res = {"a": {"t1": [{"id": "1"}, {"id": "2"}], "t3": [{"id": "9"}]},
           "b": {"t1": [{"id": "2"}, {"id": "3"}]},
           "gold": {"t1": [{"id": "1"}]}}
    assert report.common_ids(res) == {"t1": {"2"}, "t3": {"9"}}
    big = {"a": {"t1": [{"id": str(i)} for i in range(20)]}, "b": {"t1": [{"id": str(i)} for i in range(19)]},
           "small": {"t1": [{"id": "3"}, {"id": "4"}]}}
    assert report.common_ids(big) == {"t1": {str(i) for i in range(19)}}  # a 2-item arm does not shrink the table


def test_zstd_checkpoint_is_extracted(tmp_path):
    zstandard = pytest.importorskip("zstandard")
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = json.dumps({"r": 16}).encode()
        info = tarfile.TarInfo("adapter_config.json")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    arch = tmp_path / "ckpt.tgz"
    arch.write_bytes(zstandard.ZstdCompressor().compress(buf.getvalue()))
    _extract_checkpoint(arch, tmp_path / "out")
    assert json.loads((tmp_path / "out" / "adapter_config.json").read_text()) == {"r": 16}


def test_syscall_policy_without_binaries_needs_scope_only_when_enforcing():
    assert validate_ir(mk("sys_ptrace")) == []                                   # audit every ptrace: fine
    assert validate_ir(mk("sys_mount", "enforce", "Override", ns="tenant-a")) == []  # scoped by namespace
    errs = validate_ir(mk("sys_mount", "enforce", "Override"))
    assert any("binaries filter or a workload scope" in e for e in errs)


def test_csv_record_count_is_rows_not_lines(tmp_path):
    from tetrascribe.adaption_pipeline.run import csv_record_count
    from tetrascribe.adaption_pipeline.run import write_csv

    rows = [{"prompt": f"p{i}", "completion": "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata:\n  name: x\n"}
            for i in range(25)]
    path = tmp_path / "train.csv"
    write_csv(path, rows, ["prompt", "completion"])
    lines = len(path.read_text(encoding="utf-8").splitlines()) - 1
    assert lines > 25            # the line count that once sized a paid run (6,348 general rows for 998 real ones)
    assert csv_record_count(path) == 25


def test_shards_partition_every_set_exactly_once():
    from tetrascribe.eval.run_eval import shard_items

    items = _items(23)
    parts = [shard_items(items, f"{k}/5") for k in range(5)]
    ids = [x["id"] for p in parts for x in p]
    assert sorted(ids) == sorted(x["id"] for x in items) and len(ids) == len(set(ids))
    assert shard_items(items, None) == items
    with pytest.raises(SystemExit):
        shard_items(items, "5/5")


def test_merge_shards_restores_order_and_keeps_partials(tmp_path):
    import importlib.util
    import sys

    from tetrascribe.build import EVAL, ROOT, read_jsonl

    spec = importlib.util.spec_from_file_location("merge_shards", ROOT / "scripts" / "merge_shards.py")
    ms = importlib.util.module_from_spec(spec)
    sys.modules["merge_shards"] = ms
    spec.loader.exec_module(ms)
    order = [x["id"] for x in read_jsonl(EVAL / "t4.jsonl")]
    src, out = tmp_path / "art", tmp_path / "out"
    for k in range(3):  # runner 2 was stopped by the timeout: its slice is a partial and misses its last item
        d = src / f"eval-tuned-{k}" / "m" / "tuned"
        d.mkdir(parents=True)
        mine = order[k::3][:-1] if k == 2 else order[k::3]
        name = "t4.partial.jsonl" if k == 2 else "t4.jsonl"
        (d / name).write_text("".join(json.dumps({"id": i, "output": "o"}) + "\n" for i in mine))
    s = ms.merge(src, out, None)
    assert s["m/tuned"]["t4"] == {"have": len(order) - 1, "want": len(order), "complete": False}
    part = out / "m" / "tuned" / "t4.partial.jsonl"
    assert [r["id"] for r in read_jsonl(part)] == [i for i in order if i != order[2::3][-1]]
    # a later run supplies the missing item: the set completes, in eval order, and the partial is removed
    d = src / "eval-tuned-2" / "m" / "tuned"
    (d / "t4.partial.jsonl").unlink()
    (d / "t4.jsonl").write_text(json.dumps({"id": order[2::3][-1], "output": "o"}) + "\n")
    s = ms.merge(src, out, None)
    assert s["m/tuned"]["t4"]["complete"] and not part.exists()
    assert [r["id"] for r in read_jsonl(out / "m" / "tuned" / "t4.jsonl")] == order
